"""Edge side of the control channel: outbound-only, pull-based.

``EdgeSync`` runs inside the customer network. On a timer it:

1. pulls the current signed bundle from the control plane, verifies it
   against the pinned control-plane key, loads its Rego into the local OPA
   sidecar and caches it on disk (atomic rename), so a restart with no WAN
   still enforces the last good bundle;
2. reports a heartbeat with the local audit chain head (seq, hash, Merkle
   root) and decision counts. Only hashes and counts leave the network,
   never payloads; the control plane records them as anchors, so a later
   rewrite of the edge's chain is detectable from outside.

``BundlePolicyStore`` is the edge's read-only ``PolicyRepository``: policies
change only by a new signed bundle, never by a local API call.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from uecp.audit import AuditVault
from uecp.audit.vault import merkle_root
from uecp.edge.bundle import BundleError, PolicyBundle, verify_bundle
from uecp.policy import OpaClient, OpaError, PolicySet
from uecp.policy.store import PolicyVersion

log = logging.getLogger(__name__)


class EdgeNotReady(KeyError):
    pass


class BundlePolicyStore:
    """Policies from the verified bundle only. Read-only by design."""

    def __init__(self, tenant_id: str) -> None:
        self.tenant_id = tenant_id
        self._bundle: PolicyBundle | None = None
        self._lock = threading.Lock()

    def install(self, b: PolicyBundle) -> None:
        with self._lock:
            self._bundle = b

    @property
    def bundle(self) -> PolicyBundle | None:
        return self._bundle

    @property
    def rego_ref(self) -> str:
        return self._bundle.rego_ref if self._bundle else "none"

    def load(self, tenant_id: str) -> PolicySet:
        b = self._bundle
        if b is None or tenant_id != self.tenant_id:
            raise EdgeNotReady(tenant_id)
        return PolicySet.model_validate(b.policy_set)

    def expired(self) -> bool:
        return self._bundle is None or self._bundle.expired()

    def publish(self, *a: Any, **k: Any) -> PolicyVersion:
        raise PermissionError("edge nodes take policy changes only from signed bundles")

    def activate(self, *a: Any, **k: Any) -> PolicyVersion:
        raise PermissionError("edge nodes take policy changes only from signed bundles")

    def versions(self, tenant_id: str) -> list[PolicyVersion]:
        b = self._bundle
        if b is None:
            return []
        return [
            PolicyVersion(
                tenant_id=tenant_id,
                version=b.version,
                content_hash=b.content_hash,
                published_by="control-plane",
                published_at=b.issued_at,
                active=True,
            )
        ]


class GuardedOpa(OpaClient):
    """The edge's OPA client: refuses to evaluate on an expired or missing bundle.

    Raising ``OpaError`` makes the firewall apply the policy set's fail mode
    (closed: block every write; open: let writes through, flagged with
    ``engine_error``), exactly as if the policy engine were down.
    """

    def __init__(self, inner: OpaClient, store: BundlePolicyStore) -> None:  # noqa: D107
        # Deliberately not calling super().__init__: every method delegates to inner.
        self.inner = inner
        self.store = store

    def evaluate(self, package_path: str, input_doc: dict[str, Any]) -> dict[str, Any]:
        if self.store.expired():
            raise OpaError("policy bundle expired or missing: past the offline window")
        return self.inner.evaluate(package_path, input_doc)

    def healthy(self) -> bool:
        return self.inner.healthy() and not self.store.expired()

    def close(self) -> None:
        self.inner.close()


class EdgeSync:
    def __init__(
        self,
        *,
        control_url: str,
        tenant_id: str,
        edge_id: str,
        client_id: str,
        client_secret: str,
        public_key_pem: str,
        cache_dir: Path,
        store: BundlePolicyStore,
        vault: AuditVault,
        opa_url: str | None = None,
        http: httpx.Client | None = None,
    ) -> None:
        self.control_url = control_url.rstrip("/")
        self.tenant_id = tenant_id
        self.edge_id = edge_id
        self.client_id, self.client_secret = client_id, client_secret
        self.public_key_pem = public_key_pem
        self.cache = cache_dir / f"{tenant_id}.bundle.json"
        self.store = store
        self.vault = vault
        self.opa_url = opa_url
        self.http = http or httpx.Client(timeout=15)
        self._token: tuple[str, float] | None = None
        self.last_sync: str | None = None
        self.last_error: str | None = None

    # ------------------------------------------------------------- plumbing
    def _bearer(self) -> str:
        if self._token and self._token[1] > time.time() + 30:
            return self._token[0]
        r = self.http.post(
            f"{self.control_url}/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        r.raise_for_status()
        body = r.json()
        self._token = (body["access_token"], time.time() + float(body.get("expires_in", 300)))
        return self._token[0]

    def _get(self, path: str) -> dict[str, Any]:
        r = self.http.get(
            f"{self.control_url}{path}", headers={"Authorization": f"Bearer {self._bearer()}"}
        )
        r.raise_for_status()
        data: dict[str, Any] = r.json()
        return data

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        r = self.http.post(
            f"{self.control_url}{path}",
            json=body,
            headers={"Authorization": f"Bearer {self._bearer()}"},
        )
        r.raise_for_status()
        data: dict[str, Any] = r.json()
        return data

    # --------------------------------------------------------------- bundle
    def load_cached(self) -> bool:
        """Install the last good bundle from disk (it is re-verified, never trusted)."""
        if not self.cache.is_file():
            return False
        try:
            b = PolicyBundle.model_validate_json(self.cache.read_text())
            verify_bundle(b, self.public_key_pem, self.tenant_id)
        except (BundleError, ValueError) as exc:
            log.warning("cached bundle rejected: %s", exc)
            return False
        try:
            self._install(b)
        except httpx.HTTPError as exc:
            # Local OPA not up yet (sidecar still starting): run_once retries.
            log.warning("could not push cached bundle to OPA yet: %s", exc)
            self.store.install(b)
        return True

    def _install(self, b: PolicyBundle) -> None:
        if self.opa_url:
            with httpx.Client(base_url=self.opa_url, timeout=5) as opa:
                for path, src in b.rego_modules.items():
                    r = opa.put(
                        f"/v1/policies/uecp-bundle/{path}",
                        content=src.encode(),
                        headers={"Content-Type": "text/plain"},
                    )
                    r.raise_for_status()
        self.store.install(b)

    def ensure_opa(self) -> None:
        """Re-push the installed bundle's Rego if the local OPA lost it (e.g. restarted)."""
        b = self.store.bundle
        if not (self.opa_url and b):
            return
        with httpx.Client(base_url=self.opa_url, timeout=5) as opa:
            ids = {p["id"] for p in opa.get("/v1/policies").json().get("result", [])}
        if not all(f"uecp-bundle/{path}" in ids for path in b.rego_modules):
            log.warning("local OPA is missing bundle v%s policies, reinstalling", b.version)
            self._install(b)

    def sync_bundle(self) -> PolicyBundle:
        b = PolicyBundle.model_validate(self._get("/v1/edge/bundle"))
        current = self.store.bundle
        verify_bundle(
            b, self.public_key_pem, self.tenant_id, min_version=current.version if current else 0
        )
        self._install(b)
        self.cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache.with_suffix(".tmp")
        tmp.write_text(b.model_dump_json())
        os.replace(tmp, self.cache)
        return b

    # ------------------------------------------------------------ heartbeat
    def heartbeat_body(self) -> dict[str, Any]:
        chain = self.vault.entries(self.tenant_id)
        decisions = Counter(
            e.payload.get("response", {}).get("decision", "?")
            for e in chain
            if e.kind in ("firewall.evaluation", "mcp.tool_intercept")
        )
        b = self.store.bundle
        return {
            "edge_id": self.edge_id,
            "bundle_version": b.version if b else None,
            "bundle_expires_at": b.expires_at if b else None,
            "chain_head_seq": chain[-1].seq if chain else 0,
            "chain_head_hash": chain[-1].entry_hash if chain else None,
            "merkle_root": merkle_root([e.entry_hash for e in chain]),
            "decisions": dict(decisions),
            "reported_at": datetime.now(UTC).isoformat(),
        }

    def heartbeat(self) -> dict[str, Any]:
        return self._post("/v1/edge/heartbeat", self.heartbeat_body())

    def run_once(self) -> None:
        try:
            self.ensure_opa()
        except httpx.HTTPError as exc:
            log.warning("local OPA unreachable: %s", exc)
        try:
            self.sync_bundle()
            self.heartbeat()
            self.last_sync = datetime.now(UTC).isoformat()
            self.last_error = None
        except (httpx.HTTPError, BundleError, ValueError) as exc:
            # WAN down or control plane unhappy: keep enforcing the cached bundle.
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.warning("edge sync failed, enforcing cached bundle: %s", self.last_error)

    def start(self, every: float) -> threading.Thread:
        def loop() -> None:
            while True:
                self.run_once()
                time.sleep(every)

        t = threading.Thread(target=loop, daemon=True, name="uecp-edge-sync")
        t.start()
        return t

    def status(self) -> dict[str, Any]:
        b = self.store.bundle
        return {
            "edge_id": self.edge_id,
            "bundle_version": b.version if b else None,
            "bundle_expires_at": b.expires_at if b else None,
            "expired": self.store.expired(),
            "last_sync": self.last_sync,
            "last_error": self.last_error,
        }


def read_json(path: Path) -> Any:
    return json.loads(path.read_text())
