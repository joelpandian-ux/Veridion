"""Phase 5: control plane / edge split (signed bundles, offline cache, heartbeats)."""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TEST_SECRET, _free_port, bearer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.compiler.signing import PolicySigner
from uecp.config import Settings
from uecp.edge import BundleError, BundlePolicyStore, GuardedOpa, build_bundle, verify_bundle
from uecp.policy import OpaClient, OpaError
from uecp.policy.store import FilePolicyStore

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"
ADMIN = bearer(["admin"])
AGENT = bearer(["agent"], email=None)


def _key_pem() -> str:
    return (
        Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


SIGNING_KEY = _key_pem()
SIGNER = PolicySigner(SIGNING_KEY)


@pytest.fixture
def empty_opa() -> Iterator[str]:
    """An OPA with no policies loaded: the edge must install Rego from its bundle."""
    binary = os.environ.get("UECP_OPA_BIN") or shutil.which("opa")
    if not binary:
        pytest.skip("opa binary not found")
    port = _free_port()
    proc = subprocess.Popen(
        [binary, "run", "--server", "--addr", f"127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", timeout=0.2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def _repo() -> FilePolicyStore:
    return FilePolicyStore(ROOT / "policies")


# ------------------------------------------------------------------ bundles
def test_bundle_roundtrip_and_tamper_detection() -> None:
    b = build_bundle(_repo(), ROOT / "policies" / "uecp", SIGNER, TENANT)
    verify_bundle(b, SIGNER.public_key_pem, TENANT)
    assert b.rego_modules and not any(p.endswith("_test.rego") for p in b.rego_modules)
    assert datetime.fromisoformat(b.expires_at) - datetime.fromisoformat(b.issued_at) == (
        timedelta(hours=72)
    )

    loosened = b.model_copy(deep=True)
    loosened.policy_set["policies"][0]["params"]["min_margin_pct"] = 1
    with pytest.raises(BundleError, match="content does not match"):
        verify_bundle(loosened, SIGNER.public_key_pem, TENANT)

    evil = b.model_copy(deep=True)
    evil.rego_modules = {**evil.rego_modules, "firewall.rego": "package uecp.firewall\n"}
    with pytest.raises(BundleError):
        verify_bundle(evil, SIGNER.public_key_pem, TENANT)

    other = PolicySigner()
    with pytest.raises(BundleError, match="does not verify"):
        verify_bundle(b, other.public_key_pem, TENANT)
    forged = build_bundle(_repo(), ROOT / "policies" / "uecp", other, TENANT)
    with pytest.raises(BundleError, match="does not verify"):
        verify_bundle(forged, SIGNER.public_key_pem, TENANT)

    with pytest.raises(BundleError, match="for tenant"):
        verify_bundle(b, SIGNER.public_key_pem, "tnt_someone_else")
    with pytest.raises(BundleError, match="older than"):
        verify_bundle(b, SIGNER.public_key_pem, TENANT, min_version=b.version + 1)
    with pytest.raises(BundleError, match="expired"):
        verify_bundle(b, SIGNER.public_key_pem, TENANT, now=datetime.now(UTC) + timedelta(hours=73))


def test_guarded_opa_fails_closed_after_offline_window() -> None:
    class Inner(OpaClient):
        def __init__(self) -> None:
            pass

        def evaluate(self, package_path: str, input_doc: dict[str, Any]) -> dict[str, Any]:
            return {"decision": "ALLOW_COMMIT"}

    store = BundlePolicyStore(TENANT)
    guarded = GuardedOpa(Inner(), store)
    with pytest.raises(OpaError):  # nothing installed yet
        guarded.evaluate("uecp/firewall", {})
    stale = build_bundle(
        _repo(),
        ROOT / "policies" / "uecp",
        SIGNER,
        TENANT,
        now=datetime.now(UTC) - timedelta(hours=80),
    )
    store.install(stale)
    with pytest.raises(OpaError, match="expired"):
        guarded.evaluate("uecp/firewall", {})
    store.install(build_bundle(_repo(), ROOT / "policies" / "uecp", SIGNER, TENANT))
    assert guarded.evaluate("uecp/firewall", {})["decision"] == "ALLOW_COMMIT"


# ------------------------------------------------------------ end to end
def _control(opa_url: str) -> TestClient:
    s = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        policy_signing_key=SIGNING_KEY,
        role="control",
    )
    return TestClient(create_app(s, vault=InMemoryAuditVault()))


def _edge_creds(control: TestClient) -> tuple[str, str]:
    r = control.post("/v1/clients", json={"name": "Plant edge", "roles": ["edge"]}, headers=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()["client_id"], r.json()["client_secret"]


def _edge(opa: str, control: Any, cid: str, secret: str, cache: Path) -> TestClient:
    s = Settings(
        opa_url=opa,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        role="edge",
        edge_tenant_id=TENANT,
        edge_id="edge-plant-01",
        control_plane_url="http://testserver",
        edge_client_id=cid,
        edge_client_secret=secret,
        control_plane_public_key=SIGNER.public_key_pem,
        edge_cache_dir=cache,
        edge_sync_seconds=0,
    )
    return TestClient(create_app(s, vault=InMemoryAuditVault(), edge_http=control))


def test_edge_syncs_enforces_and_reports(
    opa_url: str, empty_opa: str, tmp_path: Path, spec_quote: dict[str, Any]
) -> None:
    control = _control(opa_url)
    cid, secret = _edge_creds(control)
    # Edge role only: a plain agent or reader cannot pull bundles.
    assert control.get("/v1/edge/bundle", headers=AGENT).status_code == 403

    edge = _edge(empty_opa, control, cid, secret, tmp_path)
    sync = edge.app.state.edge_sync
    # No bundle yet: the firewall fails closed (policy set fail mode).
    assert edge.get("/v1/edge/status", headers=ADMIN).json()["bundle_version"] is None

    sync.run_once()
    assert sync.last_error is None, sync.last_error
    status = edge.get("/v1/edge/status", headers=ADMIN).json()
    assert status["bundle_version"] == 2 and status["expired"] is False
    assert (tmp_path / f"{TENANT}.bundle.json").is_file()

    # The edge decides locally with Rego it got from the bundle, same as the control plane.
    central = control.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()
    local = edge.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()
    assert local["decision"] == central["decision"] != "ALLOW_COMMIT"

    # Local OPA restarts and loses its policies: the next sync cycle puts them back.
    for _ in range(5):  # modules depend on each other: OPA refuses some deletes until later
        for pid in [p["id"] for p in httpx.get(f"{empty_opa}/v1/policies").json()["result"]]:
            httpx.delete(f"{empty_opa}/v1/policies/{pid}")
    assert httpx.get(f"{empty_opa}/v1/policies").json()["result"] == []
    sync.ensure_opa()
    assert len(httpx.get(f"{empty_opa}/v1/policies").json()["result"]) == len(
        sync.store.bundle.rego_modules
    )

    # Policies are read-only at the edge.
    current = edge.get("/v1/policies", headers=ADMIN).json()
    r = edge.post("/v1/policies", json={"published_by": "x", "policy_set": current}, headers=ADMIN)
    assert r.status_code == 403
    assert edge.get("/v1/edge/bundle", headers=bearer(["edge"], email=None)).status_code == 404

    # Fleet view on the control plane (heartbeat carries hashes, never quote data).
    beat = sync.heartbeat_body()
    assert set(beat) >= {"chain_head_hash", "merkle_root"} and "payload" not in str(beat)
    sync.heartbeat()
    nodes = control.get("/v1/edge/nodes", headers=ADMIN).json()
    (node,) = nodes["nodes"]
    assert node["edge_id"] == "edge-plant-01" and node["online"] and node["bundle_behind"] == 0
    assert node["chain_head_seq"] >= 1 and node["anomalies"] == []

    # Control publishes v3: the edge picks it up on next sync.
    draft = copy.deepcopy(control.get("/v1/policies", headers=ADMIN).json())
    for p in draft["policies"]:
        if p["policy_id"] == "POL-FIN-BRAND-APEX-04":
            p["params"]["min_margin_pct"] = 12
    r = control.post(
        "/v1/policies", json={"published_by": "cfo", "policy_set": draft}, headers=ADMIN
    )
    assert r.status_code == 200, r.text
    assert control.get("/v1/edge/nodes", headers=ADMIN).json()["nodes"][0]["bundle_behind"] == 1
    sync.run_once()
    assert (
        edge.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()["decision"]
        == "ALLOW_COMMIT"
    )

    # Control plane unreachable: a restarted edge keeps enforcing the cached v3 bundle.
    class Down(httpx.Client):
        def send(self, *a: Any, **k: Any) -> httpx.Response:
            raise httpx.ConnectError("WAN down")

    offline = _edge(empty_opa, Down(), cid, secret, tmp_path)
    offline.app.state.edge_sync.run_once()
    st = offline.get("/v1/edge/status", headers=ADMIN).json()
    assert st["bundle_version"] == 3 and "WAN down" in st["last_error"]
    assert (
        offline.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()["decision"]
        == "ALLOW_COMMIT"
    )


def test_heartbeat_flags_rewritten_or_rolled_back_history(opa_url: str) -> None:
    control = _control(opa_url)
    edge_tok = bearer(["edge"], email=None)

    def beat(seq: int, head: str, version: int) -> dict[str, Any]:
        body = {
            "edge_id": "edge-store-7",
            "bundle_version": version,
            "chain_head_seq": seq,
            "chain_head_hash": head,
            "merkle_root": "ab" * 32,
            "reported_at": datetime.now(UTC).isoformat(),
        }
        r = control.post("/v1/edge/heartbeat", json=body, headers=edge_tok)
        assert r.status_code == 200, r.text
        out: dict[str, Any] = r.json()
        return out

    assert beat(5, "aa", 2)["anomalies"] == []
    assert beat(7, "bb", 2)["anomalies"] == []
    assert "rewritten" in beat(7, "cc", 2)["anomalies"][0]
    assert "backwards" in beat(4, "dd", 2)["anomalies"][0]
    assert "bundle v1" in beat(9, "ee", 1)["anomalies"][0]
    node = control.get("/v1/edge/nodes", headers=ADMIN).json()["nodes"][0]
    assert len(node["anomalies"]) == 3
    # Heartbeats are anchored in the control plane's own hash chain.
    assert control.get("/v1/audit/verify", headers=ADMIN).json()["intact"] is True
