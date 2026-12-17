"""Signed policy bundles: what the control plane ships to edge nodes.

A bundle carries everything an edge node needs to enforce policy with no
further calls home: the active policy set, the Rego modules (so the edge's
local OPA runs exactly the reviewed rules) and a validity window. The control
plane signs the bundle's content hash with its Ed25519 key; edges pin that
public key and refuse anything unsigned, re-signed, older than what they
already run, or expired.

``expires_at`` implements the architecture's disconnected operation: an edge
keeps enforcing a cached bundle for up to ``max_offline`` (72 hours by
default) without reaching the control plane. After that it applies the
policy set's fail mode.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from uecp.compiler.signing import PolicySigner, verify
from uecp.policy import PolicyRepository

BUNDLE_FORMAT = "uecp.policy-bundle.v1"
MAX_OFFLINE = timedelta(hours=72)


class BundleError(ValueError):
    pass


class PolicyBundle(BaseModel):
    format: str = BUNDLE_FORMAT
    tenant_id: str
    version: int
    policy_set: dict[str, Any]
    rego_modules: dict[str, str]  # relative path -> source (tests excluded)
    rego_ref: str
    issued_at: str
    expires_at: str
    content_hash: str
    signature: dict[str, Any]

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) >= datetime.fromisoformat(self.expires_at)


def rego_modules(rego_dir: Path) -> dict[str, str]:
    return {
        f.relative_to(rego_dir).as_posix(): f.read_text()
        for f in sorted(rego_dir.rglob("*.rego"))
        if not f.name.endswith("_test.rego")
    }


def rego_ref_of(modules: dict[str, str]) -> str:
    """Same hash as ``policy.store.hash_rego`` computes over the files on disk."""
    h = hashlib.sha256()
    for path in sorted(modules):
        h.update(path.encode())
        h.update(b"\0")
        h.update(modules[path].encode())
    return "sha256:" + h.hexdigest()


def _content(fields: dict[str, Any]) -> str:
    body = json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def build_bundle(
    policies: PolicyRepository,
    rego_dir: Path,
    signer: PolicySigner,
    tenant_id: str,
    max_offline: timedelta = MAX_OFFLINE,
    now: datetime | None = None,
) -> PolicyBundle:
    ps = policies.load(tenant_id)
    modules = rego_modules(rego_dir)
    issued = now or datetime.now(UTC)
    fields = {
        "format": BUNDLE_FORMAT,
        "tenant_id": tenant_id,
        "version": ps.version,
        "policy_set": ps.model_dump(mode="json"),
        "rego_modules": modules,
        "rego_ref": rego_ref_of(modules),
        "issued_at": issued.isoformat(),
        "expires_at": (issued + max_offline).isoformat(),
    }
    digest = _content(fields)
    sig = signer.sign(
        {"bundle_content_hash": digest, "tenant_id": tenant_id, "version": ps.version}
    )
    return PolicyBundle(**fields, content_hash=digest, signature=sig)


def verify_bundle(
    b: PolicyBundle,
    public_key_pem: str,
    tenant_id: str,
    min_version: int = 0,
    now: datetime | None = None,
) -> None:
    """Raise BundleError unless the bundle is authentic, current and for us."""
    if b.format != BUNDLE_FORMAT:
        raise BundleError(f"unknown bundle format {b.format}")
    fields = b.model_dump(exclude={"content_hash", "signature"})
    if _content(fields) != b.content_hash:
        raise BundleError("bundle content does not match its hash")
    signed = b.signature.get("signed", {})
    if signed != {
        "bundle_content_hash": b.content_hash,
        "tenant_id": b.tenant_id,
        "version": b.version,
    }:
        raise BundleError("signature does not cover this bundle")
    if not verify(b.signature, public_key_pem):
        raise BundleError("bundle signature does not verify against the pinned key")
    if b.tenant_id != tenant_id:
        raise BundleError(f"bundle is for tenant {b.tenant_id}, not {tenant_id}")
    if rego_ref_of(b.rego_modules) != b.rego_ref:
        raise BundleError("Rego modules do not match rego_ref")
    if b.version < min_version:
        raise BundleError(f"bundle v{b.version} is older than v{min_version} already enforced")
    if b.expired(now):
        raise BundleError("bundle has expired")
