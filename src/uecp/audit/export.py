"""Signed audit evidence export (FR-E04): a self-checking bundle for auditors.

The bundle holds every audit entry recorded in a time window, plus a manifest
that the control plane signs with its Ed25519 key:

* the first and last sequence numbers and the hash the window chains from
  (``anchor_prev_hash``), so an auditor can see no entry was dropped inside it;
* the Merkle root over the window's entry hashes;
* the head hash of the whole tenant chain at export time, and whether the
  whole chain verified.

``scripts/verify_audit_export.py`` checks a bundle offline: every payload and
entry hash is recomputed, entries must chain from the anchor without gaps, the
Merkle root must match, and the signature must verify against the public key.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from uecp.audit.vault import (
    AuditEntry,
    canonical_json,
    compute_entry_hash,
    merkle_root,
    sha256_hex,
    verify_chain,
)
from uecp.compiler.signing import PolicySigner, verify

EXPORT_FORMAT = "uecp.audit-export.v1"


def verify_segment(entries: list[dict[str, Any]], anchor_prev_hash: str) -> str | None:
    """Return a description of the first problem, or ``None`` if the segment is intact."""
    prev = anchor_prev_hash
    expected_seq: int | None = None
    for e in entries:
        if expected_seq is not None and e["seq"] != expected_seq:
            return f"gap before seq {e['seq']} (expected {expected_seq})"
        if e["prev_hash"] != prev:
            return f"seq {e['seq']} does not chain from the previous entry"
        if sha256_hex(canonical_json(e["payload"])) != e["payload_hash"]:
            return f"seq {e['seq']} payload was altered"
        recomputed = compute_entry_hash(
            tenant_id=e["tenant_id"],
            seq=e["seq"],
            kind=e["kind"],
            ref_id=e["ref_id"],
            recorded_at=e["recorded_at"],
            payload_hash=e["payload_hash"],
            prev_hash=e["prev_hash"],
        )
        if recomputed != e["entry_hash"]:
            return f"seq {e['seq']} entry hash does not match"
        prev = e["entry_hash"]
        expected_seq = e["seq"] + 1
    return None


def build_export(
    tenant_id: str,
    chain: list[AuditEntry],
    signer: PolicySigner,
    start: datetime,
    end: datetime,
    exported_by: str,
) -> dict[str, Any]:
    s, t = start.astimezone(UTC).isoformat(), end.astimezone(UTC).isoformat()
    window = [
        e
        for e in chain
        if s <= datetime.fromisoformat(e.recorded_at).astimezone(UTC).isoformat() < t
    ]
    # The window is contiguous in seq because recorded_at only moves forward.
    broken = verify_chain(chain)
    manifest = {
        "format": EXPORT_FORMAT,
        "tenant_id": tenant_id,
        "from": s,
        "to": t,
        "entries": len(window),
        "first_seq": window[0].seq if window else None,
        "last_seq": window[-1].seq if window else None,
        "anchor_prev_hash": window[0].prev_hash if window else None,
        "merkle_root": merkle_root([e.entry_hash for e in window]),
        "chain_head_seq": chain[-1].seq if chain else 0,
        "chain_head_hash": chain[-1].entry_hash if chain else None,
        "chain_intact": broken is None,
        "first_broken_seq": broken,
        "kinds": sorted({e.kind for e in window}),
        "exported_by": exported_by,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    return {
        "manifest": manifest,
        "signature": signer.sign(manifest),
        "public_key_pem": signer.public_key_pem,
        "entries": [e.to_dict() for e in window],
    }


def check_export(bundle: dict[str, Any], trusted_public_key_pem: str | None = None) -> list[str]:
    """Problems found in a bundle (empty list means it checks out)."""
    problems: list[str] = []
    m = bundle.get("manifest", {})
    entries = bundle.get("entries", [])
    key = trusted_public_key_pem or bundle.get("public_key_pem", "")
    sig = bundle.get("signature", {})
    if sig.get("signed") != m:
        problems.append("signature does not cover this manifest")
    elif not verify(sig, key):
        problems.append("signature does not verify")
    if m.get("entries") != len(entries):
        problems.append("entry count differs from manifest")
    if entries:
        if entries[0]["seq"] != m.get("first_seq") or entries[-1]["seq"] != m.get("last_seq"):
            problems.append("first/last seq differ from manifest")
        if problem := verify_segment(entries, str(m.get("anchor_prev_hash"))):
            problems.append(problem)
        if any(e["tenant_id"] != m.get("tenant_id") for e in entries):
            problems.append("an entry belongs to another tenant")
    if merkle_root([e["entry_hash"] for e in entries]) != m.get("merkle_root"):
        problems.append("Merkle root does not match")
    if not m.get("chain_intact", False):
        problems.append(
            f"the tenant chain was broken at seq {m.get('first_broken_seq')} when exported"
        )
    return problems
