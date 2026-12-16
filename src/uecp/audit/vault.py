"""Hash-chained, append-only audit vault (see ADR 003).

Each tenant has its own chain. Every entry stores the SHA-256 of its payload and
of the previous entry, so changing or removing any record breaks every hash
after it. ``merkle_root`` gives a single digest over a range of entries; Phase 5
anchors these roots in S3 Object Lock (WORM) storage.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Protocol

from uecp.ids import prefixed

GENESIS_HASH = "0" * 64


def _default(o: object) -> str:
    if isinstance(o, Decimal):
        return str(o)
    if isinstance(o, datetime):
        return o.isoformat()
    raise TypeError(f"not JSON serialisable: {type(o).__name__}")


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, Decimals as strings."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), default=_default, ensure_ascii=False
    ).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    entry_id: str
    tenant_id: str
    seq: int
    kind: str
    ref_id: str
    recorded_at: str
    payload: dict[str, Any]
    payload_hash: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "tenant_id": self.tenant_id,
            "seq": self.seq,
            "kind": self.kind,
            "ref_id": self.ref_id,
            "recorded_at": self.recorded_at,
            "payload": self.payload,
            "payload_hash": self.payload_hash,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


def compute_entry_hash(
    *,
    tenant_id: str,
    seq: int,
    kind: str,
    ref_id: str,
    recorded_at: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    header = {
        "tenant_id": tenant_id,
        "seq": seq,
        "kind": kind,
        "ref_id": ref_id,
        "recorded_at": recorded_at,
        "payload_hash": payload_hash,
        "prev_hash": prev_hash,
    }
    return sha256_hex(canonical_json(header))


def build_entry(
    *,
    tenant_id: str,
    seq: int,
    kind: str,
    ref_id: str,
    payload: dict[str, Any],
    prev_hash: str,
    recorded_at: str | None = None,
) -> AuditEntry:
    # Round-trip the payload so what we store is exactly what we hashed.
    raw = canonical_json(payload)
    stored_payload: dict[str, Any] = json.loads(raw)
    payload_hash = sha256_hex(raw)
    ts = recorded_at or datetime.now(UTC).isoformat()
    entry_hash = compute_entry_hash(
        tenant_id=tenant_id,
        seq=seq,
        kind=kind,
        ref_id=ref_id,
        recorded_at=ts,
        payload_hash=payload_hash,
        prev_hash=prev_hash,
    )
    return AuditEntry(
        entry_id=prefixed("aud"),
        tenant_id=tenant_id,
        seq=seq,
        kind=kind,
        ref_id=ref_id,
        recorded_at=ts,
        payload=stored_payload,
        payload_hash=payload_hash,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def verify_chain(entries: list[AuditEntry]) -> int | None:
    """Return the seq of the first broken entry, or ``None`` if the chain is intact."""
    prev = GENESIS_HASH
    for expected_seq, e in enumerate(entries, start=1):
        if e.seq != expected_seq or e.prev_hash != prev:
            return e.seq
        if sha256_hex(canonical_json(e.payload)) != e.payload_hash:
            return e.seq
        recomputed = compute_entry_hash(
            tenant_id=e.tenant_id,
            seq=e.seq,
            kind=e.kind,
            ref_id=e.ref_id,
            recorded_at=e.recorded_at,
            payload_hash=e.payload_hash,
            prev_hash=e.prev_hash,
        )
        if recomputed != e.entry_hash:
            return e.seq
        prev = e.entry_hash
    return None


def merkle_root(leaf_hashes: list[str]) -> str:
    """Binary Merkle root over hex leaf hashes (last node duplicated on odd levels)."""
    if not leaf_hashes:
        return GENESIS_HASH
    level = [bytes.fromhex(h) for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


class AuditVault(Protocol):
    def append(
        self, tenant_id: str, kind: str, ref_id: str, payload: dict[str, Any]
    ) -> AuditEntry: ...

    def entries(self, tenant_id: str) -> list[AuditEntry]: ...

    def by_ref(self, tenant_id: str, ref_id: str) -> list[AuditEntry]: ...

    def recent(self, tenant_id: str, kinds: tuple[str, ...], limit: int) -> list[AuditEntry]:
        """Newest entries of the given kinds, newest first."""
        ...


class InMemoryAuditVault:
    """For tests and local demos. Not durable."""

    def __init__(self) -> None:
        self._chains: dict[str, list[AuditEntry]] = {}
        self._lock = threading.Lock()

    def append(self, tenant_id: str, kind: str, ref_id: str, payload: dict[str, Any]) -> AuditEntry:
        with self._lock:
            chain = self._chains.setdefault(tenant_id, [])
            prev = chain[-1].entry_hash if chain else GENESIS_HASH
            entry = build_entry(
                tenant_id=tenant_id,
                seq=len(chain) + 1,
                kind=kind,
                ref_id=ref_id,
                payload=payload,
                prev_hash=prev,
            )
            chain.append(entry)
            return entry

    def entries(self, tenant_id: str) -> list[AuditEntry]:
        return list(self._chains.get(tenant_id, []))

    def by_ref(self, tenant_id: str, ref_id: str) -> list[AuditEntry]:
        return [e for e in self._chains.get(tenant_id, []) if e.ref_id == ref_id]

    def recent(self, tenant_id: str, kinds: tuple[str, ...], limit: int) -> list[AuditEntry]:
        chain = self._chains.get(tenant_id, [])
        return [e for e in reversed(chain) if e.kind in kinds][:limit]
