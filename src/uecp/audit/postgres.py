"""Postgres-backed audit vault."""

from __future__ import annotations

import json
from contextlib import AbstractContextManager
from typing import Any

import psycopg

from uecp import db
from uecp.audit.vault import AuditEntry, build_entry, canonical_json


class PostgresAuditVault:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def migrate(self) -> None:
        db.migrate(self.dsn)

    def _tx(self, tenant_id: str) -> AbstractContextManager[psycopg.Connection[dict[str, Any]]]:
        return db.tenant_tx(self.dsn, tenant_id)

    def append(self, tenant_id: str, kind: str, ref_id: str, payload: dict[str, Any]) -> AuditEntry:
        with self._tx(tenant_id) as conn:
            conn.execute(
                "INSERT INTO audit_heads (tenant_id) VALUES (%s) ON CONFLICT DO NOTHING",
                (tenant_id,),
            )
            head = conn.execute(
                "SELECT seq, entry_hash FROM audit_heads WHERE tenant_id = %s FOR UPDATE",
                (tenant_id,),
            ).fetchone()
            assert head is not None
            entry = build_entry(
                tenant_id=tenant_id,
                seq=head["seq"] + 1,
                kind=kind,
                ref_id=ref_id,
                payload=payload,
                prev_hash=head["entry_hash"],
            )
            conn.execute(
                """INSERT INTO audit_entries (entry_id, tenant_id, seq, kind, ref_id, recorded_at,
                       payload, payload_raw, payload_hash, prev_hash, entry_hash)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    entry.entry_id,
                    tenant_id,
                    entry.seq,
                    kind,
                    ref_id,
                    entry.recorded_at,
                    json.dumps(entry.payload),
                    canonical_json(entry.payload).decode(),
                    entry.payload_hash,
                    entry.prev_hash,
                    entry.entry_hash,
                ),
            )
            conn.execute(
                "UPDATE audit_heads SET seq = %s, entry_hash = %s WHERE tenant_id = %s",
                (entry.seq, entry.entry_hash, tenant_id),
            )
            return entry

    def _rows(self, tenant_id: str, where: str, params: tuple[Any, ...]) -> list[AuditEntry]:
        with self._tx(tenant_id) as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_entries WHERE tenant_id = %s {where} ORDER BY seq",
                (tenant_id, *params),
            ).fetchall()
        return [
            AuditEntry(
                entry_id=r["entry_id"],
                tenant_id=r["tenant_id"],
                seq=r["seq"],
                kind=r["kind"],
                ref_id=r["ref_id"],
                recorded_at=r["recorded_at"],
                payload=json.loads(r["payload_raw"]),
                payload_hash=r["payload_hash"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    def entries(self, tenant_id: str) -> list[AuditEntry]:
        return self._rows(tenant_id, "", ())

    def by_ref(self, tenant_id: str, ref_id: str) -> list[AuditEntry]:
        return self._rows(tenant_id, "AND ref_id = %s", (ref_id,))

    def recent(self, tenant_id: str, kinds: tuple[str, ...], limit: int) -> list[AuditEntry]:
        with self._tx(tenant_id) as conn:
            rows = conn.execute(
                "SELECT seq FROM audit_entries WHERE tenant_id = %s AND kind = ANY(%s) "
                "ORDER BY seq DESC LIMIT %s",
                (tenant_id, list(kinds), limit),
            ).fetchall()
        if not rows:
            return []
        seqs = [r["seq"] for r in rows]
        found = self._rows(tenant_id, "AND seq = ANY(%s)", (seqs,))
        return sorted(found, key=lambda e: e.seq, reverse=True)
