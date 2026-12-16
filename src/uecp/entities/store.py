"""Storage for entity resolution results (latest per tenant and kind is current)."""

from __future__ import annotations

import json
import threading
from typing import Any, Protocol

from pydantic import BaseModel

from uecp import db


class StoredResolution(BaseModel):
    resolution_id: str
    tenant_id: str
    kind: str
    created_at: str
    created_by: str
    records: list[dict[str, Any]]  # SourceRecord fields; raw tax ids never stored
    decisions: list[dict[str, Any]]  # {"a": ref, "b": ref, "same": bool, "by": who}
    result: dict[str, Any]  # Resolution.to_dict()


class ResolutionRepository(Protocol):
    def save(self, r: StoredResolution) -> None: ...

    def latest(self, tenant_id: str, kind: str) -> StoredResolution | None: ...


class InMemoryResolutionStore:
    def __init__(self) -> None:
        self._rows: list[StoredResolution] = []
        self._lock = threading.Lock()

    def save(self, r: StoredResolution) -> None:
        with self._lock:
            self._rows.append(r)

    def latest(self, tenant_id: str, kind: str) -> StoredResolution | None:
        rows = [r for r in self._rows if r.tenant_id == tenant_id and r.kind == kind]
        return rows[-1] if rows else None


class PostgresResolutionStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def save(self, r: StoredResolution) -> None:
        with db.tenant_tx(self.dsn, r.tenant_id) as conn:
            conn.execute(
                """INSERT INTO entity_resolutions (resolution_id, tenant_id, kind, created_at,
                       created_by, body) VALUES (%s, %s, %s, %s, %s, %s)""",
                (
                    r.resolution_id,
                    r.tenant_id,
                    r.kind,
                    r.created_at,
                    r.created_by,
                    json.dumps(r.model_dump(mode="json")),
                ),
            )

    def latest(self, tenant_id: str, kind: str) -> StoredResolution | None:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                """SELECT body FROM entity_resolutions WHERE tenant_id = %s AND kind = %s
                   ORDER BY created_at DESC, resolution_id DESC LIMIT 1""",
                (tenant_id, kind),
            ).fetchone()
        return StoredResolution.model_validate(row["body"]) if row else None
