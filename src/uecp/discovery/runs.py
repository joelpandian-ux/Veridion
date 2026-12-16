"""Storage for discovery runs and their reports."""

from __future__ import annotations

import json
import threading
from typing import Any, Protocol

from pydantic import BaseModel

from uecp import db


class DiscoveryRun(BaseModel):
    run_id: str
    tenant_id: str
    created_at: str
    created_by: str
    source: dict[str, Any]  # kind and non-secret descriptors only
    spec_yaml: str
    report: dict[str, Any]

    def listing(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "source": self.source,
            "policy_set_version": self.report.get("policy_set_version"),
            "totals": self.report.get("totals", {}),
            "mapping_error_count": self.report.get("mapping_error_count", 0),
        }


class RunRepository(Protocol):
    def save(self, run: DiscoveryRun, findings_csv: str) -> None: ...

    def get(self, tenant_id: str, run_id: str) -> DiscoveryRun:
        """Raise KeyError if unknown."""
        ...

    def csv(self, tenant_id: str, run_id: str) -> str: ...

    def list(self, tenant_id: str, limit: int = 50) -> list[DiscoveryRun]: ...


class InMemoryRunStore:
    def __init__(self) -> None:
        self._runs: dict[str, tuple[DiscoveryRun, str]] = {}
        self._lock = threading.Lock()

    def save(self, run: DiscoveryRun, findings_csv: str) -> None:
        with self._lock:
            self._runs[run.run_id] = (run, findings_csv)

    def _get(self, tenant_id: str, run_id: str) -> tuple[DiscoveryRun, str]:
        r = self._runs.get(run_id)
        if r is None or r[0].tenant_id != tenant_id:
            raise KeyError(run_id)
        return r

    def get(self, tenant_id: str, run_id: str) -> DiscoveryRun:
        return self._get(tenant_id, run_id)[0]

    def csv(self, tenant_id: str, run_id: str) -> str:
        return self._get(tenant_id, run_id)[1]

    def list(self, tenant_id: str, limit: int = 50) -> list[DiscoveryRun]:
        rs = [r for r, _ in self._runs.values() if r.tenant_id == tenant_id]
        return sorted(rs, key=lambda r: r.created_at, reverse=True)[:limit]


class PostgresRunStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def save(self, run: DiscoveryRun, findings_csv: str) -> None:
        with db.tenant_tx(self.dsn, run.tenant_id) as conn:
            conn.execute(
                """INSERT INTO discovery_runs (run_id, tenant_id, created_at, created_by, body,
                       findings_csv) VALUES (%s, %s, %s, %s, %s, %s)""",
                (
                    run.run_id,
                    run.tenant_id,
                    run.created_at,
                    run.created_by,
                    json.dumps(run.model_dump(mode="json")),
                    findings_csv,
                ),
            )

    def get(self, tenant_id: str, run_id: str) -> DiscoveryRun:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                "SELECT body FROM discovery_runs WHERE tenant_id = %s AND run_id = %s",
                (tenant_id, run_id),
            ).fetchone()
        if row is None:
            raise KeyError(run_id)
        return DiscoveryRun.model_validate(row["body"])

    def csv(self, tenant_id: str, run_id: str) -> str:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                "SELECT findings_csv FROM discovery_runs WHERE tenant_id = %s AND run_id = %s",
                (tenant_id, run_id),
            ).fetchone()
        if row is None:
            raise KeyError(run_id)
        return str(row["findings_csv"])

    def list(self, tenant_id: str, limit: int = 50) -> list[DiscoveryRun]:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            rows = conn.execute(
                """SELECT body FROM discovery_runs WHERE tenant_id = %s
                   ORDER BY created_at DESC LIMIT %s""",
                (tenant_id, limit),
            ).fetchall()
        return [DiscoveryRun.model_validate(r["body"]) for r in rows]
