"""Postgres helpers shared by the stores."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"


def migrate(dsn: str) -> None:
    """Apply every SQL migration in order (each file is idempotent)."""
    with psycopg.connect(dsn, autocommit=True) as conn:
        for f in sorted(MIGRATIONS.glob("*.sql")):
            conn.execute(f.read_text().encode())


def tenant_tx(dsn: str, tenant_id: str) -> psycopg.Connection[dict[str, Any]]:
    """Open a connection whose transaction is scoped to one tenant by row-level security."""
    conn = psycopg.connect(dsn, row_factory=dict_row)
    conn.execute("SELECT set_config('uecp.tenant_id', %s, true)", (tenant_id,))
    return conn
