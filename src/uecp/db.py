"""Postgres helpers shared by the stores."""

from __future__ import annotations

import atexit
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"


def migrate(dsn: str) -> None:
    """Apply every SQL migration in order (each file is idempotent)."""
    with psycopg.connect(dsn, autocommit=True) as conn:
        for f in sorted(MIGRATIONS.glob("*.sql")):
            conn.execute(f.read_text().encode())


_pools: dict[str, ConnectionPool[psycopg.Connection[dict[str, Any]]]] = {}
_pools_lock = threading.Lock()


def pool(dsn: str) -> ConnectionPool[psycopg.Connection[dict[str, Any]]]:
    """One connection pool per database URL, created on first use.

    Opening a Postgres connection costs several milliseconds and a request
    touches the database three or four times, so reusing connections matters
    for the 250 ms budget (NFR-01). Size with UECP_DB_POOL_MAX (default 20).
    """
    with _pools_lock:
        p = _pools.get(dsn)
        if p is None:
            p = ConnectionPool(
                dsn,
                min_size=1,
                max_size=int(os.environ.get("UECP_DB_POOL_MAX", "20")),
                kwargs={"row_factory": dict_row},
                connection_class=psycopg.Connection[dict[str, Any]],
                open=True,
            )
            _pools[dsn] = p
        return p


def close_pools() -> None:
    with _pools_lock:
        for p in _pools.values():
            p.close()
        _pools.clear()


atexit.register(close_pools)


@contextmanager
def tenant_tx(dsn: str, tenant_id: str) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """A pooled connection in one transaction, scoped to one tenant by row-level security.

    Commits when the block ends normally and rolls back on an exception. The
    tenant setting is transaction-local, so it never leaks to the next user of
    the connection.
    """
    with pool(dsn).connection() as conn:
        conn.execute("SELECT set_config('uecp.tenant_id', %s, true)", (tenant_id,))
        yield conn
