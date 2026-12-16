"""Runs only when UECP_TEST_DATABASE_URL points at a Postgres 16 database."""

from __future__ import annotations

import os
import uuid

import psycopg
import pytest

from uecp.audit.vault import verify_chain

DSN = os.environ.get("UECP_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="UECP_TEST_DATABASE_URL not set")


@pytest.fixture
def vault():  # type: ignore[no-untyped-def]
    from uecp.audit.postgres import PostgresAuditVault

    assert DSN
    v = PostgresAuditVault(DSN)
    v.migrate()
    return v


def test_append_and_verify(vault) -> None:  # type: ignore[no-untyped-def]
    tenant = f"t_{uuid.uuid4().hex[:8]}"
    for i in range(3):
        vault.append(tenant, "test", f"r{i}", {"i": i, "amt": "1.10"})
    entries = vault.entries(tenant)
    assert [e.seq for e in entries] == [1, 2, 3]
    assert verify_chain(entries) is None
    assert len(vault.by_ref(tenant, "r1")) == 1


def test_updates_are_refused(vault) -> None:  # type: ignore[no-untyped-def]
    tenant = f"t_{uuid.uuid4().hex[:8]}"
    vault.append(tenant, "test", "r", {"i": 1})
    assert DSN
    with psycopg.connect(DSN) as conn, pytest.raises(psycopg.errors.RaiseException):
        conn.execute("SELECT set_config('uecp.tenant_id', %s, true)", (tenant,))
        conn.execute("UPDATE audit_entries SET kind = 'x' WHERE tenant_id = %s", (tenant,))
