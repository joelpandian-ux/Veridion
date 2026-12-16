"""Runs only when UECP_TEST_DATABASE_URL points at a Postgres 16 database."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
DSN = os.environ.get("UECP_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="UECP_TEST_DATABASE_URL not set")


@pytest.fixture(scope="module", autouse=True)
def migrated() -> None:
    from uecp import db

    assert DSN
    db.migrate(DSN)


def test_approval_store_roundtrip() -> None:
    from uecp.firewall.approvals import ApprovalStatus, PostgresApprovalStore

    assert DSN
    store = PostgresApprovalStore(DSN)
    tenant = f"t_{uuid.uuid4().hex[:8]}"
    t = store.create(tenant, "eval_1", ["a@example.com"], ["POL-1"])
    assert t.approval_ticket_id.startswith("apr_")
    assert store.get(tenant, t.approval_ticket_id).routed_to == ["a@example.com"]
    assert [x.approval_ticket_id for x in store.list(tenant, ApprovalStatus.PENDING)] == [
        t.approval_ticket_id
    ]
    d = store.decide(tenant, t.approval_ticket_id, True, "a@example.com", "ok")
    assert d.status == ApprovalStatus.APPROVED
    with pytest.raises(ValueError):
        store.decide(tenant, t.approval_ticket_id, False, "b", None)
    with pytest.raises(KeyError):
        store.get("someone_else", t.approval_ticket_id)
    with pytest.raises(KeyError):
        store.decide(tenant, "apr_missing", True, "x", None)


def test_policy_store_seeds_publishes_and_activates() -> None:
    from uecp.policy import PostgresPolicyStore

    assert DSN
    tenant = "tnt_global_mfg_retail_01"
    store = PostgresPolicyStore(DSN, ROOT / "policies")
    # Isolate from earlier runs: use a fresh tenant seeded from a copy of the file.
    fresh = f"t_{uuid.uuid4().hex[:8]}"
    seeded = store.load(tenant)
    draft: dict[str, Any] = seeded.model_dump(mode="json")
    v1 = store.publish(fresh, draft, "tester")
    assert v1.version == 1 and v1.active
    draft["policies"][0]["params"]["min_margin_pct"] = 30
    v2 = store.publish(fresh, draft, "tester", "tighten")
    assert v2.version == 2
    assert store.load(fresh).policies[0].params["min_margin_pct"] == 30
    store.activate(fresh, 1)
    assert store.load(fresh).version == 1
    assert [(v.version, v.active) for v in store.versions(fresh)] == [(2, False), (1, True)]
    with pytest.raises(KeyError):
        store.load(f"t_{uuid.uuid4().hex[:8]}")


def test_full_app_on_postgres(opa_url: str, spec_quote: dict[str, Any]) -> None:
    from uecp.api.app import create_app
    from uecp.config import Settings

    assert DSN
    settings = Settings(opa_url=opa_url, database_url=DSN, policy_dir=ROOT / "policies")
    client = TestClient(create_app(settings))
    H = {"X-Tenant-Id": spec_quote["tenant_id"]}
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert ev["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    r = client.post(
        f"/v1/approvals/{ticket}/decision",
        json={"approve": False, "approver": "vp@example.com", "reason": "too thin"},
        headers=H,
    )
    assert r.json()["status"] == "REJECTED"
    rows = client.get("/v1/evaluations?limit=5", headers=H).json()
    assert rows[0]["evaluation_id"] == ev["evaluation_id"]
    assert client.get("/v1/audit/verify", headers=H).json()["intact"] is True
