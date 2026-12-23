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
    from conftest import ALL, TEST_SECRET, bearer

    from uecp.api.app import create_app
    from uecp.config import Settings

    assert DSN
    settings = Settings(
        opa_url=opa_url, database_url=DSN, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    client = TestClient(create_app(settings))
    H = bearer(ALL, tenant=spec_quote["tenant_id"])
    # The database may hold earlier versions for this tenant: publish the seed file as current.
    import json as _json

    seed = _json.loads(
        (ROOT / "policies" / "tenants" / f"{spec_quote['tenant_id']}.json").read_text()
    )
    r = client.post("/v1/policies", json={"policy_set": seed, "note": "test reset"}, headers=H)
    assert r.status_code == 200, r.text
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert ev["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    r = client.post(
        f"/v1/approvals/{ticket}/decision",
        json={"approve": False, "reason": "too thin"},
        headers=H,
    )
    assert r.json()["status"] == "REJECTED"
    rows = client.get("/v1/evaluations?limit=5", headers=H).json()
    assert rows[0]["evaluation_id"] == ev["evaluation_id"]
    assert client.get("/v1/audit/verify", headers=H).json()["intact"] is True


def test_client_store_roundtrip() -> None:
    from uecp.auth.clients import PostgresClientStore

    assert DSN
    store = PostgresClientStore(DSN)
    tenant = f"t_{uuid.uuid4().hex[:8]}"
    c, secret = store.create(tenant, "agent", ["agent"], "tester")
    assert store.authenticate(c.client_id, secret) is not None
    assert store.authenticate(c.client_id, "wrong") is None
    assert store.authenticate("cli_missing", secret) is None
    assert [x.client_id for x in store.list(tenant)] == [c.client_id]
    assert store.list("someone_else") == []
    before = store.get(c.client_id)
    assert before is not None and before.tokens_valid_after == 0
    with pytest.raises(KeyError):
        store.revoke_tokens("someone_else", c.client_id)
    assert store.revoke_tokens(tenant, c.client_id).tokens_valid_after > 0
    assert store.get(c.client_id) == store.list(tenant)[0]
    store.disable(tenant, c.client_id)
    assert store.authenticate(c.client_id, secret) is None
    assert store.get("cli_missing") is None


def _shared(per_min: int, burst: int, name: str) -> Any:
    from uecp.api.ratelimit import SharedBucket, TokenBucket

    assert DSN
    return SharedBucket(TokenBucket(per_min, burst), DSN, name)


def _call(b: Any) -> bool:
    wait = b.try_lease("k")
    return (b.take("k") if wait is None else wait) == 0


def test_rate_limit_is_shared_between_processes() -> None:
    name = uuid.uuid4().hex
    # Slow refill, so only the burst counts; 40 requests are leased 2 at a time.
    replicas = [_shared(per_min=1, burst=40, name=name) for _ in range(3)]
    assert sum(_call(replicas[i % 3]) for i in range(120)) == 40
    assert _call(_shared(per_min=1, burst=40, name=uuid.uuid4().hex))  # another key is free


def test_rate_limit_holds_under_concurrency() -> None:
    from concurrent.futures import ThreadPoolExecutor

    b = _shared(per_min=1, burst=40, name=uuid.uuid4().hex)
    with ThreadPoolExecutor(16) as pool:
        allowed = sum(pool.map(lambda _: _call(b), range(200)))
    # Never over the burst; a lease that expires mid-test may waste a request.
    assert 38 <= allowed <= 40


def test_rate_limit_falls_back_to_the_process_when_the_database_is_down() -> None:
    from uecp.api.ratelimit import SharedBucket, TokenBucket

    b = SharedBucket(TokenBucket(1, 2), "postgresql://x@127.0.0.1:1/none?connect_timeout=1", "t")
    assert [_call(b) for _ in range(3)] == [True, True, False]


def test_draft_store_roundtrip_and_tenant_isolation() -> None:
    from uecp.compiler import PolicyDraft, PostgresDraftStore

    assert DSN
    store = PostgresDraftStore(DSN)
    tenant = f"t_{uuid.uuid4().hex[:8]}"
    d = PolicyDraft(
        draft_id=f"pdr_{uuid.uuid4().hex[:8]}",
        tenant_id=tenant,
        created_at="2026-12-16T00:00:00+00:00",
        created_by="a@example.com",
        created_by_subject="dev:a@example.com",
        filename="sop.txt",
        document_sha256="0" * 64,
        document_text="text",
        extractor="recorded",
        base_version=1,
        result={"summary": {"compiled": 1}},
        policy_set={"policies": []},
    )
    store.save(d)
    assert store.get(tenant, d.draft_id).document_text == "text"
    assert [x.draft_id for x in store.list(tenant)] == [d.draft_id]
    with pytest.raises(KeyError):
        store.get("other_tenant", d.draft_id)
    r = store.review(tenant, d.draft_id, "APPROVED", {"reviewed_by": "b@example.com"})
    assert r.status == "APPROVED" and r.reviewed_at
    with pytest.raises(ValueError):
        store.review(tenant, d.draft_id, "REJECTED", {})
    a = store.attach(tenant, d.draft_id, {"published_version": 2})
    assert store.get(tenant, d.draft_id).published_version == 2 == a.published_version


def test_discovery_run_store_roundtrip() -> None:
    from uecp.discovery.runs import DiscoveryRun, PostgresRunStore

    assert DSN
    store = PostgresRunStore(DSN)
    tenant = f"tnt_{uuid.uuid4().hex[:8]}"
    run = DiscoveryRun(
        run_id=f"disc_{uuid.uuid4().hex}",
        tenant_id=tenant,
        created_at="2026-12-16T00:00:00",
        created_by="tester",
        source={"kind": "csv"},
        spec_yaml="connector_spec: {}",
        report={"totals": {"quotes_evaluated": 1}},
    )
    store.save(run, "native_id\nQ-1\n")
    assert store.get(tenant, run.run_id) == run
    assert store.csv(tenant, run.run_id) == "native_id\nQ-1\n"
    assert [r.run_id for r in store.list(tenant)] == [run.run_id]
    with pytest.raises(KeyError):
        store.get("tnt_other", run.run_id)


def test_resolution_store_latest_wins() -> None:
    from uecp.entities.store import PostgresResolutionStore, StoredResolution

    assert DSN
    store = PostgresResolutionStore(DSN)
    tenant = f"tnt_{uuid.uuid4().hex[:8]}"
    for i in range(2):
        store.save(
            StoredResolution(
                resolution_id=f"res_{i}_{uuid.uuid4().hex[:6]}",
                tenant_id=tenant,
                kind="party",
                created_at=f"2026-12-16T00:00:0{i}",
                created_by="t",
                records=[],
                decisions=[],
                result={"n": i},
            )
        )
    latest = store.latest(tenant, "party")
    assert latest is not None and latest.result == {"n": 1}
    assert store.latest(tenant, "sku") is None
