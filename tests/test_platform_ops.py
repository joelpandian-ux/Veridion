"""Phase 6: data residency, compliance evidence and the audit event feed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from conftest import TENANT, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings, production_problems
from uecp.policy import FilePolicyStore, ResidencyError, ResidencyGuard

ROOT = Path(__file__).resolve().parents[1]
CARE = "tnt_care_network_01"  # region "us"
ADMIN = bearer(["admin"])


def client(opa_url: str, **kw: Any) -> TestClient:
    s = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        **kw,
    )
    return TestClient(create_app(s, vault=InMemoryAuditVault()))


# ----------------------------------------------------------------- residency
def test_guard_refuses_other_regions() -> None:
    eu = ResidencyGuard(FilePolicyStore(ROOT / "policies"), "eu")
    try:
        eu.load(CARE)
    except ResidencyError as exc:
        assert "'us'" in str(exc)
    else:
        raise AssertionError("expected ResidencyError")
    # Tenants without a region are served anywhere (single-region installs).
    assert eu.load(TENANT).tenant_id == TENANT


def test_publish_cannot_move_a_tenant_into_another_region() -> None:
    us = ResidencyGuard(FilePolicyStore(ROOT / "policies"), "us")
    ps = us.load(CARE).model_dump(mode="json")
    ps["region"] = "eu"
    try:
        us.publish(CARE, ps, "admin@example.com")
    except ResidencyError:
        pass
    else:
        raise AssertionError("expected ResidencyError")
    ps["region"] = "us"
    assert us.publish(CARE, ps, "admin@example.com").version == 2


def test_misdirected_tenant_gets_421(opa_url: str) -> None:
    c = client(opa_url, region="eu")
    r = c.get("/v1/policies", headers=bearer(["admin"], tenant=CARE))
    assert r.status_code == 421
    assert "resident in region 'us'" in r.json()["detail"]
    ok = client(opa_url, region="us").get("/v1/policies", headers=bearer(["admin"], tenant=CARE))
    assert ok.status_code == 200


# ---------------------------------------------------------------- compliance
def test_compliance_evidence_flags_dev_defaults(opa_url: str) -> None:
    c = client(opa_url, dev_login=True)
    r = c.get("/v1/compliance/evidence", headers=ADMIN)
    assert r.status_code == 200, r.text
    body = r.json()
    by_id = {x["control_id"]: x for x in body["controls"]}
    assert by_id["UECP-AUD-01"]["status"] == "pass"
    assert by_id["UECP-AUD-02"]["status"] == "fail"  # no archive configured
    assert by_id["UECP-AUD-03"]["status"] == "fail"  # throwaway signing key
    assert by_id["UECP-IAM-01"]["status"] == "fail"  # dev login on
    assert by_id["UECP-CHG-01"]["status"] == "pass"  # fail closed
    assert by_id["UECP-AUD-01"]["soc2"] == ["CC7.2", "CC7.3"]
    assert sum(body["summary"].values()) == len(body["controls"])


def test_compliance_evidence_with_archive(
    opa_url: str, tmp_path: Path, spec_quote: dict[str, Any]
) -> None:
    c = client(opa_url, archive_uri=f"file://{tmp_path}")
    c.post("/v1/firewall/evaluate", json=spec_quote, headers=bearer(["agent"], email=None))
    c.post("/v1/audit/archive/seal", headers=ADMIN)
    body = c.get("/v1/compliance/evidence", headers=ADMIN).json()
    aud = next(x for x in body["controls"] if x["control_id"] == "UECP-AUD-02")
    assert aud["status"] == "pass", aud
    assert "sealed through seq" in aud["evidence"]


# --------------------------------------------------------------- event feed
def test_audit_event_feed_pages_with_a_cursor(opa_url: str, spec_quote: dict[str, Any]) -> None:
    c = client(opa_url)
    agent = bearer(["agent"], email=None)
    for _ in range(3):
        c.post("/v1/firewall/evaluate", json=spec_quote, headers=agent)
    first = c.get("/v1/audit/events", params={"limit": 2}, headers=ADMIN).json()
    assert [e["seq"] for e in first["events"]] == [1, 2]
    rest = c.get(
        "/v1/audit/events", params={"after_seq": first["next_after_seq"]}, headers=ADMIN
    ).json()
    assert rest["events"][0]["seq"] == 3
    assert rest["events"][0]["prev_hash"] == first["events"][-1]["entry_hash"]
    tail = c.get(
        "/v1/audit/events", params={"after_seq": rest["next_after_seq"]}, headers=ADMIN
    ).json()
    assert tail["events"] == [] and tail["next_after_seq"] == rest["next_after_seq"]


# ---------------------------------------------------------- production guard
def test_production_refuses_dev_defaults(opa_url: str) -> None:
    bad = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret="short",
        dev_login=True,
        environment="production",
    )
    assert len(production_problems(bad)) == 5
    with pytest.raises(RuntimeError, match="UECP_DEV_LOGIN"):
        create_app(bad, vault=InMemoryAuditVault())
    good = Settings(
        opa_url=opa_url,
        database_url="postgresql://x@db/uecp",
        policy_dir=ROOT / "policies",
        token_signing_keys="pem",
        policy_signing_key="pem",
        cors_origins=("https://console.example.com",),
        environment="production",
    )
    assert production_problems(good) == []
    edge = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        token_signing_keys="pem",
        cors_origins=("https://console.example.com",),
        role="edge",
    )
    assert production_problems(edge) == []
