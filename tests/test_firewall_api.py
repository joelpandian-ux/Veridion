from __future__ import annotations

import copy
import statistics
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import ALL, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"
H = bearer(ALL)


def _client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


@pytest.fixture
def client(opa_url: str) -> TestClient:
    return _client(opa_url)


def test_spec_example_is_quarantined(client: TestClient, spec_quote: dict[str, Any]) -> None:
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["deterministic_simulation"] == {
        "gross_revenue_usd": 78750.00,
        "total_landed_cost_usd": 67125.00,
        "projected_gross_margin_pct": 14.76,
        "policy_floor_margin_pct": 22.00,
        "margin_leakage_usd": 5700.00,
        "projected_ar_exposure_usd": 490750.00,
        "credit_utilization_pct": 98.15,
    }
    assert [v["policy_id"] for v in body["violated_policies"]] == ["POL-FIN-BRAND-APEX-04"]
    assert body["violated_policies"][0]["severity"] == "BLOCK_WITH_OVERRIDE"
    assert body["violated_policies"][0]["compiled_rego_ref"].startswith("sha256:")
    assert set(body["policy_checks_passed"]) == {"POL-FIN-CREDIT-01", "POL-FIN-DISC-02"}
    rem = body["remediation_workflow"]
    assert rem["suggested_compliant_unit_price"] == 344.25
    assert rem["routed_to"] == ["regional_vp_finance@example.com", "slack://C04FINANCE"]
    assert rem["approval_ticket_id"].startswith("apr_")
    assert rem["audit_vault_merkle_hash"].startswith("0x")


def test_healthy_quote_is_allowed(client: TestClient, spec_quote: dict[str, Any]) -> None:
    spec_quote["line_items"][0]["proposed_unit_price"] = 360  # 25.4% margin, 14% discount
    spec_quote["counterparty"]["current_ar_exposure_usd"] = 300000
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert r["decision"] == "ALLOW_COMMIT"
    assert r["violated_policies"] == []
    assert r["remediation_workflow"] is None


def test_credit_breach_hard_blocks(client: TestClient, spec_quote: dict[str, Any]) -> None:
    spec_quote["counterparty"]["current_ar_exposure_usd"] = 450000
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert r["decision"] == "HARD_BLOCK"
    assert {v["policy_id"] for v in r["violated_policies"]} == {
        "POL-FIN-BRAND-APEX-04",
        "POL-FIN-CREDIT-01",
    }
    assert r["remediation_workflow"]["approval_ticket_id"] is None


def test_other_brand_not_subject_to_apex_floor(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    spec_quote["brand_context"]["brand_code"] = "VOLT_IND"
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert r["decision"] == "ALLOW_COMMIT"
    assert r["deterministic_simulation"]["policy_floor_margin_pct"] is None


def test_tenant_mismatch_forbidden(client: TestClient, spec_quote: dict[str, Any]) -> None:
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=bearer(ALL, tenant="other"))
    assert r.status_code == 403


def test_invalid_payload_rejected(client: TestClient, spec_quote: dict[str, Any]) -> None:
    del spec_quote["counterparty"]
    assert client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).status_code == 422


def test_opa_down_fails_closed(spec_quote: dict[str, Any]) -> None:
    client = _client("http://127.0.0.1:9")  # nothing listens here
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert r["decision"] == "HARD_BLOCK"
    assert "engine_error" in r


def test_audit_packet_and_chain(client: TestClient, spec_quote: dict[str, Any]) -> None:
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    packet = client.get(f"/v1/audit/packets/{ev['evaluation_id']}", headers=H).json()
    payload = packet["entries"][0]["payload"]
    assert payload["response"]["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert any("gross margin" in line for line in payload["simulation_trace"])
    assert client.get("/v1/audit/packets/nope", headers=H).status_code == 404
    other = bearer(ALL, tenant="someone_else")
    assert client.get(f"/v1/audit/packets/{ev['evaluation_id']}", headers=other).status_code == 404
    verify = client.get("/v1/audit/verify", headers=H).json()
    assert verify["intact"] is True and verify["entries"] == 1


def test_approval_flow(client: TestClient, spec_quote: dict[str, Any]) -> None:
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    assert [t["approval_ticket_id"] for t in client.get("/v1/approvals", headers=H).json()] == [
        ticket
    ]
    body = {"approve": True, "reason": "strategic"}
    r = client.post(f"/v1/approvals/{ticket}/decision", json=body, headers=H)
    assert r.status_code == 200 and r.json()["status"] == "APPROVED"
    assert client.post(f"/v1/approvals/{ticket}/decision", json=body, headers=H).status_code == 409
    packet = client.get(f"/v1/audit/packets/{ev['evaluation_id']}", headers=H).json()
    assert [e["kind"] for e in packet["entries"]] == ["firewall.evaluation", "approval.decision"]
    assert client.get("/v1/audit/verify", headers=H).json()["intact"] is True


def test_p95_latency_under_budget(client: TestClient, spec_quote: dict[str, Any]) -> None:
    """NFR-01: < 250 ms p95 (measured end to end through the HTTP stack)."""
    samples = []
    for i in range(200):
        q = copy.deepcopy(spec_quote)
        q["line_items"][0]["proposed_unit_price"] = 300 + i % 80
        t0 = time.perf_counter()
        assert client.post("/v1/firewall/evaluate", json=q, headers=H).status_code == 200
        samples.append((time.perf_counter() - t0) * 1000)
    p95 = statistics.quantiles(samples, n=20)[18]
    assert p95 < 250, f"p95 {p95:.1f} ms"
