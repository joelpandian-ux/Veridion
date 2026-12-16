from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from conftest import ALL, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings
from uecp.firewall.mcp import effective_autonomy
from uecp.firewall.service import Autonomy

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"
H = bearer(ALL)
URL = "/v1/mcp/tool-intercept"


@pytest.fixture
def client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


def sto(mode: str = "AUTONOMOUS_L3", **overrides: Any) -> dict[str, Any]:
    """The CDM v1.2 section 2.2 example request."""
    args = {
        "supplying_plant": "PL_DE_01",
        "receiving_plant": "PL_IN_04",
        "uecp_sku_id": "sku_ind_valve_404",
        "quantity": 1200,
        "transfer_price_usd": 270.00,
    }
    args.update(overrides)
    return {
        "mcp_session_id": "sess_agent_procure_09",
        "agent_identity": "sap_joule_procurement_bot",
        "target_tool": "sap_s4hana.create_intercompany_sto",
        "tool_arguments": args,
        "execution_mode": mode,
    }


def quote_call(spec_quote: dict[str, Any], mode: str) -> dict[str, Any]:
    return {
        "mcp_session_id": "sess_sales_01",
        "agent_identity": "salesforce_quote_negotiator_v3",
        "target_tool": "crm.commit_quote",
        "tool_arguments": spec_quote,
        "execution_mode": mode,
    }


def test_sto_spec_example_auto_adjusts_transfer_price(client: TestClient) -> None:
    r = client.post(URL, json=sto(), headers=H)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "ALLOW_COMMIT"
    assert body["autonomy_level"] == "L3"
    # Standard cost 268.50 x 1.06 = 284.61. (The spec example shows 284.60,
    # which implies a cost of ~268.49; our reference cost is 268.50.)
    assert body["adjusted_arguments"]["transfer_price_usd"] == 284.61
    assert "POL-TAX-OECD-TP-02" in body["adjusted_arguments"]["adjustment_reason"]
    assert set(body["policy_checks_passed"]) == {"POL-TAX-OECD-TP-02", "POL-MFG-SAFETY-STOCK-01"}
    assert body["idempotency_key"].startswith("idem_")
    assert body["rollback_compensation_token"].startswith("rbk_")


def test_idempotency_key_is_stable_across_retries(client: TestClient) -> None:
    a = client.post(URL, json=sto(), headers=H).json()["idempotency_key"]
    b = client.post(URL, json=sto(), headers=H).json()["idempotency_key"]
    c = client.post(URL, json=sto(quantity=1201), headers=H).json()["idempotency_key"]
    assert a == b != c


def test_sto_below_safety_stock_needs_approval(client: TestClient) -> None:
    body = client.post(URL, json=sto(quantity=3900, transfer_price_usd=290), headers=H).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert [v["policy_id"] for v in body["violated_policies"]] == ["POL-MFG-SAFETY-STOCK-01"]
    assert body["remediation_workflow"]["routed_to"] == ["global_supply_chain_vp@example.com"]
    assert body["rollback_compensation_token"] is None


def test_l3_value_limit_drops_to_l2(client: TestClient) -> None:
    # 2000 x 290 = 580,000 > the tool's 500,000 L3 limit
    body = client.post(URL, json=sto(quantity=2000, transfer_price_usd=290), headers=H).json()
    assert body["autonomy_level"] == "L2"
    assert body["policy_decision"] == "ALLOW_COMMIT"
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"


def test_draft_mode_always_needs_approval(client: TestClient) -> None:
    body = client.post(URL, json=sto("DRAFT_L2"), headers=H).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["remediation_workflow"]["routed_to"] == ["global_supply_chain_vp@example.com"]


def test_shadow_mode_never_blocks_but_reports(client: TestClient) -> None:
    body = client.post(URL, json=sto("SHADOW_L1", quantity=3900), headers=H).json()
    assert body["decision"] == "ALLOW_COMMIT"
    assert body["policy_decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["autonomy_level"] == "L1"


def test_unknown_tool_is_refused(client: TestClient) -> None:
    req = sto()
    req["target_tool"] = "sap_s4hana.change_vendor_bank_account"
    body = client.post(URL, json=req, headers=H).json()
    assert body["decision"] == "HARD_BLOCK"
    assert "not registered" in body["reason"]


def test_bad_tool_arguments_rejected(client: TestClient) -> None:
    req = sto()
    del req["tool_arguments"]["quantity"]
    assert client.post(URL, json=req, headers=H).status_code == 422


def test_quote_tool_goes_through_margin_firewall(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    body = client.post(URL, json=quote_call(spec_quote, "AUTONOMOUS_L3"), headers=H).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["deterministic_simulation"]["projected_gross_margin_pct"] == 14.76
    assert body["remediation_workflow"]["suggested_compliant_unit_price"] == 344.25


def test_clean_quote_in_draft_mode_routes_to_sales_ops(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    q = copy.deepcopy(spec_quote)
    q["line_items"][0]["proposed_unit_price"] = 360
    q["counterparty"]["current_ar_exposure_usd"] = 300000
    # 250 x 360 = 90,000: under the quote tool's 250,000 L3 limit
    body = client.post(URL, json=quote_call(q, "DRAFT_L2"), headers=H).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["remediation_workflow"]["routed_to"] == ["sales_ops@example.com"]
    l3 = client.post(URL, json=quote_call(q, "AUTONOMOUS_L3"), headers=H).json()
    assert l3["decision"] == "ALLOW_COMMIT"
    assert l3["rollback_compensation_token"].startswith("rbk_")


def test_quote_tool_tenant_mismatch(client: TestClient, spec_quote: dict[str, Any]) -> None:
    spec_quote["tenant_id"] = "someone_else"
    r = client.post(URL, json=quote_call(spec_quote, "AUTONOMOUS_L3"), headers=H)
    assert r.status_code == 422


def test_rollback_plan_recorded_once(client: TestClient) -> None:
    token = client.post(URL, json=sto(), headers=H).json()["rollback_compensation_token"]
    r = client.post(f"/v1/writes/rollback/{token}", headers=H)
    assert r.status_code == 200
    assert r.json()["status"] == "PLANNED"
    assert r.json()["compensation"]["tool"] == "sap_s4hana.cancel_intercompany_sto"
    assert client.post(f"/v1/writes/rollback/{token}", headers=H).status_code == 409
    assert client.post("/v1/writes/rollback/rbk_nope", headers=H).status_code == 404
    assert client.get("/v1/audit/verify", headers=H).json()["intact"] is True


def test_effective_autonomy() -> None:
    from decimal import Decimal

    assert effective_autonomy(Autonomy.L3, Autonomy.L2, Decimal(1), None) == Autonomy.L2
    assert effective_autonomy(Autonomy.L1, Autonomy.L3, Decimal(1), None) == Autonomy.L1
    assert effective_autonomy(Autonomy.L3, Autonomy.L3, Decimal(10), Decimal(5)) == Autonomy.L2
