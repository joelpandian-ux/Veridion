"""Phase 6: Manufacturing pack (ECO pre-flight, missed rebates, shortage rebalancing)."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import TENANT, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings
from uecp.manufacturing import EcoArgs, missed_rebates, simulate_eco
from uecp.manufacturing.rebates import rebate_pct
from uecp.reference import ReferenceDataError, ReferenceStore

ROOT = Path(__file__).resolve().parents[1]
REF = ReferenceStore(ROOT / "fixtures" / "reference")
AGENT = bearer(["agent"], email=None)
ADMIN = bearer(["admin"])
PLANTS = ["PL_DE_01", "PL_IN_04", "PL_US_02"]


@pytest.fixture
def client(opa_url: str) -> TestClient:
    s = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(s, vault=InMemoryAuditVault()))


def eco(old: str = "sku_fastener_m12_a", mode: str = "AUTONOMOUS_L3") -> dict[str, Any]:
    return {
        "mcp_session_id": "sess_plm_01",
        "agent_identity": "agent:plm-release-bot",
        "target_tool": "plm.release_eco",
        "execution_mode": mode,
        "tool_arguments": {
            "eco_number": "ECO-2026-0412",
            "parent_sku_id": "sku_pump_assy_900",
            "old_component": old,
            "new_component": "sku_fastener_m12_b",
            "effective_date": date.today().isoformat(),
            "plants": PLANTS,
        },
    }


# --------------------------------------------------------------- simulation
def test_eco_simulation_matches_the_playbook() -> None:
    args = EcoArgs.model_validate(eco()["tool_arguments"])
    sim = simulate_eco(TENANT, args, REF)
    assert sim["safety_critical"] is False
    de = next(p for p in sim["plants"] if p["plant"] == "PL_DE_01")
    # Playbook: ~$185k of the old fastener on hand in Germany, 3 open POs.
    assert de["stock_value_usd"] == 185010.0
    assert de["open_pos"] == ["450001731", "450001732", "450001733"]
    assert de["days_of_stock"] == 35  # 4200 / 120 per day
    assert de["proposed_action"] == "hold_until_stock_consumed"
    assert de["proposed_effective_date"] == (date.today() + timedelta(days=35)).isoformat()
    india = next(p for p in sim["plants"] if p["plant"] == "PL_IN_04")
    assert india["proposed_action"] == "cut_over"
    assert sim["plants_with_stock"] == ["PL_DE_01", "PL_US_02"]


def test_eco_unknown_component_is_reference_error() -> None:
    args = EcoArgs.model_validate(eco("sku_not_in_bom")["tool_arguments"])
    with pytest.raises(ReferenceDataError):
        simulate_eco(TENANT, args, REF)


# ------------------------------------------------------------------ gateway
def test_eco_release_is_quarantined_with_phased_cutover(client: TestClient) -> None:
    r = client.post("/v1/mcp/tool-intercept", json=eco(), headers=AGENT)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert [v["policy_id"] for v in body["violated_policies"]] == ["POL-MFG-ECO-BURN-02"]
    assert body["remediation_workflow"]["routed_to"] == ["global_supply_chain_vp@example.com"]
    proposed = body["proposed_arguments"]
    assert proposed["cancel_purchase_orders"] == ["450001731", "450001732", "450001733"]
    assert proposed["effective_dates"]["PL_IN_04"] == date.today().isoformat()
    assert body["rollback_compensation_token"] is None
    assert body["audit_vault_entry_hash"].startswith("0x")


def test_safety_critical_component_cuts_over_and_quarantines(client: TestClient) -> None:
    r = client.post("/v1/mcp/tool-intercept", json=eco("sku_seal_ring_7"), headers=AGENT)
    body = r.json()
    assert body["decision"] == "ALLOW_COMMIT", body
    assert body["violated_policies"] == []
    assert sorted(body["proposed_arguments"]["quarantine_old_stock_at"]) == PLANTS
    assert body["rollback_compensation_token"].startswith("rbk_")


def test_shadow_mode_never_stops_the_eco(client: TestClient) -> None:
    body = client.post("/v1/mcp/tool-intercept", json=eco(mode="SHADOW_L1"), headers=AGENT).json()
    assert body["decision"] == "ALLOW_COMMIT"
    assert body["policy_decision"] == "QUARANTINE_APPROVAL_REQUIRED"


def test_eco_what_if_endpoint(client: TestClient) -> None:
    r = client.post("/v1/manufacturing/eco/simulate", json=eco()["tool_arguments"], headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["total_stock_value_usd"] == 185010.0 + 300 * 44.05
    bad = client.post(
        "/v1/manufacturing/eco/simulate", json=eco("nope")["tool_arguments"], headers=ADMIN
    )
    assert bad.status_code == 404


# ------------------------------------------------------------------ rebates
def test_rebate_tiers() -> None:
    tiers = [{"min_spend_usd": 0, "rebate_pct": 0}, {"min_spend_usd": 100, "rebate_pct": 5}]
    from decimal import Decimal

    assert rebate_pct(Decimal(99), tiers) == 0
    assert rebate_pct(Decimal(100), tiers) == 5


def test_missed_rebate_across_subsidiaries(client: TestClient) -> None:
    r = client.post("/v1/manufacturing/rebates", json={"sample": True}, headers=ADMIN)
    assert r.status_code == 200, r.text
    body = r.json()
    top = body["suppliers"][0]
    assert top["subsidiaries"] == ["DE01", "IN04", "MX01", "US02"]
    assert top["combined_spend_usd"] == 10_250_000
    assert top["consolidated_tier_pct"] == 7
    # 4.2M and 2.9M earn 3% each separately (213k); combined 10.25M earns 7% (717.5k).
    assert top["missed_rebate_usd"] == 504_500
    assert body["total_missed_rebate_usd"] == 504_500


def test_rebates_without_input_is_422(client: TestClient) -> None:
    assert client.post("/v1/manufacturing/rebates", json={}, headers=ADMIN).status_code == 422


def test_missed_rebates_name_match_only_goes_to_review() -> None:
    vendors = [
        {
            "system": "sap",
            "subsidiary": "A",
            "vendor_id": "1",
            "name": "Acme Bolts",
            "annual_spend_usd": 10,
        },
        {
            "system": "ns",
            "subsidiary": "B",
            "vendor_id": "2",
            "name": "Zenith Optics",
            "annual_spend_usd": 10,
        },
    ]
    out = missed_rebates(vendors, {})
    assert len(out["suppliers"]) == 2
    assert out["total_missed_rebate_usd"] == 0


# ---------------------------------------------------------------- rebalance
def test_rebalancing_moves_spare_stock_at_arms_length(client: TestClient) -> None:
    r = client.get("/v1/manufacturing/rebalance", headers=ADMIN)
    assert r.status_code == 200
    body = r.json()
    assert body["transfer_markup_pct"] == 6
    seal = [p for p in body["proposals"] if p["uecp_sku_id"] == "sku_seal_ring_7"]
    assert seal == [
        {
            "uecp_sku_id": "sku_seal_ring_7",
            "supplying_plant": "PL_DE_01",
            "receiving_plant": "PL_IN_04",
            "quantity": 110.0,
            "transfer_price_usd": 13.15,  # 12.40 x 1.06, rounded up
            "tool": "sap_s4hana.create_intercompany_sto",
        }
    ]
    valve = [p for p in body["proposals"] if p["uecp_sku_id"] == "sku_ind_valve_404"]
    assert {p["receiving_plant"] for p in valve} == {"PL_IN_04", "PL_US_02"}
    assert all(p["supplying_plant"] == "PL_DE_01" for p in valve)


def test_proposed_transfer_passes_the_firewall(client: TestClient) -> None:
    prop = next(
        p
        for p in client.get("/v1/manufacturing/rebalance", headers=ADMIN).json()["proposals"]
        if p["uecp_sku_id"] == "sku_seal_ring_7"
    )
    args = {
        k: prop[k]
        for k in (
            "supplying_plant",
            "receiving_plant",
            "uecp_sku_id",
            "quantity",
            "transfer_price_usd",
        )
    }
    r = client.post(
        "/v1/mcp/tool-intercept",
        json={
            "mcp_session_id": "s1",
            "agent_identity": "agent:rebalancer",
            "target_tool": "sap_s4hana.create_intercompany_sto",
            "execution_mode": "AUTONOMOUS_L3",
            "tool_arguments": args,
        },
        headers=AGENT,
    )
    assert r.json()["decision"] == "ALLOW_COMMIT", r.json()
