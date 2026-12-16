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

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"
H = bearer(ALL)


@pytest.fixture
def client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


def test_active_policy_set(client: TestClient) -> None:
    body = client.get("/v1/policies", headers=H).json()
    assert body["version"] == 2
    assert body["rego_ref"].startswith("sha256:")
    assert {p["policy_id"] for p in body["policies"]} >= {"POL-FIN-BRAND-APEX-04"}
    assert client.get("/v1/policies", headers=bearer(ALL, tenant="nobody")).status_code == 404


def test_publish_changes_enforcement_and_can_roll_back(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    current = client.get("/v1/policies", headers=H).json()
    draft = copy.deepcopy(current)
    for p in draft["policies"]:
        if p["policy_id"] == "POL-FIN-BRAND-APEX-04":
            p["params"]["min_margin_pct"] = 12  # loosen the floor below 14.76%
    r = client.post(
        "/v1/policies",
        json={"published_by": "cfo@example.com", "note": "Q1 promo", "policy_set": draft},
        headers=H,
    )
    assert r.status_code == 200, r.text
    assert r.json()["version"] == 3 and r.json()["active"] is True

    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert ev["decision"] == "ALLOW_COMMIT"

    versions = client.get("/v1/policies/versions", headers=H).json()
    assert [(v["version"], v["active"]) for v in versions] == [(3, True), (2, False)]

    r = client.post(
        "/v1/policies/versions/2/activate", params={"activated_by": "cfo@example.com"}, headers=H
    )
    assert r.status_code == 200
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    assert ev["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert client.get("/v1/audit/verify", headers=H).json()["intact"] is True


def test_publish_rejects_invalid_and_duplicate_policies(client: TestClient) -> None:
    current = client.get("/v1/policies", headers=H).json()
    bad = copy.deepcopy(current)
    bad["policies"][0]["severity"] = "MAYBE"
    r = client.post("/v1/policies", json={"published_by": "x", "policy_set": bad}, headers=H)
    assert r.status_code == 422
    dup = copy.deepcopy(current)
    dup["policies"].append(dup["policies"][0])
    r = client.post("/v1/policies", json={"published_by": "x", "policy_set": dup}, headers=H)
    assert r.status_code == 422 and "duplicate" in r.text


def test_activate_unknown_version(client: TestClient) -> None:
    r = client.post("/v1/policies/versions/99/activate", params={"activated_by": "x"}, headers=H)
    assert r.status_code == 404


def test_evaluations_list(client: TestClient, spec_quote: dict[str, Any]) -> None:
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=H)
    client.post(
        "/v1/mcp/tool-intercept",
        json={
            "mcp_session_id": "s",
            "agent_identity": "sap_joule_procurement_bot",
            "target_tool": "sap_s4hana.create_intercompany_sto",
            "tool_arguments": {
                "supplying_plant": "PL_DE_01",
                "receiving_plant": "PL_IN_04",
                "uecp_sku_id": "sku_ind_valve_404",
                "quantity": 1200,
                "transfer_price_usd": 270,
            },
            "execution_mode": "AUTONOMOUS_L3",
        },
        headers=H,
    )
    rows = client.get("/v1/evaluations", headers=H).json()
    assert [r["kind"] for r in rows] == ["mcp.tool_intercept", "firewall.evaluation"]
    sto, quote = rows
    assert sto["title"].startswith("Transfer 1200 x sku_ind_valve_404")
    assert sto["adjusted_arguments"]["transfer_price_usd"] == 284.61
    assert quote["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert quote["margin_pct"] == 14.76
    assert quote["approval_ticket_id"].startswith("apr_")
    assert len(client.get("/v1/evaluations?limit=1", headers=H).json()) == 1


def test_approvals_filter_by_status(client: TestClient, spec_quote: dict[str, Any]) -> None:
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=H)
    assert len(client.get("/v1/approvals?status=PENDING", headers=H).json()) == 1
    assert client.get("/v1/approvals?status=APPROVED", headers=H).json() == []


def test_cors_allows_console_origin(client: TestClient) -> None:
    r = client.options(
        "/v1/evaluations",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization",
        },
    )
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000"
