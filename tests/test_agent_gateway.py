"""The MCP server wrapper: agent tool calls reach the target system only through UECP."""

from __future__ import annotations

import asyncio
import copy
from pathlib import Path
from typing import Any

import pytest
from conftest import TEST_SECRET, bearer
from fastapi.testclient import TestClient
from mcp import Client

from uecp.agent_gateway import GatewayTools, SandboxExecutor, UecpClient, build_server
from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings

ROOT = Path(__file__).resolve().parents[1]
APPROVER = "global_supply_chain_vp@example.com"


@pytest.fixture
def api(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


def gateway(api: TestClient, mode: str = "AUTONOMOUS_L3") -> tuple[GatewayTools, SandboxExecutor]:
    r = api.post(
        "/v1/clients",
        json={"name": "procurement agent", "roles": ["agent"]},
        headers=bearer(["admin"], "it@example.com"),
    )
    creds = r.json()
    client = UecpClient("http://testserver", creds["client_id"], creds["client_secret"], http=api)
    sandbox = SandboxExecutor()
    return GatewayTools(client, sandbox, "sap_joule_procurement_bot", mode), sandbox


STO = {
    "supplying_plant": "PL_DE_01",
    "receiving_plant": "PL_IN_04",
    "uecp_sku_id": "sku_ind_valve_404",
    "quantity": 1200,
    "transfer_price_usd": 270.00,
}


def packet(api: TestClient, evaluation_id: str) -> list[str]:
    r = api.get(f"/v1/audit/packets/{evaluation_id}", headers=bearer(["auditor"]))
    return [e["kind"] for e in r.json()["entries"]]


def test_allowed_write_runs_with_adjusted_price_and_is_linked_in_audit(api: TestClient) -> None:
    tools, sandbox = gateway(api)
    out = tools.call("erp_create_intercompany_sto", STO)
    assert out["status"] == "committed"
    assert out["decision"] == "ALLOW_COMMIT"
    # The target system got the arm's-length price, not the agent's 270.00.
    assert sandbox.writes[0]["arguments"]["transfer_price_usd"] == 284.61
    assert "adjustment_reason" not in sandbox.writes[0]["arguments"]
    assert sandbox.writes[0]["idempotency_key"] == out["idempotency_key"]
    assert packet(api, out["evaluation_id"]) == [
        "mcp.tool_intercept",
        "write.compensation_available",
        "write.executed",
    ]


def test_retry_does_not_write_twice(api: TestClient) -> None:
    tools, sandbox = gateway(api)
    first = tools.call("erp_create_intercompany_sto", STO)
    second = tools.call("erp_create_intercompany_sto", STO)
    assert first["idempotency_key"] == second["idempotency_key"]
    assert second["receipt"]["deduplicated"] is True
    assert len(sandbox.writes) == 1


def test_quarantined_write_waits_for_approval_then_runs(api: TestClient) -> None:
    tools, sandbox = gateway(api)
    out = tools.call(
        "erp_create_intercompany_sto", {**STO, "quantity": 3900, "transfer_price_usd": 290}
    )
    assert out["status"] == "pending_approval"
    ticket = out["approval_ticket_id"]
    assert APPROVER in out["routed_to"]
    assert sandbox.writes == []
    assert tools.check_approval(ticket)["status"] == "pending_approval"

    r = api.post(
        f"/v1/approvals/{ticket}/decision",
        json={"approve": True, "reason": "plant IN_04 line-down"},
        headers=bearer(["approver"], APPROVER),
    )
    assert r.status_code == 200
    done = tools.check_approval(ticket)
    assert done["status"] == "committed" and done["decided_by"] == APPROVER
    assert len(sandbox.writes) == 1
    # Checking again does not write again.
    assert tools.check_approval(ticket)["status"] == "approved_not_held_here"
    assert len(sandbox.writes) == 1
    assert "write.executed" in packet(api, out["evaluation_id"])


def test_rejected_write_never_runs(api: TestClient) -> None:
    tools, sandbox = gateway(api)
    out = tools.call(
        "erp_create_intercompany_sto", {**STO, "quantity": 3900, "transfer_price_usd": 290}
    )
    api.post(
        f"/v1/approvals/{out['approval_ticket_id']}/decision",
        json={"approve": False},
        headers=bearer(["approver"], APPROVER),
    )
    assert tools.check_approval(out["approval_ticket_id"])["status"] == "rejected"
    assert sandbox.writes == []


def test_hard_blocked_quote_is_not_written(api: TestClient, spec_quote: dict[str, Any]) -> None:
    tools, sandbox = gateway(api)
    quote = copy.deepcopy(spec_quote)
    quote["counterparty"]["current_ar_exposure_usd"] = 450000  # over the credit limit
    out = tools.call("crm_commit_quote", quote)
    assert out["status"] == "blocked"
    assert out["decision"] == "HARD_BLOCK"
    assert sandbox.writes == []


def test_execution_report_refused_for_unapproved_evaluation(api: TestClient) -> None:
    tools, _ = gateway(api)
    out = tools.call(
        "erp_create_intercompany_sto", {**STO, "quantity": 3900, "transfer_price_usd": 290}
    )
    r = api.post(
        f"/v1/mcp/executions/{out['evaluation_id']}",
        json={"tool": "x", "idempotency_key": out["idempotency_key"], "receipt": {}},
        headers=bearer(["agent"], None),
    )
    assert r.status_code == 409


def test_mcp_protocol_round_trip(api: TestClient) -> None:
    tools, sandbox = gateway(api)
    server = build_server(tools)

    async def run() -> tuple[list[str], dict[str, Any]]:
        async with Client(server) as c:
            listed = await c.list_tools()
            res = await c.call_tool("erp_create_intercompany_sto", STO)
            assert res.structured_content is not None
            return sorted(t.name for t in listed.tools), res.structured_content

    names, result = asyncio.run(run())
    assert names == [
        "check_approval",
        "commerce_publish_promotion",
        "crm_commit_quote",
        "crm_sync_patient_record",
        "erp_create_intercompany_sto",
        "erp_create_purchase_order",
        "erp_transfer_stock",
        "plm_release_eco",
    ]
    assert result["status"] == "committed"
    assert len(sandbox.writes) == 1


def test_allowed_quote_write_is_linked_in_audit(
    api: TestClient, spec_quote: dict[str, Any]
) -> None:
    tools, sandbox = gateway(api, "AUTONOMOUS_L3")
    quote = copy.deepcopy(spec_quote)
    quote["line_items"][0]["proposed_unit_price"] = 360.00  # above the 22% floor
    quote["counterparty"]["current_ar_exposure_usd"] = 100000
    out = tools.call("crm_commit_quote", quote)
    assert out["status"] == "committed", out
    assert len(sandbox.writes) == 1
    assert packet(api, out["evaluation_id"]) == [
        "firewall.evaluation",
        "write.compensation_available",
        "write.executed",
    ]
