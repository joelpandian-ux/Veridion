"""Phase 4: entity resolution, lineage, variance to cause, rollback execution, audit export."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import ALL, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.agent_gateway import GatewayTools, SandboxExecutor, UecpClient
from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.audit.export import check_export
from uecp.cdm import CommercialQuote
from uecp.config import Settings
from uecp.entities import SourceRecord, name_similarity, normalise_name, resolve
from uecp.variance import QuoteFact, explain_variance

ROOT = Path(__file__).resolve().parents[1]
H = bearer(ALL)
ADMIN = bearer(["policy_admin", "viewer"], "data.steward@example.com")
AUDITOR = bearer(["auditor"], "auditor@example.com")
FIN_VP = "regional_vp_finance@example.com"


# ------------------------------------------------------------ entity resolution
def R(vendor: str, nid: str, name: str, country: str | None = None, **keys: str) -> SourceRecord:
    return SourceRecord(vendor, "prd", nid, name, keys, country)


def test_name_normalisation() -> None:
    assert normalise_name("ACME Industrial Valves, Inc.") == "acme industrial valves"
    assert normalise_name("Müller & Söhne GmbH") == "muller and sohne"
    assert name_similarity("Acme Industrial Valves Inc", "ACME INDUSTRIAL VALVES") == 1.0
    assert name_similarity("Acme Valves", "Globex Pumps") < 0.5


def test_resolution_strong_keys_names_and_vetoes() -> None:
    recs = [
        R("salesforce", "001A", "Acme Industrial Valves, Inc.", "US", tax_id_hash="tok_a"),
        R("sap", "100200", "ACME INDUSTRIAL VALVES", "US"),
        R("odoo", "9", "Acme Ind. Valve Company", "US", tax_id_hash="tok_a"),
        R("salesforce", "001B", "Acme Industrial Valves GmbH", "DE", tax_id_hash="tok_b"),
        R("sap", "300400", "Globex Pumps Pvt Ltd", "IN"),
        R("salesforce", "001C", "Globex Pumping Solutions", "IN"),
    ]
    res = resolve("party", recs)
    groups = {frozenset(m.native_id for m in g.members) for g in res.golden}
    assert frozenset({"001A", "100200", "9"}) in groups  # tax id + exact name
    assert frozenset({"001B"}) in groups  # different tax id vetoes the merge
    # A weaker name match goes to review instead of merging.
    assert any({q.a, q.b} == {"sap/prd/300400", "salesforce/prd/001C"} for q in res.review)
    # A reviewer's confirmation merges it; ids of existing groups are kept.
    prev = res.crosswalk()
    res2 = resolve(
        "party", recs, decisions={("sap/prd/300400", "salesforce/prd/001C"): True}, existing=prev
    )
    g = next(g for g in res2.golden if any(m.native_id == "300400" for m in g.members))
    assert {m.native_id for m in g.members} == {"300400", "001C"}
    assert g.uecp_id in {prev["sap/prd/300400"], prev["salesforce/prd/001C"]}
    assert res2.crosswalk()["salesforce/prd/001A"] == prev["salesforce/prd/001A"]
    assert res2.review == []
    # A reviewer's rejection blocks even an exact-name match.
    twins = [R("sf", "1", "Apex Supply", "US"), R("sap", "2", "APEX SUPPLY", "US")]
    assert len(resolve("party", twins).golden) == 1
    no = resolve("party", twins, decisions={("sap/prd/2", "sf/prd/1"): False})
    assert len(no.golden) == 2


def test_sku_resolution_by_gtin_padding() -> None:
    recs = [
        R("sf", "VALVE-404", "Industrial valve 404", gtin="00812345678905"),
        R("sap", "MAT-404", "VALVE IND 404 DN50", gtin="812345678905"),
    ]
    res = resolve("sku", recs)
    assert len(res.golden) == 1 and res.golden[0].uecp_id.startswith("sku_")


# ------------------------------------------------------------------ variance
def q(
    spec: dict[str, Any],
    nid: str,
    sku: str,
    qty: float,
    price: float,
    cost: float,
    agent: str = "bot",
) -> CommercialQuote:
    d = copy.deepcopy(spec)
    d["source_system"]["native_id"] = nid
    d["line_items"][0].update(
        uecp_sku_id=sku, qty=qty, proposed_unit_price=price, erp_landed_cost_unit=cost
    )
    d["actor_context"]["agent_id"] = agent
    return CommercialQuote.model_validate(d)


def test_variance_effects_add_up_exactly(spec_quote: dict[str, Any]) -> None:
    base = [
        QuoteFact(q(spec_quote, "a", "A", 100, 400, 268.5)),
        QuoteFact(q(spec_quote, "b", "B", 50, 100, 60, "bob")),
        QuoteFact(q(spec_quote, "x", "X", 10, 10, 5, "bob")),
    ]
    cur = [
        QuoteFact(
            q(spec_quote, "c", "A", 150, 350, 270),
            "QUARANTINE_APPROVAL_REQUIRED",
            True,
            ("POL-FIN-BRAND-APEX-04",),
        ),
        QuoteFact(q(spec_quote, "d", "B", 80, 100, 60, "bob")),
        QuoteFact(q(spec_quote, "e", "N", 5, 20, 10, "bob")),
        QuoteFact(q(spec_quote, "f", "A", 10, 1, 1), "HARD_BLOCK"),
        QuoteFact(q(spec_quote, "g", "A", 10, 1, 1), "QUARANTINE_APPROVAL_REQUIRED", False),
    ]
    r = explain_variance(base, cur)
    assert r["base"]["margin_usd"] == 15200.0
    assert r["current"]["margin_usd"] == 15250.0
    assert r["change_usd"] == 50.0
    assert sum(r["effects"].values()) == pytest.approx(50.0)
    assert r["unexplained_usd"] == 0.0
    assert r["effects"]["price_usd"] == -7500.0  # 150 x (350 - 400)
    assert r["effects"]["cost_usd"] == -225.0  # -150 x (270 - 268.5)
    assert r["price_effect_by_cause"][0] == {
        "key": "approved override of POL-FIN-BRAND-APEX-04",
        "price_effect_usd": -7500.0,
    }
    assert r["price_effect_by_actor"][0]["key"] == "bot"
    assert r["excluded_quotes"]["current"] == 2


# ------------------------------------------------------------------------ API
@pytest.fixture
def client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


def test_entities_api_resolve_review_and_crosswalk(client: TestClient) -> None:
    recs = [
        {
            "vendor": "salesforce",
            "native_id": "001A",
            "name": "Acme Industrial Valves, Inc.",
            "country": "US",
            "keys": {"tax_id": "98-1110001"},
        },
        {
            "vendor": "sap",
            "native_id": "100200",
            "name": "ACME INDUSTRIAL VALVES",
            "country": "US",
            "keys": {"tax_id": "98 1110001".replace(" ", "-")},
        },
        {"vendor": "sap", "native_id": "300400", "name": "Globex Pumps Pvt Ltd", "country": "IN"},
    ]
    r = client.post(
        "/v1/entities/resolve", json={"kind": "party", "records": recs[:2]}, headers=ADMIN
    )
    assert r.status_code == 200, r.text
    assert "98-1110001" not in r.text  # raw tax ids never come back or get stored
    assert r.json()["result"]["summary"] == {
        "source_records": 2,
        "golden_records": 1,
        "merged": 1,
        "needs_review": 0,
    }
    # Adding a record keeps earlier ones and their golden ids.
    first = client.get("/v1/entities/party/crosswalk", headers=AUDITOR).json()
    r = client.post(
        "/v1/entities/resolve",
        json={
            "kind": "party",
            "records": [
                recs[2],
                {
                    "vendor": "salesforce",
                    "native_id": "001C",
                    "name": "Globex Pumping Solutions",
                    "country": "IN",
                },
            ],
        },
        headers=ADMIN,
    )
    body = r.json()["result"]
    assert body["summary"]["source_records"] == 4
    [pending] = body["review"]
    cw = client.get("/v1/entities/party/crosswalk", headers=AUDITOR).json()
    assert cw["salesforce/default/001A"] == first["salesforce/default/001A"]
    r = client.post(
        "/v1/entities/party/review",
        json={"a": pending["a"], "b": pending["b"], "same": True},
        headers=ADMIN,
    )
    assert r.json()["result"]["summary"]["golden_records"] == 2
    sf = client.get("/v1/entities/party/crosswalk?vendor=salesforce", headers=AUDITOR).json()
    assert set(sf) == {"001A", "001C"}
    assert (
        client.post(
            "/v1/entities/party/review", json={"a": "x", "b": "y", "same": True}, headers=ADMIN
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/v1/entities/resolve", json={"kind": "party", "records": recs}, headers=AUDITOR
        ).status_code
        == 403
    )
    assert client.get("/v1/entities/sku", headers=AUDITOR).status_code == 404


def test_lineage_of_an_approved_override(client: TestClient, spec_quote: dict[str, Any]) -> None:
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    client.post(
        f"/v1/approvals/{ticket}/decision",
        json={"approve": True, "reason": "Q4 deal"},
        headers=bearer(["approver"], FIN_VP),
    )
    g = client.get(f"/v1/lineage/{ev['evaluation_id']}", headers=AUDITOR).json()
    nodes = {n["id"]: n for n in g["nodes"]}
    edges = {(e["source"], e["relation"], e["target"]) for e in g["edges"]}
    eid = f"eval:{ev['evaluation_id']}"
    assert (
        "source:salesforce_cpq/na-prod-01/Q-904821",
        "mapped_to",
        f"event:{spec_quote['uecp_event_id']}",
    ) in edges
    assert ("actor:salesforce_quote_negotiator_v3", "requested", eid) in edges
    assert ("policy:POL-FIN-BRAND-APEX-04", "violated", eid) in edges
    assert ("policy:POL-FIN-CREDIT-01", "passed", eid) in edges
    assert (eid, "opened", f"ticket:{ticket}") in edges
    assert nodes[f"decision:{ticket}"]["detail"]["decided_by"] == FIN_VP
    assert nodes[eid]["entry_hash"].startswith("0x")
    assert client.get("/v1/lineage/eval_nope", headers=AUDITOR).status_code == 404


def test_rollback_requested_in_uecp_is_executed_by_gateway(client: TestClient) -> None:
    creds = client.post(
        "/v1/clients",
        json={"name": "erp agent", "roles": ["agent"]},
        headers=bearer(["admin"], "it@example.com"),
    ).json()
    uecp = UecpClient("http://testserver", creds["client_id"], creds["client_secret"], http=client)
    sandbox = SandboxExecutor()
    tools = GatewayTools(uecp, sandbox, "sap_joule_procurement_bot", "AUTONOMOUS_L3")
    out = tools.call(
        "erp_create_intercompany_sto",
        {
            "supplying_plant": "PL_DE_01",
            "receiving_plant": "PL_IN_04",
            "uecp_sku_id": "sku_ind_valve_404",
            "quantity": 1200,
            "transfer_price_usd": 290.0,
        },
    )
    token = out["rollback_compensation_token"]
    assert tools.run_rollbacks() == []  # nothing requested yet
    assert (
        client.get(f"/v1/writes/rollback/{token}", headers=AUDITOR).json()["status"] == "AVAILABLE"
    )
    assert client.post(f"/v1/writes/rollback/{token}", headers=H).json()["status"] == "PLANNED"
    [done] = tools.run_rollbacks()
    assert done["success"] is True
    assert sandbox.writes[-1]["tool"] == "sap_s4hana.cancel_intercompany_sto"
    assert sandbox.writes[-1]["idempotency_key"] == f"rollback:{token}"
    st = client.get(f"/v1/writes/rollback/{token}", headers=AUDITOR).json()
    assert st["status"] == "ROLLED_BACK" and st["result"]["success"] is True
    assert tools.run_rollbacks() == []  # not picked up twice
    r = client.post(
        f"/v1/mcp/rollbacks/{token}/result", json={"success": True}, headers=bearer(["agent"], None)
    )
    assert r.status_code == 409
    g = client.get(f"/v1/lineage/{out['evaluation_id']}", headers=AUDITOR).json()
    kinds = {n["type"] for n in g["nodes"]}
    assert {"tool_call", "write", "rollback", "write.rolled_back"} <= kinds


def test_failed_rollback_is_reported(client: TestClient) -> None:
    class Broken(SandboxExecutor):
        def execute(self, tool: str, arguments: dict[str, Any], key: str) -> dict[str, Any]:
            if tool.endswith("cancel_intercompany_sto"):
                raise RuntimeError("SAP says STO already goods-issued")
            return super().execute(tool, arguments, key)

    creds = client.post(
        "/v1/clients",
        json={"name": "erp agent", "roles": ["agent"]},
        headers=bearer(["admin"], "it@example.com"),
    ).json()
    uecp = UecpClient("http://testserver", creds["client_id"], creds["client_secret"], http=client)
    tools = GatewayTools(uecp, Broken(), "bot", "AUTONOMOUS_L3")
    out = tools.call(
        "erp_create_intercompany_sto",
        {
            "supplying_plant": "PL_DE_01",
            "receiving_plant": "PL_IN_04",
            "uecp_sku_id": "sku_ind_valve_404",
            "quantity": 1200,
            "transfer_price_usd": 290.0,
        },
    )
    token = out["rollback_compensation_token"]
    client.post(f"/v1/writes/rollback/{token}", headers=H)
    [done] = tools.run_rollbacks()
    assert done["success"] is False and "goods-issued" in done["error"]
    st = client.get(f"/v1/writes/rollback/{token}", headers=AUDITOR).json()
    assert st["status"] == "FAILED"


def test_variance_api_over_recorded_evaluations(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    good = copy.deepcopy(spec_quote)
    good["line_items"][0]["proposed_unit_price"] = 360.0
    good["counterparty"]["current_ar_exposure_usd"] = 100000
    assert (
        client.post("/v1/firewall/evaluate", json=good, headers=H).json()["decision"]
        == "ALLOW_COMMIT"
    )
    mid = datetime.now(UTC)
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    client.post(
        f"/v1/approvals/{ev['remediation_workflow']['approval_ticket_id']}/decision",
        json={"approve": True},
        headers=bearer(["approver"], FIN_VP),
    )
    later = mid + timedelta(hours=1)
    early = mid - timedelta(hours=1)
    r = client.get(
        "/v1/variance",
        params={
            "base_from": early.isoformat(),
            "base_to": mid.isoformat(),
            "current_from": mid.isoformat(),
            "current_to": later.isoformat(),
        },
        headers=AUDITOR,
    )
    assert r.status_code == 200, r.text
    v = r.json()
    # 250 units at 315 instead of 360: price effect -11,250, all from one approved override.
    assert v["effects"]["price_usd"] == -11250.0
    assert v["price_effect_by_cause"][0]["key"] == "approved override of POL-FIN-BRAND-APEX-04"
    assert v["price_effect_by_actor"][0]["key"] == "salesforce_quote_negotiator_v3"
    assert v["change_usd"] == v["current"]["margin_usd"] - v["base"]["margin_usd"]
    bad = client.get(
        "/v1/variance",
        params={
            "base_from": mid.isoformat(),
            "base_to": early.isoformat(),
            "current_from": mid.isoformat(),
            "current_to": later.isoformat(),
        },
        headers=AUDITOR,
    )
    assert bad.status_code == 422


def test_signed_audit_export_checks_out_and_detects_tampering(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    start = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=H)
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=H)
    r = client.get("/v1/audit/export", params={"from": start}, headers=AUDITOR)
    assert r.status_code == 200, r.text
    bundle = r.json()
    assert bundle["manifest"]["entries"] >= 2
    assert bundle["manifest"]["chain_intact"] is True
    key = client.get("/v1/policies/signing-key", headers=AUDITOR).json()["public_key_pem"]
    assert check_export(bundle, key) == []

    edited = json.loads(json.dumps(bundle))
    edited["entries"][0]["payload"]["response"]["decision"] = "ALLOW_COMMIT"
    assert any("payload was altered" in p for p in check_export(edited, key))
    dropped = json.loads(json.dumps(bundle))
    del dropped["entries"][0]
    dropped["manifest"]["entries"] -= 1
    assert check_export(dropped, key)  # manifest no longer matches its signature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    assert "signature does not verify" in check_export(bundle, other)
    # The export itself is on the record.
    packet = client.get("/v1/audit/export", params={"from": start}, headers=AUDITOR).json()
    assert "audit.exported" in packet["manifest"]["kinds"]
