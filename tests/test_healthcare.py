"""Phase 6: Healthcare pack (lot recall quarantine, supply pre-write checks, PHI egress)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from conftest import TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings
from uecp.connectors.keys import Keyring
from uecp.healthcare import PhiTokenizer, plan_recall, redact_fhir, redact_hl7

ROOT = Path(__file__).resolve().parents[1]
T = "tnt_care_network_01"
AGENT = bearer(["agent"], email=None, tenant=T)
ADMIN = bearer(["admin"], tenant=T)
LOT = "LOT-8841-X"
KEYS = Keyring([("v1", b"care-network-test-key-0123456789")], source="local")

PATIENT = {
    "resourceType": "Patient",
    "id": "pat-000417",
    "identifier": [{"system": "urn:oid:2.16.840.1.113883.3.1234", "value": "MRN-00418827"}],
    "name": [{"family": "Okafor", "given": ["Adaeze", "N"]}],
    "telecom": [{"system": "phone", "value": "+1 415-555-0142"}],
    "address": [{"line": ["1200 Mission St"], "city": "San Francisco", "postalCode": "94103"}],
    "birthDate": "1961-07-04",
    "gender": "female",
}
HL7 = "\r".join(
    [
        "MSH|^~\\&|EPIC|CARE|CRM|MKT|202612170830||ADT^A08|MSG00001|P|2.5.1",
        "PID|1||00418827^^^CARE^MR||OKAFOR^ADAEZE^N||19610704|F|||"
        "1200 MISSION ST^^SAN FRANCISCO^CA^94103^USA||(415)555-0142",
        "DG1|1||M17.11^Unilateral primary osteoarthritis, right knee^I10",
    ]
)


@pytest.fixture
def vault() -> InMemoryAuditVault:
    return InMemoryAuditVault()


def make_client(opa_url: str, vault: InMemoryAuditVault, **kw: Any) -> TestClient:
    s = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        **kw,
    )
    app = create_app(s, vault=vault)
    app.state.mcp._keyring = KEYS
    return TestClient(app)


@pytest.fixture
def client(opa_url: str, vault: InMemoryAuditVault) -> TestClient:
    return make_client(opa_url, vault)


def call(tool: str, args: dict[str, Any], mode: str = "AUTONOMOUS_L3") -> dict[str, Any]:
    return {
        "mcp_session_id": "sess_supply_01",
        "agent_identity": "agent:supply-bot",
        "target_tool": tool,
        "execution_mode": mode,
        "tool_arguments": args,
    }


def po(lot: str = "LOT-9001-A", vendor: str = "V-MEDSUP-01") -> dict[str, Any]:
    return call(
        "erp.create_purchase_order",
        {
            "order_ref": "PO-77120",
            "facility": "DC-CENTRAL-01",
            "vendor_id": vendor,
            "order_date": "2026-12-17",
            "lines": [
                {
                    "item_code": "ortho_screw_4_5mm",
                    "lot_number": lot,
                    "qty": 40,
                    "unit_price_usd": 38.5,
                }
            ],
        },
    )


# -------------------------------------------------------------------- recall
def test_recall_plan_finds_every_unit() -> None:
    ref = json.loads((ROOT / "fixtures/reference/tnt_care_network_01.json").read_text())
    plan = plan_recall(LOT, ref["lot_trace"], ref["coordinators"])
    # Playbook: 142 in the central warehouse, 28 on clinic consignment, 19 patients.
    assert plan["units"] == {"clinic_consignment": 28.0, "patient": 19.0, "warehouse": 142.0}
    assert len(plan["inventory_blocks"]) == 5
    assert len(plan["patient_outreach"]) == 19
    for task in plan["patient_outreach"]:
        assert re.fullmatch(r"ptk_[0-9a-f]{16}", task["patient_token"])
        assert task["assignee"].startswith("coordinator.")
        assert set(task) == {
            "action",
            "clinic",
            "assignee",
            "patient_token",
            "procedure",
            "channel",
        }


def test_recall_endpoint_then_orders_of_the_lot_are_hard_blocked(
    client: TestClient, opa_url: str, vault: InMemoryAuditVault
) -> None:
    before = client.post("/v1/mcp/tool-intercept", json=po(LOT), headers=AGENT).json()
    assert before["decision"] == "ALLOW_COMMIT", before

    r = client.post(
        "/v1/healthcare/recalls",
        json={"lot_number": LOT, "reason": "FDA Class II: thread defect"},
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["plan"]["units"]["patient"] == 19
    assert rec["recall_id"].startswith("rcl_")

    after = client.post("/v1/mcp/tool-intercept", json=po(LOT), headers=AGENT).json()
    assert after["decision"] == "HARD_BLOCK"
    assert [v["policy_id"] for v in after["violated_policies"]] == ["POL-HLT-RECALL-01"]
    assert LOT in after["remediation_workflow"]["instructions"]

    move = call(
        "erp.transfer_stock",
        {
            "order_ref": "TR-1",
            "facility": "CLN-EAST-11",
            "from_location": "DC-CENTRAL-01",
            "lines": [{"item_code": "ortho_screw_4_5mm", "lot_number": LOT, "qty": 5}],
        },
    )
    assert (
        client.post("/v1/mcp/tool-intercept", json=move, headers=AGENT).json()["decision"]
        == "HARD_BLOCK"
    )

    # A restart rebuilds the registry from the audit vault.
    fresh = make_client(opa_url, vault)
    again = fresh.post("/v1/mcp/tool-intercept", json=po(LOT), headers=AGENT).json()
    assert again["decision"] == "HARD_BLOCK"
    listed = fresh.get("/v1/healthcare/recalls", headers=ADMIN).json()
    assert [x["lot_number"] for x in listed] == [LOT]


def test_agents_cannot_issue_recalls(client: TestClient) -> None:
    r = client.post(
        "/v1/healthcare/recalls", json={"lot_number": LOT, "reason": "x"}, headers=AGENT
    )
    assert r.status_code == 403


def test_reference_quarantine_list_blocks_transfers(client: TestClient) -> None:
    move = call(
        "erp.transfer_stock",
        {
            "order_ref": "TR-2",
            "facility": "CLN-WEST-07",
            "lines": [{"item_code": "suture_kit_3_0", "lot_number": "LOT-6602-Q", "qty": 10}],
        },
    )
    body = client.post("/v1/mcp/tool-intercept", json=move, headers=AGENT).json()
    assert body["decision"] == "HARD_BLOCK"
    assert body["deterministic_simulation"]["recalled_lots"] == ["LOT-6602-Q"]


# ------------------------------------------------------------ vendor creds
def test_expired_vendor_license_blocks_purchase_order(client: TestClient) -> None:
    body = client.post("/v1/mcp/tool-intercept", json=po(vendor="V-ORTHO-22"), headers=AGENT).json()
    assert body["decision"] == "HARD_BLOCK"
    assert [v["policy_id"] for v in body["violated_policies"]] == ["POL-HLT-VENDOR-CRED-01"]
    assert body["deterministic_simulation"]["expired_credentials"] == [
        "State distributor license (CA) (expired 2026-11-30)"
    ]


def test_po_needs_vendor_and_unknown_vendor_is_refused(client: TestClient) -> None:
    args = po()["tool_arguments"]
    args.pop("vendor_id")
    r = client.post(
        "/v1/mcp/tool-intercept", json=call("erp.create_purchase_order", args), headers=AGENT
    )
    assert r.status_code == 422
    body = client.post("/v1/mcp/tool-intercept", json=po(vendor="V-NOPE"), headers=AGENT).json()
    assert body["decision"] == "HARD_BLOCK"
    assert "no vendor master record" in body["reason"]


def test_clean_po_commits_with_rollback(client: TestClient) -> None:
    body = client.post("/v1/mcp/tool-intercept", json=po(), headers=AGENT).json()
    assert body["decision"] == "ALLOW_COMMIT"
    assert body["rollback_compensation_token"].startswith("rbk_")


# --------------------------------------------------------------------- PHI
def test_fhir_tokens_preserve_format_and_are_deterministic() -> None:
    tok = PhiTokenizer(T, KEYS)
    red, fields = redact_fhir(PATIENT, tok)
    mrn = red["identifier"][0]["value"]
    assert mrn != "MRN-00418827"
    assert re.fullmatch(r"[A-Z]{3}-\d{8}", mrn)
    assert red["name"][0]["family"] != "Okafor" and red["name"][0]["family"][0].isupper()
    assert red["address"][0]["postalCode"].startswith("941")
    assert red["birthDate"] == "1961"
    assert red["gender"] == "female"
    assert redact_fhir(PATIENT, tok)[0] == red  # deterministic
    assert redact_fhir(PATIENT, PhiTokenizer("other_tenant", KEYS))[0] != red
    assert "name[0].family" in fields and "birthDate" in fields


def test_hl7_redaction_keeps_structure() -> None:
    out, fields = redact_hl7(HL7, PhiTokenizer(T, KEYS))
    segs = out.split("\r")
    assert segs[0] == HL7.split("\r")[0]  # MSH untouched
    pid = segs[1].split("|")
    assert pid[3].endswith("^^^CARE^MR") and not pid[3].startswith("00418827")
    assert pid[7] == "1961"
    addr = pid[11].split("^")
    assert addr[3:] == ["CA", "94103"[:3] + addr[4][3:], "USA"] and addr[4].startswith("941")
    assert "OKAFOR" not in out and "M17.11" not in out and "MISSION" not in out
    assert {"PID-3", "PID-5", "PID-7", "PID-11", "PID-13", "DG1-3"} <= set(fields)
    dg1 = segs[2].split("|")[3].split("^")
    assert dg1[1:] == ["REDACTED", "I10"] and re.fullmatch(r"[A-Z]\d\d\.\d\d", dg1[0])


def test_patient_sync_is_allowed_only_with_redaction(
    client: TestClient, vault: InMemoryAuditVault
) -> None:
    req = call(
        "crm.sync_patient_record",
        {"destination": "salesforce_health_cloud", "record_ref": "pat-000417", "fhir": PATIENT},
    )
    body = client.post("/v1/mcp/tool-intercept", json=req, headers=AGENT).json()
    assert body["decision"] == "ALLOW_WITH_REDACTION", body
    sent = body["adjusted_arguments"]["fhir"]
    assert sent["name"][0]["family"] != "Okafor"
    assert body["deterministic_simulation"]["phi_field_count"] >= 8
    # No raw PHI anywhere in the response or the audit vault.
    everything = json.dumps(body) + json.dumps([e.to_dict() for e in vault.entries(T)])
    for raw in ("Okafor", "MRN-00418827", "1200 Mission", "1961-07-04", "555-0142"):
        assert raw not in everything


def test_patient_sync_hl7_at_l2_waits_for_privacy_officer(client: TestClient) -> None:
    req = call(
        "crm.sync_patient_record",
        {"destination": "marketing_cdp", "record_ref": "MSG00001", "hl7": HL7},
        mode="DRAFT_L2",
    )
    body = client.post("/v1/mcp/tool-intercept", json=req, headers=AGENT).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["remediation_workflow"]["routed_to"] == ["privacy_officer@example.com"]
    assert "OKAFOR" not in body["adjusted_arguments"]["hl7"]


def test_patient_sync_needs_exactly_one_payload(client: TestClient) -> None:
    req = call("crm.sync_patient_record", {"destination": "x", "record_ref": "y"})
    assert client.post("/v1/mcp/tool-intercept", json=req, headers=AGENT).status_code == 422


def test_redaction_preview(client: TestClient) -> None:
    r = client.post("/v1/healthcare/phi/redact", json={"hl7": HL7}, headers=ADMIN)
    assert r.status_code == 200
    assert "OKAFOR" not in r.json()["hl7"]
    assert client.post("/v1/healthcare/phi/redact", json={}, headers=ADMIN).status_code == 422
