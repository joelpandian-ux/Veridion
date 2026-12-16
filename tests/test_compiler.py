"""Phase 2 policy compiler: grounding checks, compilation, review and signing."""

from __future__ import annotations

import base64
import json
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import ALL, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.compiler import (
    ClaudeExtractor,
    ExtractedRule,
    Extraction,
    ExtractionError,
    PolicySigner,
    RecordedExtractor,
    compile_extraction,
    document_text,
    verify,
)
from uecp.config import Settings
from uecp.policy import FilePolicyStore, OpaClient

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "fixtures" / "sops"
TENANT = "tnt_global_mfg_retail_01"
ADMIN_A = bearer(["policy_admin"], "pricing.owner@example.com")
ADMIN_B = bearer(["policy_admin"], "controller@example.com")


def doc(name: str) -> str:
    return (SUITE / name).read_text().strip()


def recorded(name: str) -> Extraction:
    return RecordedExtractor(SUITE / "recorded").extract(doc(name), {})


def current() -> Any:
    return FilePolicyStore(ROOT / "policies").load(TENANT)


def rule(**kw: Any) -> ExtractedRule:
    base: dict[str, Any] = {
        "rule_type": "margin_floor",
        "title": "t",
        "threshold_pct": 24,
        "severity": "BLOCK_WITH_OVERRIDE",
        "brand_code": "APEX_PRO",
        "channel": "B2B_DIRECT",
        "uecp_entity_id": None,
        "jurisdiction": None,
        "actor_type": None,
        "approvers": ["regional_vp_finance@example.com"],
        "exceptions": [],
        "effective_from": None,
        "effective_to": None,
        "source_quote": "must achieve a gross margin of at least 24%",
        "confidence": "high",
    }
    base.update(kw)
    return ExtractedRule.model_validate(base)


def compile_one(r: ExtractedRule, text: str | None = None) -> Any:
    text = text or doc("apex_pricing_sop.txt")
    res = compile_extraction(Extraction(rules=[r], unsupported_statements=[]), text, current(), {})
    return res.rules[0]


def codes(compiled: Any) -> list[str]:
    return [i.code for i in compiled.issues]


# --------------------------------------------------------- deterministic checks
def test_recorded_suite_compiles_cleanly() -> None:
    for name in ("apex_pricing_sop.txt", "credit_policy.txt", "transfer_pricing.txt"):
        res = compile_extraction(recorded(name), doc(name), current(), {"document": name})
        assert res.summary()["rejected"] == 0, name


def test_invented_quote_is_rejected() -> None:
    c = compile_one(rule(source_quote="Margins must stay above 24% on all APEX quotes."))
    assert not c.ok and "not_grounded" in codes(c)


def test_number_not_in_quote_is_rejected() -> None:
    c = compile_one(rule(threshold_pct=26))
    assert not c.ok and "threshold_not_in_source" in codes(c)


def test_grounding_tolerates_whitespace_case_and_quotes() -> None:
    c = compile_one(rule(source_quote="MUST ACHIEVE a gross\n  margin of at least 24%"))
    assert c.ok


def test_unsupported_and_bad_severity_and_dates() -> None:
    assert "unsupported_rule" in codes(compile_one(rule(rule_type="unsupported")))
    assert "bad_severity" in codes(compile_one(rule(severity="AUTO_ADJUST")))
    bad = compile_one(rule(effective_from="2027-02-01", effective_to="2027-01-01"))
    assert "bad_dates" in codes(bad)
    assert "bad_date" in codes(compile_one(rule(effective_from="next year")))


def test_stock_transfer_rule_cannot_take_brand_scope() -> None:
    text = doc("transfer_pricing.txt")
    r = rule(
        rule_type="transfer_price_markup",
        threshold_pct=6.5,
        severity="AUTO_ADJUST",
        source_quote="no less than a 6.5% markup on standard cost",
        approvers=[],
    )
    assert "scope_not_supported" in codes(compile_one(r, text))


def test_warnings_do_not_block() -> None:
    c = compile_one(rule(approvers=[], exceptions=["volume tier"], brand_code="NEWBRAND"))
    assert c.ok
    assert {"no_approvers", "exception_not_enforced", "unknown_code"} <= set(codes(c))


def test_same_scope_replaces_existing_policy_and_duplicates_are_flagged() -> None:
    res = compile_extraction(
        recorded("transfer_pricing.txt"), doc("transfer_pricing.txt"), current(), {}
    )
    tp = res.rules[0]
    assert tp.replaces == "POL-TAX-OECD-TP-02"
    assert res.draft.by_id("POL-TAX-OECD-TP-02").params == {"min_markup_pct": 6.5}
    assert len(res.draft.policies) == len(current().policies)

    twice = Extraction(rules=[rule(), rule()], unsupported_statements=[])
    res = compile_extraction(twice, doc("apex_pricing_sop.txt"), current(), {})
    assert "duplicate_in_document" in codes(res.rules[1])


def test_new_policies_get_stable_ids_and_explanations() -> None:
    res = compile_extraction(
        recorded("apex_pricing_sop.txt"), doc("apex_pricing_sop.txt"), current(), {}
    )
    ai_cap = res.rules[2].policy
    assert ai_cap is not None and ai_cap.policy_id.startswith("POL-CMP-DISC-")
    assert ai_cap.scope == {"brand_code": "APEX_PRO", "actor_type": "AI_AGENT"}
    assert "15%" in ai_cap.explanation and "refused" in ai_cap.explanation
    again = compile_extraction(
        recorded("apex_pricing_sop.txt"), doc("apex_pricing_sop.txt"), current(), {}
    )
    assert again.rules[2].policy is not None
    assert again.rules[2].policy.policy_id == ai_cap.policy_id


def test_future_dated_replacement_keeps_current_rule_until_then() -> None:
    res = compile_extraction(
        recorded("apex_pricing_sop.txt"),
        doc("apex_pricing_sop.txt"),
        current(),
        {},
        today=date(2026, 12, 16),
    )
    floor = res.rules[0].policy
    assert floor is not None and floor.effective_from == date(2027, 1, 1)
    assert floor.policy_id == "POL-FIN-BRAND-APEX-04-2027-01-01"
    assert "supersedes_later" in codes(res.rules[0])
    old = res.draft.by_id("POL-FIN-BRAND-APEX-04")
    assert old.params == {"min_margin_pct": 22} and old.effective_to == date(2026, 12, 31)

    def floors(on: date) -> list[float]:
        return [
            p["params"]["min_margin_pct"]
            for p in res.draft.opa_input(on)
            if p["type"] == "margin_floor"
        ]

    assert floors(date(2026, 12, 31)) == [22]
    assert floors(date(2027, 1, 1)) == [24]
    # Back-to-back windows are not reported as a duplicate-scope conflict.
    from uecp.policy.analysis import find_conflicts

    assert not [c for c in find_conflicts(res.draft) if c["kind"] == "duplicate_scope"]


def test_replacement_effective_now_replaces_in_place() -> None:
    res = compile_extraction(
        recorded("apex_pricing_sop.txt"),
        doc("apex_pricing_sop.txt"),
        current(),
        {},
        today=date(2027, 3, 1),
    )
    assert res.rules[0].policy is not None
    assert res.rules[0].policy.policy_id == "POL-FIN-BRAND-APEX-04"
    assert res.draft.by_id("POL-FIN-BRAND-APEX-04").params == {"min_margin_pct": 24}


def test_generated_boundary_tests_pass_through_opa(opa_url: str) -> None:
    for name in ("apex_pricing_sop.txt", "credit_policy.txt", "transfer_pricing.txt"):
        res = compile_extraction(recorded(name), doc(name), current(), {}, opa=OpaClient(opa_url))
        assert res.summary()["tests_failed"] == 0
        assert all(r.tests for r in res.compiled)


# ------------------------------------------------------------- documents etc.
def tiny_pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return out


def test_pdf_text_extraction() -> None:
    assert document_text(tiny_pdf("Margin floor is 24% for APEX PRO.")) == (
        "Margin floor is 24% for APEX PRO."
    )


def test_signatures_verify_and_detect_tampering() -> None:
    signer = PolicySigner()
    sig = signer.sign({"tenant_id": TENANT, "policy_set_version": 3, "content_hash": "abc"})
    assert verify(sig, signer.public_key_pem)
    tampered = {**sig, "signed": {**sig["signed"], "policy_set_version": 4}}
    assert not verify(tampered, signer.public_key_pem)
    assert not verify(sig, PolicySigner().public_key_pem)


class FakeMessages:
    def __init__(self, stop_reason: str, parsed: Extraction | None) -> None:
        self.stop_reason = stop_reason
        self.parsed = parsed
        self.calls: list[dict[str, Any]] = []

    def parse(self, **kw: Any) -> Any:
        self.calls.append(kw)
        return SimpleNamespace(stop_reason=self.stop_reason, parsed_output=self.parsed)


def test_claude_extractor_request_and_refusal_handling() -> None:
    ok = FakeMessages("end_turn", recorded("credit_policy.txt"))
    ex = ClaudeExtractor(client=SimpleNamespace(messages=ok))
    out = ex.extract(doc("credit_policy.txt"), {"jurisdiction": ["IN"]})
    assert len(out.rules) == 2
    call = ok.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_format"] is Extraction
    assert "jurisdiction: IN" in call["system"]
    assert "Credit Risk Policy CR-07" in call["messages"][0]["content"]

    for stop in ("refusal", "max_tokens"):
        bad = ClaudeExtractor(client=SimpleNamespace(messages=FakeMessages(stop, None)))
        with pytest.raises(ExtractionError):
            bad.extract("x", {})


# ------------------------------------------------------------------------ API
@pytest.fixture
def client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    app = create_app(
        settings, vault=InMemoryAuditVault(), extractor=RecordedExtractor(SUITE / "recorded")
    )
    return TestClient(app)


def compile_doc(client: TestClient, name: str, **kw: Any) -> dict[str, Any]:
    r = client.post(
        "/v1/policies/compile",
        json={"filename": name, "text": (SUITE / name).read_text(), **kw},
        headers=ADMIN_A,
    )
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def sto_price(client: TestClient) -> float:
    r = client.post(
        "/v1/mcp/tool-intercept",
        json={
            "mcp_session_id": "s",
            "agent_identity": "a",
            "target_tool": "sap_s4hana.create_intercompany_sto",
            "tool_arguments": {
                "supplying_plant": "PL_DE_01",
                "receiving_plant": "PL_IN_04",
                "uecp_sku_id": "sku_ind_valve_404",
                "quantity": 100,
                "transfer_price_usd": 270,
            },
            "execution_mode": "AUTONOMOUS_L3",
        },
        headers=bearer(ALL),
    )
    price: float = r.json()["adjusted_arguments"]["transfer_price_usd"]
    return price


def test_compile_review_publish_and_enforce(client: TestClient) -> None:
    assert sto_price(client) == 284.61  # 6% today
    d = compile_doc(client, "transfer_pricing.txt")
    assert d["status"] == "DRAFT" and d["base_version"] == 2
    assert d["result"]["summary"] == {
        "extracted": 2,
        "compiled": 2,
        "rejected": 0,
        "warnings": 0,
        "tests_failed": 0,
    }
    assert d["result"]["unsupported_statements"]
    assert "document_text" in d

    # The uploader cannot approve their own draft.
    url = f"/v1/policies/drafts/{d['draft_id']}/review"
    r = client.post(url, json={"approve": True}, headers=ADMIN_A)
    assert r.status_code == 403
    assert client.post(url, json={"approve": True}, headers=bearer(["viewer"])).status_code == 403

    r = client.post(url, json={"approve": True, "note": "TP-02 rev 4"}, headers=ADMIN_B)
    assert r.status_code == 200, r.text
    approved = r.json()
    assert approved["status"] == "APPROVED" and approved["published_version"] == 3
    key = client.get("/v1/policies/signing-key", headers=bearer(["viewer"])).json()
    assert approved["signature"]["key_id"] == key["key_id"]
    assert verify(approved["signature"], key["public_key_pem"])
    assert approved["signature"]["signed"]["approved_by"] == "controller@example.com"

    # The firewall now enforces the compiled 6.5% markup: 268.50 x 1.065 = 285.9525 -> 285.96.
    assert sto_price(client) == 285.96
    active = client.get("/v1/policies", headers=bearer(["viewer"])).json()
    tp = next(p for p in active["policies"] if p["policy_id"] == "POL-TAX-OECD-TP-02")
    assert tp["source"]["document"] == "transfer_pricing.txt"
    assert client.post(url, json={"approve": True}, headers=ADMIN_B).status_code == 409

    listing = client.get("/v1/policies/drafts", headers=bearer(["viewer"])).json()
    assert listing[0]["draft_id"] == d["draft_id"] and "document_text" not in listing[0]
    kinds = [
        e["kind"]
        for e in client.get(
            f"/v1/audit/packets/{d['draft_id']}", headers=bearer(["auditor"])
        ).json()["entries"]
    ]
    assert kinds == ["policy.compiled"]


def test_stale_draft_must_be_recompiled(client: TestClient) -> None:
    first = compile_doc(client, "transfer_pricing.txt")
    second = compile_doc(client, "credit_policy.txt")
    url = "/v1/policies/drafts/{}/review"
    assert (
        client.post(url.format(first["draft_id"]), json={"approve": True}, headers=ADMIN_B)
    ).status_code == 200
    r = client.post(url.format(second["draft_id"]), json={"approve": True}, headers=ADMIN_B)
    assert r.status_code == 409 and "compile the document again" in r.json()["detail"]


def test_reject_and_unknown_document(client: TestClient) -> None:
    d = compile_doc(client, "credit_policy.txt")
    r = client.post(
        f"/v1/policies/drafts/{d['draft_id']}/review",
        json={"approve": False, "note": "wrong entity"},
        headers=ADMIN_B,
    )
    assert r.json()["status"] == "REJECTED" and r.json()["published_version"] is None
    r = client.post("/v1/policies/compile", json={"text": "A brand new SOP."}, headers=ADMIN_A)
    assert r.status_code == 502
    r = client.post(
        "/v1/policies/compile",
        json={"filename": "x.pdf", "content_b64": base64.b64encode(b"not a pdf").decode()},
        headers=ADMIN_A,
    )
    assert r.status_code == 422
    assert (
        client.post(
            "/v1/policies/compile", json={"text": "x"}, headers=bearer(["viewer"])
        ).status_code
        == 403
    )


def test_compile_shows_impact_on_recent_decisions(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=bearer(ALL))
    d = compile_doc(client, "credit_policy.txt")
    impact = d["result"]["impact"]
    assert impact["replayed"] == 1
    assert json.dumps(d["result"]["conflicts"])  # serialisable
