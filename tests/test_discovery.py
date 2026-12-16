from __future__ import annotations

import csv
import io
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from conftest import TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.cdm import CommercialQuote
from uecp.config import Settings
from uecp.connectors import ConnectorSpec, LookupTables, map_rows
from uecp.connectors.adapters.csv_file import CsvConnector
from uecp.discovery import build_report
from uecp.discovery.report import impact_for
from uecp.policy import OpaClient
from uecp.policy.store import PolicySet
from uecp.simulation import simulate_quote

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "connectors"
TENANT = "tnt_global_mfg_retail_01"
ADMIN = bearer(["policy_admin", "viewer"], "admin@example.com")
VIEWER = bearer(["viewer"], "viewer@example.com")


def policy_set() -> PolicySet:
    return PolicySet.model_validate(
        json.loads((ROOT / "policies" / "tenants" / f"{TENANT}.json").read_text())
    )


def mapped() -> list[CommercialQuote]:
    spec = ConnectorSpec.from_file(FIX / "salesforce_quote.yaml")
    rows = list(CsvConnector((FIX / "salesforce_quote_lines.csv").read_text()).read())
    return map_rows(spec, rows, TENANT, LookupTables(FIX / "lookups")).objects


def test_impact_formulas(spec_quote: dict[str, Any]) -> None:
    q = CommercialQuote.model_validate(spec_quote)
    sim = simulate_quote(q)
    # CDM worked example: 250 x 315 = 78,750 revenue at 14.76%; 22% floor -> $5,700.
    floor = {"type": "margin_floor", "params": {"min_margin_pct": 22}}
    assert impact_for(floor, q, sim) == Decimal("5700.00")
    # AR 412,000 + 78,750 = 490,750 vs 500,000 x 90% = 450,000 -> 40,750 over.
    credit = {"type": "credit_ceiling", "params": {"max_utilization_pct": 90}}
    assert impact_for(credit, q, sim) == Decimal("40750.00")
    credit_ok = {"type": "credit_ceiling", "params": {"max_utilization_pct": 100}}
    assert impact_for(credit_ok, q, sim) == Decimal("0.00")
    # 25% off list vs a 20% cap: 250 x 420 x 5% = 5,250 of discount above the cap.
    disc = {"type": "max_discount", "params": {"max_discount_pct": 20}}
    assert impact_for(disc, q, sim) == Decimal("5250.00")
    assert impact_for({"type": "safety_stock_floor", "params": {}}, q, sim) == Decimal(0)


def test_report_replays_salesforce_history(opa_url: str) -> None:
    rep = build_report(OpaClient(opa_url, timeout_s=2), policy_set(), mapped())
    golden = next(f for f in rep.findings if f.native_id == "Q-904821")
    assert golden.decision == "QUARANTINE_APPROVAL_REQUIRED"
    assert [i.policy_id for i in golden.impacts] == ["POL-FIN-BRAND-APEX-04"]
    assert golden.impact("margin_leakage_usd") == Decimal("5700.00")
    assert golden.actor == "salesforce_quote_negotiator_v3"

    d = rep.to_dict()
    t = d["totals"]
    assert t["quotes_evaluated"] == 60
    assert 0 < t["quotes_flagged"] < 60
    assert sum(t["would_have_been"].values()) == 60
    # Totals are the sum of the per-quote impacts, category by category.
    for cat in ("margin_leakage_usd", "credit_overexposure_usd", "discount_overage_usd"):
        assert t[cat] == pytest.approx(sum(float(f.impact(cat)) for f in rep.findings))
        assert t[cat] == pytest.approx(sum(r[cat] for r in d["by_actor_type"]))
    by_policy = {r["key"]: r for r in d["by_policy"]}
    assert by_policy["POL-FIN-BRAND-APEX-04"]["impact_usd"] == t["margin_leakage_usd"]
    assert {r["key"] for r in d["by_actor_type"]} <= {"AI_AGENT", "HUMAN"}
    # Margin floor only applies to APEX_PRO / B2B_DIRECT.
    for f in rep.findings:
        if any(i.type == "margin_floor" for i in f.impacts):
            assert (f.brand_code, f.channel) == ("APEX_PRO", "B2B_DIRECT")

    rows = list(csv.DictReader(io.StringIO(rep.to_csv())))
    assert len(rows) == sum(len(f.impacts) for f in rep.findings)
    g = next(r for r in rows if r["native_id"] == "Q-904821")
    assert g["impact_usd"] == "5700.00"


def test_report_counts_engine_errors() -> None:
    rep = build_report(OpaClient("http://127.0.0.1:9", timeout_s=0.2), policy_set(), mapped()[:2])
    assert rep.engine_errors == 2
    assert rep.totals()["would_have_been"] == {"ENGINE_ERROR": 2}


# ------------------------------------------------------------------------ API
@pytest.fixture
def client(opa_url: str) -> TestClient:
    settings = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        lookup_dir=FIX / "lookups",
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


def csv_source() -> dict[str, Any]:
    return {
        "kind": "csv",
        "filename": "quotes.csv",
        "text": (FIX / "salesforce_quote_lines.csv").read_text(),
    }


def test_suggest_mapping_from_csv(client: TestClient) -> None:
    r = client.post(
        "/v1/connectors/suggest-mapping",
        json={"source": csv_source(), "source_object": "Quote", "group_by": "Id"},
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    sugg = {s["target"]: s for s in body["suggestions"]}
    assert sugg["line_items[].qty"]["source"] == "QuoteLineItems.Quantity"
    assert sugg["line_items[].erp_landed_cost_unit"]["lookup_table"] == "STANDARD_COST_USD"
    spec = ConnectorSpec.from_yaml(body["draft_spec_yaml"])
    assert spec.group_by == "Id"
    r = client.post(
        "/v1/connectors/suggest-mapping",
        json={"source": csv_source(), "use_claude": True},
        headers=ADMIN,
    )
    assert r.status_code == 200
    assert r.json()["proposer"] in ("rules", "rules+claude")
    assert (
        client.post(
            "/v1/connectors/suggest-mapping", json={"source": csv_source()}, headers=VIEWER
        ).status_code
        == 403
    )


def test_preview_then_run_then_read_report(client: TestClient) -> None:
    spec = (FIX / "salesforce_quote.yaml").read_text()
    r = client.post(
        "/v1/connectors/preview",
        json={"source": csv_source(), "spec_yaml": spec, "limit": 5},
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    assert r.json()["errors"] == [] and r.json()["objects"]

    r = client.post(
        "/v1/discovery/runs", json={"source": csv_source(), "spec_yaml": spec}, headers=ADMIN
    )
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["source"] == {
        "kind": "csv",
        "source_object": "Quote",
        "filename": "quotes.csv",
        "adapter_id": "salesforce_cpq_rest",
    }
    assert run["report"]["totals"]["quotes_evaluated"] == 60
    rid = run["run_id"]

    listing = client.get("/v1/discovery/runs", headers=VIEWER).json()["runs"]
    assert listing[0]["run_id"] == rid
    full = client.get(f"/v1/discovery/runs/{rid}", headers=VIEWER).json()
    assert full["report"]["totals"] == run["report"]["totals"]
    exported = client.get(f"/v1/discovery/runs/{rid}.csv", headers=VIEWER)
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "Q-904821" in exported.text
    assert client.get("/v1/discovery/runs/disc_nope", headers=VIEWER).status_code == 404
    other = bearer(["viewer"], "x@example.com", tenant="tnt_other")
    assert client.get(f"/v1/discovery/runs/{rid}", headers=other).status_code == 404

    vault = client.app.state.firewall.vault  # type: ignore[attr-defined]
    [entry] = vault.recent(TENANT, ("discovery.run",), 5)
    assert entry.ref_id == rid
    assert entry.payload["totals"] == run["report"]["totals"]


def test_run_with_inline_lookup_and_mapping_errors(client: TestClient) -> None:
    spec = (FIX / "salesforce_quote.yaml").read_text()
    # Override the ERP cost table inline with only one SKU: other quotes fail to map.
    r = client.post(
        "/v1/discovery/runs",
        json={
            "source": csv_source(),
            "spec_yaml": spec,
            "lookups": {"STANDARD_COST_USD": {"VALVE-404": "268.50"}},
        },
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    rep = r.json()["report"]
    assert rep["mapping_error_count"] > 0
    assert rep["totals"]["quotes_evaluated"] + rep["mapping_error_count"] == 60


def test_run_rejects_bad_input(client: TestClient) -> None:
    spec = (FIX / "salesforce_quote.yaml").read_text()
    bad = client.post(
        "/v1/discovery/runs", json={"source": csv_source(), "spec_yaml": "nope: 1"}, headers=ADMIN
    )
    assert bad.status_code == 422
    sf = {"kind": "salesforce", "instance_url": "https://169.254.169.254", "access_token": "x"}
    r = client.post("/v1/discovery/runs", json={"source": sf, "spec_yaml": spec}, headers=ADMIN)
    assert r.status_code == 422 and "not an allowed connector host" in r.json()["detail"]
    sf["instance_url"] = "http://acme.my.salesforce.com"
    r = client.post("/v1/discovery/runs", json={"source": sf, "spec_yaml": spec}, headers=ADMIN)
    assert r.status_code == 422 and "https" in r.json()["detail"]
    sf["instance_url"] = "https://evilsalesforce.com"
    r = client.post("/v1/discovery/runs", json={"source": sf, "spec_yaml": spec}, headers=ADMIN)
    assert r.status_code == 422
    od = {
        "kind": "odoo",
        "url": "https://odoo.internal.corp",
        "db": "d",
        "username": "u",
        "password": "p",
    }
    r = client.post("/v1/discovery/runs", json={"source": od, "spec_yaml": spec}, headers=ADMIN)
    assert r.status_code == 422
    assert (
        client.post(
            "/v1/discovery/runs", json={"source": csv_source(), "spec_yaml": spec}, headers=VIEWER
        ).status_code
        == 403
    )
