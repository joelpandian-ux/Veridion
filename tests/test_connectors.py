from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest

from uecp.connectors import ConnectorSpec, LookupTables, Tokenizer, TransformError, map_rows
from uecp.connectors.adapters.csv_file import CsvConnector
from uecp.connectors.adapters.odoo import OdooConnector
from uecp.connectors.adapters.salesforce import SalesforceConnector
from uecp.connectors.automap import (
    ClaudeMapper,
    Suggestion,
    draft_spec,
    merge,
    suggest_rules,
)
from uecp.connectors.base import ConnectorError
from uecp.connectors.transforms import apply_transforms

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "connectors"
TENANT = "tnt_global_mfg_retail_01"


def _spec() -> ConnectorSpec:
    return ConnectorSpec.from_file(FIX / "salesforce_quote.yaml")


def _rows() -> list[dict[str, Any]]:
    return list(CsvConnector((FIX / "salesforce_quote_lines.csv").read_text()).read())


# ----------------------------------------------------------------- spec
def test_spec_round_trips_yaml() -> None:
    spec = _spec()
    again = ConnectorSpec.from_yaml(spec.to_yaml())
    assert again == spec
    assert spec.privacy_guardrails.tokenize_fields == ["Account.TaxId__c"]


def test_spec_requires_top_level_key_and_rejects_unknown_fields() -> None:
    with pytest.raises(ValueError):
        ConnectorSpec.from_yaml("adapter_id: x\n")
    with pytest.raises(ValueError):
        ConnectorSpec.from_yaml(
            "connector_spec:\n  adapter_id: x\n  canonical_target: CommercialQuote\n"
            "  field_mappings: []\n  surprise: 1\n"
        )


# ------------------------------------------------------------ transforms
def test_transforms() -> None:
    assert apply_transforms(" 00042 ", ["TRIM_LEADING_ZEROS"]) == "42"
    assert apply_transforms("1,234.50", ["TO_DECIMAL"]) == Decimal("1234.50")
    assert apply_transforms("0.25", ["FRACTION_TO_PCT"]) == Decimal("25.00")
    assert apply_transforms("B2B direct", ["SLUG"]) == "B2B_DIRECT"
    assert apply_transforms("2026-11-03T14:22:05Z", ["ISO_DATE"]) == "2026-11-03"
    assert apply_transforms("yes", ["BOOL_TO_ACTOR_TYPE"]) == "AI_AGENT"
    assert apply_transforms("false", ["BOOL_TO_ACTOR_TYPE"]) == "HUMAN"
    with pytest.raises(TransformError):
        apply_transforms("abc", ["TO_DECIMAL"])
    with pytest.raises(TransformError):
        apply_transforms("x", ["NOPE"])


def test_lookup_tables(tmp_path: Path) -> None:
    (tmp_path / "COST.json").write_text(json.dumps({"A": "1.50"}))
    lt = LookupTables(tmp_path)
    assert lt.lookup("COST", "A") == "1.50"
    with pytest.raises(TransformError, match="not found"):
        lt.lookup("COST", "B")
    with pytest.raises(TransformError, match="unknown"):
        lt.lookup("MISSING", "A")
    with pytest.raises(TransformError, match="bad"):
        lt.lookup("../etc/passwd", "A")


def test_tokenizer_is_deterministic_per_tenant() -> None:
    t = Tokenizer(b"k" * 32)
    a = t.token("t1", "TaxId", "98-1")
    assert a == t.token("t1", "TaxId", "98-1")
    assert a != t.token("t2", "TaxId", "98-1")
    assert a.startswith("tok_") and "98-1" not in a


# ---------------------------------------------------------------- mapper
def test_map_rows_builds_canonical_quotes_from_salesforce_export() -> None:
    rows = _rows()
    res = map_rows(_spec(), rows, TENANT, LookupTables(FIX / "lookups"), Tokenizer(b"k" * 32))
    assert res.errors == []
    assert res.rows == len(rows)
    assert len(res.objects) == 60
    q = next(o for o in res.objects if o.source_system.native_id == "Q-904821")
    assert q.tenant_id == TENANT
    assert q.source_system.vendor == "salesforce_cpq"
    assert q.legal_entity.jurisdiction == "US-DE"
    assert q.brand_context.channel == "B2B_DIRECT"
    assert q.counterparty.credit_limit_usd == Decimal("500000")
    assert q.counterparty.current_ar_exposure_usd == Decimal("412000")
    assert q.counterparty.tax_id_hash and q.counterparty.tax_id_hash.startswith("tok_")
    assert q.actor_context.actor_type.value == "AI_AGENT"
    assert q.actor_context.requested_action == "COMMIT_QUOTE"
    [li] = q.line_items
    assert li.line_no == 10
    assert li.uecp_sku_id == "sku_valve_404"
    assert li.erp_landed_cost_unit == Decimal("268.50")
    assert li.proposed_unit_price == Decimal("315.00")
    multi = [o for o in res.objects if len(o.line_items) > 1]
    assert multi and [li.line_no for li in multi[0].line_items][:2] == [10, 20]


def test_map_rows_event_ids_are_stable_and_change_with_cursor() -> None:
    rows = _rows()[:1]
    lookups = LookupTables(FIX / "lookups")
    a = map_rows(_spec(), rows, TENANT, lookups).objects[0].uecp_event_id
    b = map_rows(_spec(), rows, TENANT, lookups).objects[0].uecp_event_id
    edited = [{**rows[0], "LastModifiedDate": "2026-12-01T00:00:00Z"}]
    c = map_rows(_spec(), edited, TENANT, lookups).objects[0].uecp_event_id
    assert a == b != c


def test_map_rows_reports_bad_records_without_stopping() -> None:
    rows = _rows()[:3]
    rows[0] = {**rows[0], "QuoteLineItems.Quantity": "lots"}
    rows[1] = {**rows[1], "QuoteLineItems.Product2.ProductCode": "UNKNOWN-SKU"}
    res = map_rows(_spec(), rows, TENANT, LookupTables(FIX / "lookups"))
    bad = {e["record"]: e["errors"] for e in res.errors}
    assert "Q-904821" in bad and "not a number" in bad["Q-904821"][0]
    assert any("not found in lookup table" in m for errs in bad.values() for m in errs)
    assert len(res.objects) + len(res.errors) == len({r["Id"] for r in rows})


def test_map_rows_reports_schema_failures() -> None:
    rows = [{**_rows()[0], "QuoteLineItems.Quantity": "0"}]
    res = map_rows(_spec(), rows, TENANT, LookupTables(FIX / "lookups"))
    assert res.objects == []
    assert "line_items.0.qty" in res.errors[0]["errors"][0]


# ------------------------------------------------------------------- CSV
def test_csv_describe_and_cursor() -> None:
    c = CsvConnector((FIX / "salesforce_quote_lines.csv").read_text())
    kinds = {f.name: f.type for f in c.describe()}
    assert kinds["QuoteLineItems.Quantity"] == "number"
    assert kinds["Created_By_Agent__c"] == "boolean"
    assert kinds["Brand__c"] == "string"
    rows = list(c.read(cursor_field="LastModifiedDate", since="2026-11-15"))
    assert rows and all(r["LastModifiedDate"] > "2026-11-15" for r in rows)
    assert rows == sorted(rows, key=lambda r: r["LastModifiedDate"])
    assert len(list(c.read(limit=3))) == 3


# ------------------------------------------------------------ Salesforce
def _sf_transport(seen: list[httpx.Request]) -> httpx.MockTransport:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        assert req.method == "GET"
        path = req.url.path
        if path.endswith("/sobjects/Quote/describe"):
            return httpx.Response(
                200,
                json={
                    "fields": [
                        {"name": "Id", "type": "id", "label": "Quote ID"},
                        {"name": "Name", "type": "string", "label": "Quote Name"},
                        {"name": "LastModifiedDate", "type": "datetime"},
                    ]
                },
            )
        if path.endswith("/sobjects/QuoteLineItem/describe"):
            return httpx.Response(
                200,
                json={
                    "fields": [
                        {"name": "Quantity", "type": "double"},
                        {"name": "UnitPrice", "type": "currency"},
                    ]
                },
            )
        if path.endswith("/query"):
            return httpx.Response(
                200,
                json={
                    "records": [
                        {
                            "attributes": {"type": "Quote"},
                            "Id": "0Q01",
                            "Name": "Q-1",
                            "LastModifiedDate": "2026-11-01T00:00:00.000+0000",
                            "Account": {"attributes": {}, "Id": "001X"},
                            "QuoteLineItems": {
                                "records": [
                                    {"attributes": {}, "Quantity": 2, "UnitPrice": 10.0},
                                    {"attributes": {}, "Quantity": 3, "UnitPrice": 20.0},
                                ]
                            },
                        }
                    ],
                    "nextRecordsUrl": "/services/data/v62.0/query/01g-2000",
                },
            )
        if path.endswith("/query/01g-2000"):
            return httpx.Response(
                200,
                json={
                    "records": [
                        {"Id": "0Q02", "Name": "Q-2", "QuoteLineItems": None},
                    ]
                },
            )
        return httpx.Response(404, text="nope")

    return httpx.MockTransport(handler)


def test_salesforce_describe_and_paged_read() -> None:
    seen: list[httpx.Request] = []
    sf = SalesforceConnector(
        "https://acme.my.salesforce.com", "tok", http=httpx.Client(transport=_sf_transport(seen))
    )
    fields = {f.name: f.type for f in sf.describe("Quote")}
    assert fields == {
        "Id": "id",
        "Name": "string",
        "LastModifiedDate": "date",
        "QuoteLineItems.Quantity": "number",
        "QuoteLineItems.UnitPrice": "number",
    }
    rows = list(
        sf.read(
            "Quote",
            ["Name", "Account.Id", "QuoteLineItems.Quantity", "QuoteLineItems.UnitPrice"],
            since="2026-10-01T00:00:00Z",
        )
    )
    assert rows[0] == {
        "Id": "0Q01",
        "Name": "Q-1",
        "LastModifiedDate": "2026-11-01T00:00:00.000+0000",
        "Account.Id": "001X",
        "QuoteLineItems.Quantity": 2,
        "QuoteLineItems.UnitPrice": 10.0,
    }
    assert len(rows) == 3 and rows[2]["Id"] == "0Q02"
    q = next(r for r in seen if r.url.path.endswith("/query")).url.params["q"]
    assert q == (
        "SELECT Id, Account.Id, Name, LastModifiedDate, (SELECT Quantity, UnitPrice FROM "
        "QuoteLineItems) FROM Quote WHERE LastModifiedDate > 2026-10-01T00:00:00Z "
        "ORDER BY LastModifiedDate ASC"
    )
    assert all(r.headers["Authorization"] == "Bearer tok" for r in seen)


def test_salesforce_rejects_injection_and_errors() -> None:
    sf = SalesforceConnector(
        "https://acme.my.salesforce.com",
        "tok",
        http=httpx.Client(transport=_sf_transport([])),
    )
    with pytest.raises(ConnectorError, match="cursor"):
        sf.soql("Quote", ["Name"], "LastModifiedDate", "2026-01-01 OR Name != null")
    with pytest.raises(ConnectorError, match="field"):
        sf.soql("Quote", ["Name FROM User --"], None, None)
    with pytest.raises(ConnectorError, match="404"):
        sf.describe("Nope")


# ------------------------------------------------------------------ Odoo
def test_odoo_reads_orders_with_lines_and_refuses_writes() -> None:
    calls: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        p = body["params"]
        calls.append(p)
        if p["service"] == "common":
            return httpx.Response(200, json={"result": 7})
        model, method = p["args"][3], p["args"][4]
        if method == "search_read":
            assert p["args"][5] == [[["write_date", ">", "2026-10-01 00:00:00"]]]
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "id": 1,
                            "name": "S00001",
                            "write_date": "2026-11-01 10:00:00",
                            "partner_id": [9, "Acme Corp"],
                            "client_order_ref": False,
                            "tag_ids": [3, 4],  # two records, not an [id, name] pair
                            "order_line": [11, 12],
                        }
                    ]
                },
            )
        if method == "read" and model == "sale.order.line":
            return httpx.Response(
                200,
                json={
                    "result": [
                        {"id": 11, "product_uom_qty": 2.0, "price_unit": 10.0},
                        {"id": 12, "product_uom_qty": 1.0, "price_unit": 5.0},
                    ]
                },
            )
        if method == "fields_get":
            return httpx.Response(
                200,
                json={
                    "result": {
                        "price_unit": {"type": "float", "string": "Unit Price"},
                    }
                },
            )
        return httpx.Response(200, json={"error": {"message": "unexpected"}})

    od = OdooConnector(
        "https://odoo.example",
        "db",
        "reader",
        "pw",
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    rows = list(
        od.read(
            "sale.order",
            ["name", "partner_id", "order_line.product_uom_qty", "order_line.price_unit"],
            since="2026-10-01 00:00:00",
        )
    )
    assert rows == [
        {
            "id": 1,
            "name": "S00001",
            "write_date": "2026-11-01 10:00:00",
            "partner_id": 9,
            "partner_id.display_name": "Acme Corp",
            "order_line.id": 11,
            "order_line.product_uom_qty": 2.0,
            "order_line.price_unit": 10.0,
        },
        {
            "id": 1,
            "name": "S00001",
            "write_date": "2026-11-01 10:00:00",
            "partner_id": 9,
            "partner_id.display_name": "Acme Corp",
            "order_line.id": 12,
            "order_line.product_uom_qty": 1.0,
            "order_line.price_unit": 5.0,
        },
    ]
    assert {c["args"][4] for c in calls if c["service"] == "object"} <= {"search_read", "read"}
    with pytest.raises(ConnectorError, match="non-read"):
        od._call("sale.order", "write", [[1], {"name": "x"}], {})
    assert [f.name for f in od.describe("sale.order")] == ["price_unit", "order_line.price_unit"]


# --------------------------------------------------------------- automap
def test_rules_automap_finds_salesforce_fields() -> None:
    fields = CsvConnector((FIX / "salesforce_quote_lines.csv").read_text()).describe()
    sugg = {s.target: s for s in suggest_rules(fields, ("QuoteLineItems.",))}
    assert sugg["line_items[].qty"].source == "QuoteLineItems.Quantity"
    assert sugg["line_items[].list_unit_price"].source == "QuoteLineItems.ListPrice"
    assert sugg["line_items[].proposed_unit_price"].source == "QuoteLineItems.UnitPrice"
    assert sugg["line_items[].uecp_sku_id"].source == "QuoteLineItems.Product2.ProductCode"
    assert sugg["brand_context.brand_code"].source == "Brand__c"
    assert sugg["brand_context.channel"].source == "Sales_Channel__c"
    assert sugg["legal_entity.currency"].source == "CurrencyIsoCode"
    assert sugg["actor_context.actor_type"].source == "Created_By_Agent__c"
    # CRM exports have no landed cost: the suggestion says to bring it from the ERP.
    cost = sugg["line_items[].erp_landed_cost_unit"]
    assert cost.source is None and cost.lookup_table == "STANDARD_COST_USD"
    # Every source field is used at most once.
    used = [s.source for s in sugg.values() if s.source]
    assert len(used) == len(set(used))
    spec = draft_spec("csv_file", "Quote", list(sugg.values()), group_by="Id")
    assert all(m.source for m in spec.field_mappings)
    assert ConnectorSpec.from_yaml(spec.to_yaml()) == spec


def test_merge_agreement_and_disagreement() -> None:
    rules = [
        Suggestion("line_items[].qty", "Qty", 0.8, "r", "TO_DECIMAL"),
        Suggestion("brand_context.channel", "Segment", 0.7, "r"),
    ]
    model = [
        Suggestion("line_items[].qty", "Qty", 0.95, "m", proposer="claude"),
        Suggestion("brand_context.channel", "Channel__c", 0.9, "m", proposer="claude"),
    ]
    out = {s.target: s for s in merge(rules, model)}
    assert out["line_items[].qty"].confidence == 0.95
    assert out["line_items[].qty"].proposer == "rules+claude"
    ch = out["brand_context.channel"]
    assert ch.source == "Channel__c" and ch.confidence < 0.6 and "needs confirmation" in ch.reason


class _FakeMessages:
    def __init__(self, parsed: Any, stop: str = "end_turn") -> None:
        self.parsed, self.stop = parsed, stop
        self.kwargs: Any = None

    def parse(self, **kw: Any) -> Any:
        self.kwargs = kw
        return type("R", (), {"parsed_output": self.parsed, "stop_reason": self.stop})()


def test_claude_mapper_validates_output_and_hides_tokenized_samples() -> None:
    from uecp.connectors.automap import _Proposal, _ProposedMapping
    from uecp.connectors.base import SourceField

    parsed = _Proposal(
        mappings=[
            _ProposedMapping(
                target="line_items[].qty",
                source="Qty",
                transform="TO_DECIMAL",
                confidence=0.9,
                reason="quantity",
            ),
            _ProposedMapping(
                target="brand_context.channel", source="Invented", confidence=0.8, reason="made up"
            ),
            _ProposedMapping(target="not.a.target", source="Qty", confidence=0.8, reason="x"),
        ]
    )
    msgs = _FakeMessages(parsed)
    client = type("C", (), {"messages": msgs})()
    fields = [SourceField("Qty", "number"), SourceField("TaxId", "string")]
    out = ClaudeMapper(client=client).propose(
        fields, [{"Qty": 3, "TaxId": "98-1110001-long-secret"}], tokenized={"TaxId"}
    )
    assert [(s.target, s.source) for s in out] == [
        ("line_items[].qty", "Qty"),
        ("brand_context.channel", None),
    ]
    assert out[1].confidence == 0.0
    sent = msgs.kwargs["messages"][0]["content"]
    assert "98-1110001" not in sent
    assert msgs.kwargs["model"] == "claude-opus-5-5"
    refusing = type("C", (), {"messages": _FakeMessages(None, "refusal")})()
    with pytest.raises(RuntimeError, match="refusal"):
        ClaudeMapper(client=refusing).propose(fields, [])
