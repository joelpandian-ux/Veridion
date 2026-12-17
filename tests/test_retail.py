"""Phase 5: Retail pack (promotion firewall, settlement autopilot, Shopify/Stripe connectors)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings
from uecp.connectors.adapters.shopify import ShopifyConnector
from uecp.connectors.adapters.stripe import StripeConnector
from uecp.connectors.base import ConnectorError
from uecp.retail.settlement import payouts_from_stripe

ROOT = Path(__file__).resolve().parents[1]
T = "tnt_omni_apparel_01"
AGENT = bearer(["agent"], email=None, tenant=T)
ADMIN = bearer(["admin"], tenant=T)
SKUS = ["SKU-BRB-RUN-001", "SKU-BRB-RUN-002", "SKU-BRB-SLD-010"]


@pytest.fixture
def client(opa_url: str) -> TestClient:
    s = Settings(
        opa_url=opa_url, database_url=None, policy_dir=ROOT / "policies", auth_secret=TEST_SECRET
    )
    return TestClient(create_app(s, vault=InMemoryAuditVault()))


def promo(discount: float, skus: list[str] = SKUS, mode: str = "AUTONOMOUS_L3") -> dict[str, Any]:
    return {
        "mcp_session_id": "sess_pricing_01",
        "agent_identity": "agent:pricing-bot",
        "target_tool": "commerce.publish_promotion",
        "execution_mode": mode,
        "tool_arguments": {
            "tenant_id": T,
            "promo_id": f"BF-FLASH-{discount}",
            "title": "Black Friday flash",
            "brand_code": "BRAND_B",
            "channel": "MARKETPLACE_AMAZON",
            "discount_pct": discount,
            "sku_ids": skus,
        },
    }


# ---------------------------------------------------------- promo firewall
def test_playbook_flash_sale_is_blocked_with_compliant_cap(client: TestClient) -> None:
    r = client.post("/v1/mcp/tool-intercept", json=promo(35), headers=AGENT)
    assert r.status_code == 200, r.text
    body = r.json()
    sim = body["deterministic_simulation"]
    assert sim["min_net_margin_pct"] == 11.0 and sim["worst_sku"] == "SKU-BRB-RUN-001"
    assert sim["policy_floor_margin_pct"] == 18.0 and sim["map_undercut_count"] == 2
    assert body["decision"] == "HARD_BLOCK"  # MAP is contractual: no override
    assert {v["policy_id"] for v in body["violated_policies"]} == {
        "POL-RTL-PROMO-MARGIN-18",
        "POL-RTL-MAP-01",
    }
    assert body["proposed_arguments"]["discount_pct"] == 22.0
    assert "22.0%" in body["remediation_workflow"]["instructions"]
    assert body["rollback_compensation_token"] is None

    # Republishing at the proposed cap goes through, with a rollback token.
    ok = client.post("/v1/mcp/tool-intercept", json=promo(22), headers=AGENT).json()
    assert ok["decision"] == "ALLOW_COMMIT", ok
    assert ok["rollback_compensation_token"].startswith("rbk_")
    assert ok["deterministic_simulation"]["min_net_margin_pct"] >= 18


def test_margin_only_breach_goes_to_brand_cfo(client: TestClient) -> None:
    # The slide has no MAP; at 50% off it drops under the floor -> approval, not hard block.
    body = client.post(
        "/v1/mcp/tool-intercept", json=promo(50, ["SKU-BRB-SLD-010"]), headers=AGENT
    ).json()
    assert body["decision"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["remediation_workflow"]["routed_to"] == ["brand_cfo@example.com"]
    assert body["proposed_arguments"]["discount_pct"] == 45.0  # 14.20 / (0.83 - 0.18) = 21.85


def test_promo_shadow_mode_and_bad_input(client: TestClient) -> None:
    body = client.post(
        "/v1/mcp/tool-intercept", json=promo(35, mode="SHADOW_L1"), headers=AGENT
    ).json()
    assert body["decision"] == "ALLOW_COMMIT" and body["policy_decision"] == "HARD_BLOCK"
    unknown = client.post(
        "/v1/mcp/tool-intercept", json=promo(10, ["SKU-NOPE"]), headers=AGENT
    ).json()
    assert unknown["decision"] == "HARD_BLOCK" and "SKU-NOPE" in unknown["reason"]
    bad = promo(10)
    bad["tool_arguments"]["discount_pct"] = 120
    assert client.post("/v1/mcp/tool-intercept", json=bad, headers=AGENT).status_code == 422


def test_promo_what_if(client: TestClient) -> None:
    r = client.post(
        "/v1/retail/promotions/simulate",
        json={
            "promo_id": "x",
            "brand_code": "BRAND_C",
            "channel": "D2C_SHOPIFY",
            "discount_pct": 30,
            "sku_ids": ["SKU-BRC-TEE-100"],
        },
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    item = r.json()["items"][0]
    assert item["currency"] == "EUR" and item["promo_price"] == 24.5
    # 24.50 EUR x 1.08 = 26.46 USD; x (1 - 2.9%) = 25.69; minus 9.10 landed = 62.7%
    assert item["net_margin_pct"] == pytest.approx(62.71, abs=0.01)


# --------------------------------------------------- settlement autopilot
def test_settlement_autopilot_on_sample(client: TestClient) -> None:
    r = client.post("/v1/retail/settlements/reconcile", json={"sample": True}, headers=AGENT)
    assert r.status_code == 200, r.text
    body = r.json()
    s = body["summary"]
    assert (s["payouts"], s["tied_out"], s["variances"]) == (11, 1, 10)
    assert (s["auto_cleared"], s["escalated"]) == (6, 4)
    by = {(v["payout_id"], v["cause"]): v for v in body["variances"]}

    fx = by[("po_1002", "fx_rounding")]
    assert fx["resolution"] == "auto_cleared" and fx["journal"]["status"] == "auto_approved_L3"
    lines = fx["journal"]["lines"]
    assert sum(x["debit"] for x in lines) == sum(x["credit"] for x in lines) == 0.03

    fee = by[("po_1003", "fee_rate_shift")]["journal"]["lines"]
    assert fee[0] == {"account": "6120 Payment processing fees", "debit": 16.0, "credit": 0.0}

    assert by[("po_1004", "timing_cutoff")]["resolution"] == "auto_cleared"
    for key in [
        ("po_1005", "chargeback"),
        ("po_1006", "refund_without_return"),
        ("po_1007", "unexplained"),
    ]:
        v = by[key]
        assert v["resolution"] == "escalated" and "journal" not in v
        assert v["remediation_workflow"]["routed_to"] == ["controller@example.com"]
    big = by[("po_1008", "fee_rate_shift")]
    assert big["resolution"] == "escalated" and big["journal"]["status"] == "proposed"
    assert "auto-clear limit" in big["violated_policies"][0]["message"]

    # Every variance and the run itself are in the audit chain; escalations have tickets.
    approvals = client.get("/v1/approvals", headers=ADMIN).json()
    assert len([a for a in approvals if a["status"] == "PENDING"]) == 4
    assert client.get("/v1/audit/verify", headers=ADMIN).json()["intact"]


def test_settlement_needs_cutoff(client: TestClient) -> None:
    r = client.post("/v1/retail/settlements/reconcile", json={"payouts": []}, headers=AGENT)
    assert r.status_code == 422


# -------------------------------------------------------------- connectors
def test_stripe_connector_read_only_and_paginates() -> None:
    with pytest.raises(ConnectorError, match="restricted"):
        StripeConnector("sk_live_abc")
    seen: list[httpx.Request] = []
    sample = json.loads((ROOT / "fixtures" / "retail" / "settlement_sample.json").read_text())
    txns = sample["payouts"][2]["transactions"]

    def stripe_obj(t: dict[str, Any], i: int) -> dict[str, Any]:
        cents = {k: int(round(float(t[k]) * 100)) for k in ("amount", "fee", "net")}
        return {
            **t,
            **cents,
            "object": "balance_transaction",
            "currency": "usd",
            "created": 1764424800 + i,
            "payout": "po_1003",
        }

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        assert req.method == "GET"
        if req.url.path == "/v1/payouts":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "po_1003",
                            "amount": 775200,
                            "currency": "usd",
                            "arrival_date": 1764633600,
                        }
                    ],
                    "has_more": False,
                },
            )
        objs = [stripe_obj(t, i) for i, t in enumerate(txns)]
        objs.reverse()  # Stripe lists newest first
        if "starting_after" in req.url.params:
            return httpx.Response(200, json={"data": objs[1:], "has_more": False})
        return httpx.Response(200, json={"data": objs[:1], "has_more": True})

    c = StripeConnector("rk_test_x", http=httpx.Client(transport=httpx.MockTransport(handler)))
    (p,) = payouts_from_stripe(c, ["po_1003"])
    assert p["currency"] == "USD" and len(p["transactions"]) == 2
    assert str(p["transactions"][0]["amount"]) == "5000"  # minor units -> decimal, oldest first
    assert any(r.url.params.get("payout") == "po_1003" for r in seen)
    with pytest.raises(ConnectorError):
        list(c.read("BalanceTransaction", ["amount"], payout="x; drop"))


def test_shopify_connector_sends_queries_only() -> None:
    with pytest.raises(ConnectorError):
        ShopifyConnector("evil.example.com", "shpat_x")
    bodies: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        bodies.append(body)
        assert body["query"].startswith("query ") and "mutation" not in body["query"]
        page2 = body["variables"]["after"] == "c1"
        node = {
            "id": f"gid://shopify/Order/{2 if page2 else 1}",
            "updatedAt": "2026-11-29T10:00:00Z",
            "lineItems": {"nodes": [{"sku": "SKU-BRB-RUN-001", "quantity": 2}]},
        }
        return httpx.Response(
            200,
            json={
                "data": {
                    "orders": {
                        "pageInfo": {"hasNextPage": not page2, "endCursor": "c1"},
                        "nodes": [node],
                    }
                }
            },
        )

    c = ShopifyConnector(
        "acme-apparel.myshopify.com",
        "shpat_x",
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    rows = list(
        c.read(
            "Order",
            ["updatedAt", "lineItems.sku", "lineItems.quantity"],
            since="2026-11-01T00:00:00Z",
        )
    )
    assert [r["lineItems.sku"] for r in rows] == ["SKU-BRB-RUN-001"] * 2
    assert "updated_at:>'2026-11-01T00:00:00Z'" in bodies[0]["query"]
    with pytest.raises(ConnectorError):
        c.query("Order", ["id } mutation { x"], None, None)
    with pytest.raises(ConnectorError):
        c.query("Order", ["id"], "updatedAt", "2026' OR 1")
    q = c.query(
        "DiscountNode", ["discount.title", "discount.customerGets.value.percentage"], None, None
    )
    assert "... on DiscountAutomaticBasic" in q and "... on DiscountPercentage" in q


def test_pricing_agent_through_mcp_gateway(client: TestClient) -> None:
    from uecp.agent_gateway import GatewayTools, SandboxExecutor, UecpClient

    creds = client.post(
        "/v1/clients", json={"name": "pricing agent", "roles": ["agent"]}, headers=ADMIN
    ).json()
    uecp = UecpClient("http://testserver", creds["client_id"], creds["client_secret"], http=client)
    sandbox = SandboxExecutor()
    tools = GatewayTools(uecp, sandbox, "agent:pricing-bot", "AUTONOMOUS_L3")
    args = {
        "promo_id": "BF-1",
        "brand_code": "BRAND_B",
        "channel": "MARKETPLACE_AMAZON",
        "sku_ids": SKUS,
    }
    blocked = tools.call("commerce_publish_promotion", {**args, "discount_pct": 35})
    assert blocked["decision"] == "HARD_BLOCK" and sandbox.writes == []
    ok = tools.call("commerce_publish_promotion", {**args, "discount_pct": 22})
    assert ok["decision"] == "ALLOW_COMMIT"
    assert [w["tool"] for w in sandbox.writes] == ["commerce.publish_promotion"]
