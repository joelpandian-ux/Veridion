"""Promotion publish firewall: net contribution margin and MAP before a promo goes live.

For every SKU in the promotion the simulation works out, from the tenant's
reference data (never from numbers the agent supplies):

    promo price      = list price x (1 - discount)
    net revenue      = promo price in USD x (1 - commission - payment fee - FX buffer)
    net margin %     = (net revenue - landed cost) / promo price in USD

and whether the promo price undercuts a Minimum Advertised Price agreement.
It also solves for the deepest discount that keeps every SKU above the
margin floor and at or above MAP, rounded down to a whole percent: that is
the compliant cap the firewall proposes when it blocks.
"""

from __future__ import annotations

from datetime import datetime
from decimal import ROUND_FLOOR, Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from uecp.reference import ReferenceStore

CENT = Decimal("0.01")
HUNDRED = Decimal(100)


class PromotionArgs(BaseModel):
    """Arguments of ``commerce.publish_promotion`` (a Shopify price rule, marketplace deal...)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    promo_id: str = Field(min_length=1, max_length=120)
    title: str = ""
    brand_code: str
    channel: str = Field(description="e.g. D2C_SHOPIFY, MARKETPLACE_AMAZON, POS_STORES")
    discount_pct: Decimal = Field(gt=0, lt=100)
    sku_ids: list[str] = Field(min_length=1, max_length=500)
    starts_at: datetime | None = None
    ends_at: datetime | None = None


def _q(x: Decimal) -> Decimal:
    return x.quantize(CENT)


def simulate_promotion(
    args: PromotionArgs, ref: ReferenceStore, floor_pct: Decimal | None
) -> dict[str, Any]:
    ch = ref.channel(args.tenant_id, args.channel)
    take = (
        Decimal(str(ch.get("commission_pct", 0)))
        + Decimal(str(ch.get("payment_fee_pct", 0)))
        + Decimal(str(ch.get("fx_buffer_pct", 0)))
    ) / HUNDRED
    keep = 1 - take
    d = args.discount_pct / HUNDRED
    items, undercuts = [], []
    caps_margin, caps_map = [], []
    for sku in args.sku_ids:
        it = ref.retail_item(args.tenant_id, sku)
        list_price = Decimal(str(it["list_price"]))
        fx = ref.fx_to_usd(args.tenant_id, it.get("currency", "USD"))
        landed = Decimal(str(it["landed_cost_usd"]))
        price = list_price * (1 - d)
        price_usd = price * fx
        net = price_usd * keep
        margin = (net - landed) / price_usd * HUNDRED if price_usd else Decimal(-100)
        row: dict[str, Any] = {
            "uecp_sku_id": sku,
            "list_price": float(list_price),
            "promo_price": float(_q(price)),
            "currency": it.get("currency", "USD"),
            "landed_cost_usd": float(landed),
            "net_revenue_usd": float(_q(net)),
            "net_margin_pct": float(_q(margin)),
        }
        if floor_pct is not None and keep > floor_pct / HUNDRED:
            # price_usd * (keep - floor) >= landed  ->  max discount
            min_price = landed / (keep - floor_pct / HUNDRED) / fx
            caps_margin.append((1 - min_price / list_price) * HUNDRED)
        if it.get("map_price") is not None:
            map_price = Decimal(str(it["map_price"]))
            row["map_price"] = float(map_price)
            caps_map.append((1 - map_price / list_price) * HUNDRED)
            if _q(price) < map_price:
                undercuts.append(
                    {
                        "uecp_sku_id": sku,
                        "promo_price": float(_q(price)),
                        "map_price": float(map_price),
                        "agreement": it.get("map_agreement", ""),
                    }
                )
        items.append(row)

    def cap(xs: list[Decimal]) -> float | None:
        return float(max(min(xs), Decimal(0)).to_integral_value(ROUND_FLOOR)) if xs else None

    cap_margin, cap_map = cap(caps_margin), cap(caps_map)
    suggested = min((c for c in (cap_margin, cap_map) if c is not None), default=None)
    worst = min(items, key=lambda r: r["net_margin_pct"])
    return {
        "channel_take_rate_pct": float(_q(take * HUNDRED)),
        "items": items,
        "min_net_margin_pct": worst["net_margin_pct"],
        "worst_sku": worst["uecp_sku_id"],
        "map_undercut_count": len(undercuts),
        "map_undercuts": undercuts,
        "max_discount_for_margin_pct": cap_margin,
        "max_discount_for_map_pct": cap_map,
        "suggested_max_discount_pct": suggested,
    }
