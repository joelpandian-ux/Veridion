"""Variance to cause (FR-E03): why did gross margin move, and who moved it?

Splits the change in gross margin dollars between two periods into effects
that add up exactly to the change:

* volume  - more or fewer units, at the base period's average unit margin
* mix     - a different blend of products, at each product's base unit margin
* price   - selling the current units at different prices than in the base
* cost    - landed cost per unit moving
* new     - margin from products sold only in the current period
* dropped - margin lost from products sold only in the base period

Then the price effect, the one people and agents control, is attributed line
by line to who quoted it and to what the firewall decided (allowed, approved
override, blocked), so a margin drop can be traced to an agent and a rule.

    M1 - M0 = volume + mix + price + cost + new - dropped     (exact, to the cent)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from uecp.cdm import CommercialQuote

CENT = Decimal("0.01")
ZERO = Decimal(0)


def _m(x: Decimal) -> float:
    return float(x.quantize(CENT, rounding=ROUND_HALF_UP))


@dataclass(frozen=True)
class QuoteFact:
    """A quote with what happened to it."""

    quote: CommercialQuote
    decision: str = "ALLOW_COMMIT"  # firewall outcome
    approved: bool | None = None  # for quarantined quotes: was the override approved
    violated: tuple[str, ...] = ()


@dataclass
class _Agg:
    qty: Decimal = ZERO
    revenue: Decimal = ZERO
    cost: Decimal = ZERO

    @property
    def price(self) -> Decimal:
        return self.revenue / self.qty if self.qty else ZERO

    @property
    def unit_cost(self) -> Decimal:
        return self.cost / self.qty if self.qty else ZERO

    @property
    def margin(self) -> Decimal:
        return self.revenue - self.cost


def _committed(f: QuoteFact) -> bool:
    """Only quotes that went through count toward realised margin."""
    if f.decision in ("ALLOW_COMMIT", "ALLOW_WITH_REDACTION"):
        return True
    return f.decision == "QUARANTINE_APPROVAL_REQUIRED" and f.approved is True


def _by_sku(facts: list[QuoteFact]) -> dict[str, _Agg]:
    out: dict[str, _Agg] = defaultdict(_Agg)
    for f in facts:
        if not _committed(f):
            continue
        for li in f.quote.line_items:
            a = out[li.uecp_sku_id]
            a.qty += li.qty
            a.revenue += li.qty * li.proposed_unit_price
            a.cost += li.qty * li.erp_landed_cost_unit
    return dict(out)


def _cause(f: QuoteFact) -> str:
    if f.decision == "QUARANTINE_APPROVAL_REQUIRED" and f.approved:
        return "approved override of " + ", ".join(f.violated or ("a policy",))
    if f.violated:
        return "allowed with violations (shadow or L1): " + ", ".join(f.violated)
    return "within policy"


def explain_variance(base: list[QuoteFact], current: list[QuoteFact]) -> dict[str, Any]:
    b, c = _by_sku(base), _by_sku(current)
    common = sorted(set(b) & set(c))
    m0 = sum((a.margin for a in b.values()), ZERO)
    m1 = sum((a.margin for a in c.values()), ZERO)

    tq0 = sum((b[s].qty for s in common), ZERO)
    tq1 = sum((c[s].qty for s in common), ZERO)
    m0_common = sum((b[s].margin for s in common), ZERO)
    avg_unit_margin0 = m0_common / tq0 if tq0 else ZERO

    volume = (tq1 - tq0) * avg_unit_margin0
    mix = ZERO
    price = ZERO
    cost = ZERO
    per_sku: list[dict[str, Any]] = []
    for s in common:
        unit_m0 = b[s].price - b[s].unit_cost
        share0 = b[s].qty / tq0 if tq0 else ZERO
        share1 = c[s].qty / tq1 if tq1 else ZERO
        sku_mix = tq1 * (share1 - share0) * unit_m0
        sku_price = c[s].qty * (c[s].price - b[s].price)
        sku_cost = -c[s].qty * (c[s].unit_cost - b[s].unit_cost)
        mix += sku_mix
        price += sku_price
        cost += sku_cost
        per_sku.append(
            {
                "uecp_sku_id": s,
                "base": {
                    "qty": float(b[s].qty),
                    "avg_price": _m(b[s].price),
                    "avg_unit_cost": _m(b[s].unit_cost),
                    "margin_usd": _m(b[s].margin),
                },
                "current": {
                    "qty": float(c[s].qty),
                    "avg_price": _m(c[s].price),
                    "avg_unit_cost": _m(c[s].unit_cost),
                    "margin_usd": _m(c[s].margin),
                },
                "mix_usd": _m(sku_mix),
                "price_usd": _m(sku_price),
                "cost_usd": _m(sku_cost),
            }
        )
    new = sum((c[s].margin for s in set(c) - set(b)), ZERO)
    dropped = sum((b[s].margin for s in set(b) - set(c)), ZERO)

    # Attribute the price effect line by line: who quoted it, and under what decision.
    by_actor: dict[str, Decimal] = defaultdict(lambda: ZERO)
    by_cause: dict[str, Decimal] = defaultdict(lambda: ZERO)
    by_actor_type: dict[str, Decimal] = defaultdict(lambda: ZERO)
    lines: list[dict[str, Any]] = []
    for f in current:
        if not _committed(f):
            continue
        a = f.quote.actor_context
        actor = a.agent_id or a.user_id or a.actor_type.value
        for li in f.quote.line_items:
            if li.uecp_sku_id not in b:
                continue
            eff = li.qty * (li.proposed_unit_price - b[li.uecp_sku_id].price)
            by_actor[actor] += eff
            by_actor_type[a.actor_type.value] += eff
            by_cause[_cause(f)] += eff
            lines.append(
                {
                    "native_id": f.quote.source_system.native_id,
                    "actor": actor,
                    "uecp_sku_id": li.uecp_sku_id,
                    "price_effect_usd": _m(eff),
                    "cause": _cause(f),
                }
            )
    lines.sort(key=lambda r: (r["price_effect_usd"], r["native_id"]))

    def ranked(d: dict[str, Decimal]) -> list[dict[str, Any]]:
        return [
            {"key": k, "price_effect_usd": _m(v)}
            for k, v in sorted(d.items(), key=lambda kv: kv[1])
        ]

    effects = {
        "volume_usd": volume,
        "mix_usd": mix,
        "price_usd": price,
        "cost_usd": cost,
        "new_products_usd": new,
        "dropped_products_usd": -dropped,
    }
    total = sum(effects.values(), ZERO)
    return {
        "base": {
            "quotes": sum(1 for f in base if _committed(f)),
            "margin_usd": _m(m0),
            "revenue_usd": _m(sum((a.revenue for a in b.values()), ZERO)),
        },
        "current": {
            "quotes": sum(1 for f in current if _committed(f)),
            "margin_usd": _m(m1),
            "revenue_usd": _m(sum((a.revenue for a in c.values()), ZERO)),
        },
        "change_usd": _m(m1 - m0),
        "effects": {k: _m(v) for k, v in effects.items()},
        "unexplained_usd": _m(m1 - m0 - total),  # rounding only; the split is exact
        "price_effect_by_actor": ranked(by_actor),
        "price_effect_by_actor_type": ranked(by_actor_type),
        "price_effect_by_cause": ranked(by_cause),
        "largest_price_effects": lines[:15],
        "by_sku": per_sku,
        "excluded_quotes": {
            "base": sum(1 for f in base if not _committed(f)),
            "current": sum(1 for f in current if not _committed(f)),
            "why": "blocked or rejected quotes never became revenue",
        },
    }
