"""Quote margin and credit simulation (FR-C02).

All arithmetic uses ``Decimal``. Results are rounded half-up to cents for money
and to two decimals for percentages, matching the CDM v1.2 response contract.
The full-precision trace is kept so the audit vault can show its working.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_CEILING, ROUND_HALF_UP, Decimal

from uecp.cdm import CommercialQuote

CENT = Decimal("0.01")
HUNDRED = Decimal(100)


def _money(x: Decimal) -> Decimal:
    return x.quantize(CENT, rounding=ROUND_HALF_UP)


def _pct(x: Decimal) -> Decimal:
    return x.quantize(CENT, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class QuoteSimulation:
    gross_revenue_usd: Decimal
    total_landed_cost_usd: Decimal
    projected_gross_margin_pct: Decimal
    projected_ar_exposure_usd: Decimal
    credit_utilization_pct: Decimal
    max_line_discount_pct: Decimal
    trace: list[str] = field(default_factory=list)

    def leakage_vs_floor(self, floor_pct: Decimal) -> Decimal:
        """Margin dollars lost versus a margin floor (0 if at or above it)."""
        required = self.gross_revenue_usd * floor_pct / HUNDRED
        actual = self.gross_revenue_usd - self.total_landed_cost_usd
        return _money(max(Decimal(0), required - actual))

    def as_opa_input(self) -> dict[str, float]:
        """Numbers for Rego. Comparisons only, so float is safe here."""
        return {
            "gross_revenue_usd": float(self.gross_revenue_usd),
            "total_landed_cost_usd": float(self.total_landed_cost_usd),
            "projected_gross_margin_pct": float(self.projected_gross_margin_pct),
            "projected_ar_exposure_usd": float(self.projected_ar_exposure_usd),
            "credit_utilization_pct": float(self.credit_utilization_pct),
            "max_line_discount_pct": float(self.max_line_discount_pct),
        }


def _line_discount_pct(list_price: Decimal, proposed: Decimal) -> Decimal:
    if list_price == 0:
        return Decimal(0)
    return (list_price - proposed) / list_price * HUNDRED


def simulate_quote(quote: CommercialQuote) -> QuoteSimulation:
    """Compute revenue, landed cost, margin and credit exposure for a quote.

    Amounts are assumed to be in USD (the CDM v1.2 quote payload carries USD
    credit fields). Multi-currency FX conversion arrives with the FX module.
    """
    trace: list[str] = []
    revenue = Decimal(0)
    cost = Decimal(0)
    max_disc = Decimal(0)
    for li in quote.line_items:
        line_rev = li.qty * li.proposed_unit_price
        line_cost = li.qty * li.erp_landed_cost_unit
        disc = _line_discount_pct(li.list_unit_price, li.proposed_unit_price)
        max_disc = max(max_disc, disc)
        revenue += line_rev
        cost += line_cost
        trace.append(
            f"line {li.line_no}: revenue {li.qty} x {li.proposed_unit_price} = {line_rev}; "
            f"landed cost {li.qty} x {li.erp_landed_cost_unit} = {line_cost}; "
            f"discount vs list {disc:.4f}%"
        )

    margin_pct = (revenue - cost) / revenue * HUNDRED if revenue else Decimal(0)
    trace.append(f"gross margin = ({revenue} - {cost}) / {revenue} = {margin_pct:.6f}%")

    cp = quote.counterparty
    exposure = cp.current_ar_exposure_usd + revenue
    utilization = exposure / cp.credit_limit_usd * HUNDRED if cp.credit_limit_usd else HUNDRED
    trace.append(
        f"AR exposure = {cp.current_ar_exposure_usd} + {revenue} = {exposure}; "
        f"utilization = {exposure} / {cp.credit_limit_usd} = {utilization:.6f}%"
    )

    return QuoteSimulation(
        gross_revenue_usd=_money(revenue),
        total_landed_cost_usd=_money(cost),
        projected_gross_margin_pct=_pct(margin_pct),
        projected_ar_exposure_usd=_money(exposure),
        credit_utilization_pct=_pct(utilization),
        max_line_discount_pct=_pct(max_disc),
        trace=trace,
    )


def compliant_unit_price(
    landed_cost_unit: Decimal, floor_pct: Decimal, increment: Decimal = Decimal("0.05")
) -> Decimal:
    """Lowest unit price that meets ``floor_pct`` margin, rounded UP to ``increment``.

    Example from the CDM spec: cost 268.50, floor 22% -> 268.50 / 0.78 = 344.2307...
    -> 344.25 at a 0.05 price increment.
    """
    if not Decimal(0) <= floor_pct < HUNDRED:
        raise ValueError("floor_pct must be in [0, 100)")
    raw = landed_cost_unit / (1 - floor_pct / HUNDRED)
    steps = (raw / increment).to_integral_value(rounding=ROUND_CEILING)
    return (steps * increment).quantize(increment)
