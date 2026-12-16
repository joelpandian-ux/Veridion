from decimal import Decimal
from typing import Any

import pytest

from uecp.cdm import CommercialQuote
from uecp.simulation import compliant_unit_price, simulate_quote


def test_golden_numbers_from_cdm_spec(spec_quote: dict[str, Any]) -> None:
    """Exact figures from the CDM v1.2 firewall response example."""
    sim = simulate_quote(CommercialQuote.model_validate(spec_quote))
    assert sim.gross_revenue_usd == Decimal("78750.00")
    assert sim.total_landed_cost_usd == Decimal("67125.00")
    assert sim.projected_gross_margin_pct == Decimal("14.76")
    assert sim.leakage_vs_floor(Decimal(22)) == Decimal("5700.00")
    assert sim.projected_ar_exposure_usd == Decimal("490750.00")
    assert sim.credit_utilization_pct == Decimal("98.15")
    assert sim.max_line_discount_pct == Decimal("25.00")


def test_compliant_price_from_cdm_spec() -> None:
    assert compliant_unit_price(Decimal("268.50"), Decimal(22)) == Decimal("344.25")


def test_no_leakage_above_floor(spec_quote: dict[str, Any]) -> None:
    sim = simulate_quote(CommercialQuote.model_validate(spec_quote))
    assert sim.leakage_vs_floor(Decimal(10)) == Decimal("0.00")


def test_multi_line(spec_quote: dict[str, Any]) -> None:
    line2 = dict(
        spec_quote["line_items"][0],
        line_no=20,
        qty=10,
        proposed_unit_price=500,
        list_unit_price=500,
        erp_landed_cost_unit=100,
    )
    spec_quote["line_items"].append(line2)
    sim = simulate_quote(CommercialQuote.model_validate(spec_quote))
    assert sim.gross_revenue_usd == Decimal("83750.00")
    assert sim.total_landed_cost_usd == Decimal("68125.00")
    # (83750 - 68125) / 83750 = 18.656716...%
    assert sim.projected_gross_margin_pct == Decimal("18.66")


def test_bad_floor() -> None:
    with pytest.raises(ValueError):
        compliant_unit_price(Decimal(1), Decimal(100))
