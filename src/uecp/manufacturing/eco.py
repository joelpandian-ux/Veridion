"""Engineering Change Order pre-flight (Manufacturing playbook steps 2 and 3).

When PLM releases an ECO that replaces component A with component B in a
parent's BOM, the simulation looks at every affected plant: stock of A on
hand and its value at standard cost, open purchase orders for A, and how many
days of production that stock covers. It then proposes a per-plant cutover:

* A is safety-critical: cut over everywhere on the requested date and
  quarantine remaining A (never burn it off);
* a plant holds no A: cut over on the requested date;
* a plant holds A: hold its effective date until the stock is consumed, or
  move the excess to service spares; cancel its open POs for A either way.

Numbers come from reference data (BOMs, inventory, usage, open POs), never
from the caller.
"""

from __future__ import annotations

from datetime import date, timedelta
from decimal import ROUND_CEILING, Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from uecp.reference import ReferenceDataError, ReferenceStore

CENT = Decimal("0.01")


class EcoArgs(BaseModel):
    """Arguments of ``plm.release_eco``."""

    model_config = ConfigDict(extra="forbid")

    eco_number: str = Field(min_length=1, max_length=60)
    parent_sku_id: str
    old_component: str
    new_component: str
    effective_date: date
    plants: list[str] = Field(min_length=1, max_length=200)


def simulate_eco(tenant_id: str, args: EcoArgs, ref: ReferenceStore) -> dict[str, Any]:
    bom = ref.bom(tenant_id, args.parent_sku_id)
    comp = next((c for c in bom["components"] if c["uecp_sku_id"] == args.old_component), None)
    if comp is None:
        raise ReferenceDataError(
            f"{args.old_component} is not in the BOM of {args.parent_sku_id} "
            f"(revision {bom.get('revision')})"
        )
    safety_critical = bool(comp.get("safety_critical", False))
    cost = ref.standard_cost(tenant_id, args.old_component)
    plants: list[dict[str, Any]] = []
    total_value = Decimal(0)
    for plant in args.plants:
        try:
            on_hand, _safety = ref.stock(tenant_id, plant, args.old_component)
        except ReferenceDataError:
            on_hand = Decimal(0)
        pos = ref.open_pos(tenant_id, plant, args.old_component)
        usage = ref.daily_usage(tenant_id, plant, args.old_component)
        value = (on_hand * cost).quantize(CENT)
        total_value += value
        days = int((on_hand / usage).to_integral_value(ROUND_CEILING)) if usage > 0 else None
        if safety_critical:
            action = "cut_over_and_quarantine_old_stock" if on_hand else "cut_over"
            cutover = args.effective_date
        elif on_hand == 0:
            action, cutover = "cut_over", args.effective_date
        elif days is not None:
            action = "hold_until_stock_consumed"
            cutover = max(args.effective_date, date.today() + timedelta(days=days))
        else:
            action, cutover = "move_to_service_spares", args.effective_date
        plants.append(
            {
                "plant": plant,
                "old_component_on_hand": float(on_hand),
                "stock_value_usd": float(value),
                "daily_usage": float(usage),
                "days_of_stock": days,
                "open_pos": [p["po_number"] for p in pos],
                "open_po_qty": float(sum((Decimal(str(p["qty"])) for p in pos), Decimal(0))),
                "proposed_action": action,
                "proposed_effective_date": cutover.isoformat(),
                "cancel_open_pos": bool(pos),
            }
        )
    with_stock = [p for p in plants if p["old_component_on_hand"] > 0]
    return {
        "bom_revision": bom.get("revision"),
        "safety_critical": safety_critical,
        "old_component_standard_cost_usd": float(cost),
        "total_stock_value_usd": float(total_value),
        "max_plant_stock_value_usd": max((p["stock_value_usd"] for p in plants), default=0.0),
        "plants_with_stock": [p["plant"] for p in with_stock],
        "open_po_count": sum(len(p["open_pos"]) for p in plants),
        "plants": plants,
    }
