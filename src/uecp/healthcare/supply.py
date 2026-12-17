"""Pre-write checks on healthcare supply orders and stock transfers.

``erp.create_purchase_order`` and ``erp.transfer_stock`` are simulated into a
``SupplyOrder`` object for the policy engine:

* ``recalled_lots``: lots named on the order that are in the recall registry
  (a recall issued through ``POST /v1/healthcare/recalls``) or on the
  reference quarantine list;
* ``expired_credentials``: vendor credentials (state license, FDA
  registration, ISO 13485 certificate...) that have lapsed by the order date.
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from uecp.reference import ReferenceStore


class SupplyLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_code: str
    lot_number: str | None = None
    qty: Decimal = Field(gt=0)
    unit_price_usd: Decimal = Field(ge=0, default=Decimal(0))


class SupplyOrderArgs(BaseModel):
    """Arguments of ``erp.create_purchase_order`` and ``erp.transfer_stock``."""

    model_config = ConfigDict(extra="forbid")

    order_ref: str = Field(min_length=1, max_length=60)
    facility: str
    vendor_id: str | None = None
    from_location: str | None = None
    lines: list[SupplyLine] = Field(min_length=1, max_length=500)
    order_date: date | None = None


def simulate_supply_order(
    tenant_id: str,
    kind: Literal["purchase_order", "transfer"],
    args: SupplyOrderArgs,
    ref: ReferenceStore,
    recalled: set[str],
) -> dict[str, Any]:
    on = args.order_date or date.today()
    quarantined = set(ref.section(tenant_id, "quarantined_lots") or [])
    lots = sorted({li.lot_number for li in args.lines if li.lot_number})
    hit = [lot for lot in lots if lot in recalled or lot in quarantined]
    expired: list[str] = []
    vendor_name = None
    if kind == "purchase_order" and args.vendor_id:
        v = ref.vendor(tenant_id, args.vendor_id)
        vendor_name = v.get("name")
        for c in v.get("credentials", []):
            if date.fromisoformat(c["expires"]) < on:
                expired.append(f"{c['type']} (expired {c['expires']})")
    value = sum((li.qty * li.unit_price_usd for li in args.lines), Decimal(0))
    return {
        "kind": kind,
        "facility": args.facility,
        "vendor_id": args.vendor_id,
        "vendor_name": vendor_name,
        "lots": lots,
        "recalled_lots": hit,
        "expired_credentials": expired,
        "order_value_usd": float(value),
    }
