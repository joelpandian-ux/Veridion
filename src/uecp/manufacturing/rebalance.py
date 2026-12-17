"""Shortage rebalancing: plants below safety stock supplied from plants with excess.

Each proposal is an intercompany stock transfer priced at the arm's-length
floor of the tenant's transfer pricing policy, and never takes the supplying
plant below its own safety stock plus a cover buffer. The proposals are
meant to go through ``sap_s4hana.create_intercompany_sto`` (and so through the
firewall) when someone acts on them.
"""

from __future__ import annotations

from decimal import ROUND_CEILING, Decimal
from typing import Any

from uecp.reference import ReferenceStore

CENT = Decimal("0.01")


def propose_rebalancing(
    tenant_id: str, ref: ReferenceStore, min_markup_pct: Decimal, cover_days: int = 14
) -> list[dict[str, Any]]:
    inv = ref.inventory(tenant_id)
    skus = sorted({s for plant in inv.values() for s in plant})
    out: list[dict[str, Any]] = []
    for sku in skus:
        short: list[tuple[str, Decimal]] = []
        spare: list[list[Any]] = []  # [plant, spare qty], qty drawn down below
        for plant, rows in inv.items():
            if sku not in rows:
                continue
            on_hand = Decimal(rows[sku]["on_hand"])
            safety = Decimal(rows[sku]["safety_stock"])
            keep = safety + ref.daily_usage(tenant_id, plant, sku) * cover_days
            if on_hand < safety:
                short.append((plant, safety - on_hand))
            elif on_hand > keep:
                spare.append([plant, on_hand - keep])
        spare.sort(key=lambda x: -x[1])
        try:
            cost = ref.standard_cost(tenant_id, sku)
        except Exception:  # noqa: BLE001 - no cost, no priced proposal
            continue
        price = (cost * (1 + min_markup_pct / 100)).quantize(CENT, rounding=ROUND_CEILING)
        for plant, need in short:
            for s in spare:
                if need <= 0:
                    break
                qty = min(need, s[1])
                if qty <= 0:
                    continue
                s[1] -= qty
                need -= qty
                out.append(
                    {
                        "uecp_sku_id": sku,
                        "supplying_plant": s[0],
                        "receiving_plant": plant,
                        "quantity": float(qty),
                        "transfer_price_usd": float(price),
                        "tool": "sap_s4hana.create_intercompany_sto",
                    }
                )
            if need > 0:
                out.append(
                    {
                        "uecp_sku_id": sku,
                        "receiving_plant": plant,
                        "unfilled_quantity": float(need),
                        "note": "no plant has spare stock; raise a purchase requisition",
                    }
                )
    return out
