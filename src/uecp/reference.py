"""Reference data the simulations need (standard costs, plant inventory).

Phase 1 reads a JSON snapshot per tenant from ``fixtures/reference``. From
Phase 3 this comes from the canonical entity graph fed by read-only connectors.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any


class ReferenceDataError(LookupError):
    pass


class ReferenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, dict[str, Any]] = {}

    def _tenant(self, tenant_id: str) -> dict[str, Any]:
        if tenant_id not in self._cache:
            path = self.root / f"{tenant_id}.json"
            if path.parent.resolve() != self.root.resolve() or not path.is_file():
                raise ReferenceDataError(f"no reference data for tenant {tenant_id}")
            self._cache[tenant_id] = json.loads(path.read_text())
        return self._cache[tenant_id]

    def standard_cost(self, tenant_id: str, sku_id: str) -> Decimal:
        try:
            return Decimal(self._tenant(tenant_id)["catalog"][sku_id]["standard_cost_usd"])
        except KeyError as exc:
            raise ReferenceDataError(f"no standard cost for {sku_id}") from exc

    def stock(self, tenant_id: str, plant: str, sku_id: str) -> tuple[Decimal, Decimal]:
        """Return (on_hand, safety_stock) for a SKU at a plant."""
        try:
            row = self._tenant(tenant_id)["inventory"][plant][sku_id]
        except KeyError as exc:
            raise ReferenceDataError(f"no inventory for {sku_id} at {plant}") from exc
        return Decimal(row["on_hand"]), Decimal(row["safety_stock"])

    # ------------------------------------------------------------ retail pack
    def retail_item(self, tenant_id: str, sku_id: str) -> dict[str, Any]:
        """List price, currency, landed cost (USD) and any MAP for a retail SKU."""
        try:
            row: dict[str, Any] = self._tenant(tenant_id)["retail_catalog"][sku_id]
        except KeyError as exc:
            raise ReferenceDataError(f"no retail catalog entry for {sku_id}") from exc
        return row

    def channel(self, tenant_id: str, channel: str) -> dict[str, Any]:
        """Commission, payment fee and FX buffer (percent of price) for a sales channel."""
        try:
            row: dict[str, Any] = self._tenant(tenant_id)["channels"][channel]
        except KeyError as exc:
            raise ReferenceDataError(f"no channel economics for {channel}") from exc
        return row

    def fx_to_usd(self, tenant_id: str, currency: str) -> Decimal:
        if currency == "USD":
            return Decimal(1)
        try:
            return Decimal(self._tenant(tenant_id)["fx_to_usd"][currency])
        except KeyError as exc:
            raise ReferenceDataError(f"no FX rate for {currency}") from exc

    # ------------------------------------------------------- manufacturing pack
    def bom(self, tenant_id: str, parent_sku_id: str) -> dict[str, Any]:
        try:
            row: dict[str, Any] = self._tenant(tenant_id)["boms"][parent_sku_id]
        except KeyError as exc:
            raise ReferenceDataError(f"no BOM for {parent_sku_id}") from exc
        return row

    def open_pos(self, tenant_id: str, plant: str, sku_id: str) -> list[dict[str, Any]]:
        return [
            p
            for p in self._tenant(tenant_id).get("open_pos", [])
            if p["plant"] == plant and p["uecp_sku_id"] == sku_id
        ]

    def daily_usage(self, tenant_id: str, plant: str, sku_id: str) -> Decimal:
        row = self._tenant(tenant_id).get("daily_usage", {}).get(plant, {})
        return Decimal(str(row.get(sku_id, "0")))

    def inventory(self, tenant_id: str) -> dict[str, dict[str, Any]]:
        inv: dict[str, dict[str, Any]] = self._tenant(tenant_id).get("inventory", {})
        return inv

    # ---------------------------------------------------------- healthcare pack
    def section(self, tenant_id: str, name: str) -> Any:
        """A whole reference section (lot trace, vendors, coordinators...), or ``{}``."""
        return self._tenant(tenant_id).get(name, {})

    def vendor(self, tenant_id: str, vendor_id: str) -> dict[str, Any]:
        try:
            row: dict[str, Any] = self._tenant(tenant_id)["vendors"][vendor_id]
        except KeyError as exc:
            raise ReferenceDataError(f"no vendor master record for {vendor_id}") from exc
        return row
