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
