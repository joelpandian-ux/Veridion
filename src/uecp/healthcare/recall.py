"""Multi-facility lot recall quarantine (Healthcare playbook steps 2 and 3).

Given a recall notice for a lot, the lot trace (``BatchLotTrace`` records from
every facility's ERP and the dispense/implant log) is walked to find every
unit, and one action is planned per location:

* stock in a warehouse or clinic: an ERP inventory block on the lot at that
  location and a reverse-logistics RMA;
* dispensed or implanted units: a patient outreach task routed to that
  clinic's clinical coordinator, carrying only the patient *token*, never a
  name or MRN (those stay in the EHR inside the customer network).

The recall registry also feeds the pre-write check on purchase orders and
stock transfers (``recalled_lot_block``), and is rebuilt from the audit vault
on start-up, so a restart cannot forget a recall.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any

from uecp.audit.vault import AuditVault

RECALL_KIND = "healthcare.recall"


class RecallRegistry:
    def __init__(self, vault: AuditVault) -> None:
        self.vault = vault
        self._lots: dict[str, set[str]] = defaultdict(set)
        self._loaded: set[str] = set()
        self._lock = threading.Lock()

    def _load(self, tenant_id: str) -> None:
        if tenant_id in self._loaded:
            return
        for e in self.vault.recent(tenant_id, (RECALL_KIND,), 100_000):
            self._lots[tenant_id].add(e.payload["lot_number"])
        self._loaded.add(tenant_id)

    def add(self, tenant_id: str, lot_number: str) -> None:
        with self._lock:
            self._load(tenant_id)
            self._lots[tenant_id].add(lot_number)

    def recalled(self, tenant_id: str) -> set[str]:
        with self._lock:
            self._load(tenant_id)
            return set(self._lots[tenant_id])


def plan_recall(
    lot_number: str, trace: list[dict[str, Any]], coordinators: dict[str, str]
) -> dict[str, Any]:
    started = time.perf_counter()
    rows = [r for r in trace if r["lot_number"] == lot_number]
    blocks, rmas, outreach = [], [], []
    by_kind: dict[str, float] = defaultdict(float)
    for r in rows:
        qty = float(r.get("qty", 0))
        kind = r["location_kind"]  # warehouse | clinic_consignment | patient
        by_kind[kind] += qty
        if kind in ("warehouse", "clinic_consignment"):
            blocks.append(
                {
                    "action": "erp.block_lot",
                    "system": r.get("system", "erp"),
                    "location": r["location_code"],
                    "lot_number": lot_number,
                    "qty": qty,
                    "blocks": ["purchase_orders", "transfers", "dispense"],
                }
            )
            rmas.append(
                {
                    "action": "rma.create",
                    "location": r["location_code"],
                    "lot_number": lot_number,
                    "qty": qty,
                }
            )
        elif kind == "patient":
            clinic = r["location_code"]
            outreach.append(
                {
                    "action": "ehr.outreach_task",
                    "clinic": clinic,
                    "assignee": coordinators.get(clinic, coordinators.get("default", "")),
                    "patient_token": r["patient_token"],
                    "procedure": r.get("event", "dispensed"),
                    "channel": "secure EHR inbox",
                }
            )
    return {
        "lot_number": lot_number,
        "locations": len({r["location_code"] for r in rows}),
        "units": {k: v for k, v in sorted(by_kind.items())},
        "inventory_blocks": blocks,
        "rma_tickets": rmas,
        "patient_outreach": outreach,
        "trace_ms": round((time.perf_counter() - started) * 1000, 2),
    }
