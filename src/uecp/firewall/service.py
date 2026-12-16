"""Synchronous pre-write firewall evaluation (FR-C01..C03, NFR-01, NFR-02).

Flow: validate canonical quote -> deterministic simulation -> OPA policy
evaluation -> tiered decision -> approval ticket (if quarantined) -> audit vault.
No LLM is called on this path, which keeps it deterministic and inside the
250 ms p95 budget.
"""

from __future__ import annotations

import time
from decimal import Decimal
from enum import StrEnum
from typing import Any

from uecp.audit import AuditVault
from uecp.cdm import CommercialQuote
from uecp.firewall.approvals import ApprovalStore
from uecp.ids import prefixed
from uecp.policy import FilePolicyStore, OpaClient, OpaError, PolicySet
from uecp.simulation import compliant_unit_price, simulate_quote

OPA_PACKAGE = "uecp/firewall"


class Decision(StrEnum):
    ALLOW_COMMIT = "ALLOW_COMMIT"
    QUARANTINE_APPROVAL_REQUIRED = "QUARANTINE_APPROVAL_REQUIRED"
    HARD_BLOCK = "HARD_BLOCK"
    ALLOW_WITH_REDACTION = "ALLOW_WITH_REDACTION"


def _num(x: Decimal) -> float:
    return float(x)


class FirewallService:
    def __init__(
        self,
        policies: FilePolicyStore,
        opa: OpaClient,
        vault: AuditVault,
        approvals: ApprovalStore,
    ) -> None:
        self.policies = policies
        self.opa = opa
        self.vault = vault
        self.approvals = approvals

    def evaluate_quote(self, quote: CommercialQuote) -> dict[str, Any]:
        started = time.perf_counter()
        evaluation_id = prefixed("eval")
        policy_set = self.policies.load(quote.tenant_id)
        sim = simulate_quote(quote)

        context = {
            "brand_code": quote.brand_context.brand_code,
            "channel": quote.brand_context.channel,
            "uecp_entity_id": quote.legal_entity.uecp_entity_id,
            "jurisdiction": quote.legal_entity.jurisdiction,
            "actor_type": quote.actor_context.actor_type.value,
        }
        opa_input = {
            "context": context,
            "simulation": sim.as_opa_input(),
            "policies": policy_set.opa_input(),
        }

        engine_error: str | None = None
        try:
            result = self.opa.evaluate(OPA_PACKAGE, opa_input)
            decision = Decision(result["decision"])
            violations: list[dict[str, Any]] = list(result.get("violations", []))
            evaluated: list[str] = sorted(result.get("evaluated", []))
        except (OpaError, KeyError, ValueError) as exc:
            engine_error = str(exc)
            violations, evaluated = [], []
            decision = (
                Decision.ALLOW_COMMIT if policy_set.fail_mode == "open" else Decision.HARD_BLOCK
            )

        violated_ids = {v["policy_id"] for v in violations}
        floor = self._margin_floor(policy_set, evaluated)

        simulation_out: dict[str, Any] = {
            "gross_revenue_usd": _num(sim.gross_revenue_usd),
            "total_landed_cost_usd": _num(sim.total_landed_cost_usd),
            "projected_gross_margin_pct": _num(sim.projected_gross_margin_pct),
            "policy_floor_margin_pct": _num(floor) if floor is not None else None,
            "margin_leakage_usd": _num(sim.leakage_vs_floor(floor)) if floor is not None else 0.0,
            "projected_ar_exposure_usd": _num(sim.projected_ar_exposure_usd),
            "credit_utilization_pct": _num(sim.credit_utilization_pct),
        }

        violated_out = [
            {
                "policy_id": v["policy_id"],
                "rule_name": v["rule_name"],
                "severity": v["severity"],
                "message": v["message"],
                "compiled_rego_ref": self.policies.rego_ref,
            }
            for v in sorted(violations, key=lambda v: v["policy_id"])
        ]

        remediation: dict[str, Any] | None = None
        if decision in (Decision.QUARANTINE_APPROVAL_REQUIRED, Decision.HARD_BLOCK):
            remediation = self._remediation(
                quote, policy_set, evaluation_id, decision, violated_ids, floor
            )

        latency_ms = round((time.perf_counter() - started) * 1000)
        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": decision.value,
            "latency_ms": latency_ms,
            "deterministic_simulation": simulation_out,
            "violated_policies": violated_out,
            "policy_checks_passed": [p for p in evaluated if p not in violated_ids],
            "remediation_workflow": remediation,
        }
        if engine_error:
            response["engine_error"] = engine_error

        entry = self.vault.append(
            quote.tenant_id,
            kind="firewall.evaluation",
            ref_id=evaluation_id,
            payload={
                "request": quote.model_dump(mode="json", by_alias=True, exclude_none=True),
                "policy_set_version": policy_set.version,
                "rego_ref": self.policies.rego_ref,
                "opa_input": opa_input,
                "simulation_trace": sim.trace,
                "response": response,
            },
        )
        if remediation is not None:
            remediation["audit_vault_merkle_hash"] = "0x" + entry.entry_hash
        response["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        return response

    @staticmethod
    def _margin_floor(policy_set: PolicySet, evaluated: list[str]) -> Decimal | None:
        floors = [
            Decimal(str(p.params["min_margin_pct"]))
            for p in policy_set.policies
            if p.type == "margin_floor" and p.policy_id in evaluated
        ]
        return max(floors) if floors else None

    def _remediation(
        self,
        quote: CommercialQuote,
        policy_set: PolicySet,
        evaluation_id: str,
        decision: Decision,
        violated_ids: set[str],
        floor: Decimal | None,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if decision == Decision.QUARANTINE_APPROVAL_REQUIRED:
            routed: list[str] = []
            for pid in sorted(violated_ids):
                for a in policy_set.by_id(pid).approvers:
                    if a not in routed:
                        routed.append(a)
            ticket = self.approvals.create(
                quote.tenant_id, evaluation_id, routed, sorted(violated_ids)
            )
            out["approval_ticket_id"] = ticket.approval_ticket_id
            out["routed_to"] = routed
        else:
            out["approval_ticket_id"] = None
            out["routed_to"] = []
            out["instructions"] = "Hard block: change the transaction; overrides are not allowed."

        margin_violated = any(policy_set.by_id(pid).type == "margin_floor" for pid in violated_ids)
        if floor is not None and margin_violated:
            lines = [
                {
                    "line_no": li.line_no,
                    "suggested_unit_price": float(
                        compliant_unit_price(
                            li.erp_landed_cost_unit, floor, policy_set.price_increment
                        )
                    ),
                }
                for li in quote.line_items
            ]
            out["suggested_line_prices"] = lines
            if len(lines) == 1:
                out["suggested_compliant_unit_price"] = lines[0]["suggested_unit_price"]
        return out
