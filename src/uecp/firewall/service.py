"""Synchronous pre-write firewall evaluation (FR-C01..C03, FR-D03, NFR-01, NFR-02).

Flow: validate canonical payload -> deterministic simulation -> OPA policy
evaluation -> tiered decision -> autonomy level -> approval ticket (if
quarantined) -> audit vault. No LLM is called on this path, which keeps it
deterministic and inside the 250 ms p95 budget.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Any, Protocol

from uecp.audit import AuditVault
from uecp.cdm import CommercialQuote
from uecp.firewall.approvals import ApprovalRepository, ApprovalTicket
from uecp.ids import prefixed
from uecp.policy import OpaClient, OpaError, PolicyRepository, PolicySet
from uecp.simulation import compliant_unit_price, simulate_quote

OPA_PACKAGE = "uecp/firewall"


class Decision(StrEnum):
    ALLOW_COMMIT = "ALLOW_COMMIT"
    QUARANTINE_APPROVAL_REQUIRED = "QUARANTINE_APPROVAL_REQUIRED"
    HARD_BLOCK = "HARD_BLOCK"
    ALLOW_WITH_REDACTION = "ALLOW_WITH_REDACTION"


class Autonomy(StrEnum):
    """FR-D03 graduated autonomy."""

    L1 = "L1"  # shadow: observe and alert, never stop the write
    L2 = "L2"  # draft: every write waits for one-click human approval
    L3 = "L3"  # autonomous: policy decision applies, write proceeds when allowed


def apply_autonomy(policy_decision: Decision, level: Autonomy) -> Decision:
    if level == Autonomy.L1:
        return Decision.ALLOW_COMMIT
    if level == Autonomy.L2 and policy_decision != Decision.HARD_BLOCK:
        return Decision.QUARANTINE_APPROVAL_REQUIRED
    return policy_decision


@dataclass(frozen=True)
class PolicyOutcome:
    decision: Decision
    violations: list[dict[str, Any]]
    evaluated: list[str]
    engine_error: str | None

    @property
    def violated_ids(self) -> set[str]:
        return {v["policy_id"] for v in self.violations}


class TicketNotifier(Protocol):
    def ticket_opened(self, ticket: ApprovalTicket, summary: dict[str, Any]) -> None: ...

    def ticket_decided(self, ticket: ApprovalTicket, response_url: str | None) -> None: ...

    def click_refused(self, response_url: str | None, text: str) -> None: ...


class NullNotifier:
    def ticket_opened(self, ticket: ApprovalTicket, summary: dict[str, Any]) -> None:
        pass

    def ticket_decided(self, ticket: ApprovalTicket, response_url: str | None) -> None:
        pass

    def click_refused(self, response_url: str | None, text: str) -> None:
        pass


def _num(x: Decimal) -> float:
    return float(x)


class FirewallService:
    def __init__(
        self,
        policies: PolicyRepository,
        opa: OpaClient,
        vault: AuditVault,
        approvals: ApprovalRepository,
        notifier: TicketNotifier | None = None,
    ) -> None:
        self.policies = policies
        self.opa = opa
        self.vault = vault
        self.approvals = approvals
        self.notifier: TicketNotifier = notifier or NullNotifier()

    # ------------------------------------------------------------------ shared
    def run_policies(
        self,
        policy_set: PolicySet,
        object_type: str,
        context: dict[str, Any],
        simulation: dict[str, Any],
    ) -> tuple[PolicyOutcome, dict[str, Any]]:
        opa_input = {
            "object": object_type,
            "context": context,
            "simulation": simulation,
            "policies": policy_set.opa_input(),
        }
        try:
            result = self.opa.evaluate(OPA_PACKAGE, opa_input)
            outcome = PolicyOutcome(
                decision=Decision(result["decision"]),
                violations=sorted(result.get("violations", []), key=lambda v: v["policy_id"]),
                evaluated=sorted(result.get("evaluated", [])),
                engine_error=None,
            )
        except (OpaError, KeyError, ValueError) as exc:
            fallback = (
                Decision.ALLOW_COMMIT if policy_set.fail_mode == "open" else Decision.HARD_BLOCK
            )
            outcome = PolicyOutcome(fallback, [], [], str(exc))
        return outcome, opa_input

    def violations_out(self, outcome: PolicyOutcome) -> list[dict[str, Any]]:
        return [
            {
                "policy_id": v["policy_id"],
                "rule_name": v["rule_name"],
                "severity": v["severity"],
                "message": v["message"],
                "compiled_rego_ref": self.policies.rego_ref,
            }
            for v in outcome.violations
        ]

    def open_ticket(
        self,
        policy_set: PolicySet,
        tenant_id: str,
        evaluation_id: str,
        violated_ids: set[str],
        fallback_approvers: list[str] | None = None,
        summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create an approval ticket routed to the violated policies' approvers."""
        routed: list[str] = []
        blocking = sorted(
            pid
            for pid in violated_ids
            if policy_set.by_id(pid).severity in ("BLOCK_WITH_OVERRIDE", "HARD_BLOCK")
        )
        for pid in blocking:
            for a in policy_set.by_id(pid).approvers:
                if a not in routed:
                    routed.append(a)
        if not routed:
            routed = list(fallback_approvers or [])
        ticket = self.approvals.create(tenant_id, evaluation_id, routed, blocking)
        self.notifier.ticket_opened(ticket, summary or {})
        return {"approval_ticket_id": ticket.approval_ticket_id, "routed_to": routed}

    # ------------------------------------------------------------------- quote
    def evaluate_quote(
        self,
        quote: CommercialQuote,
        autonomy: Autonomy = Autonomy.L3,
        l2_approvers: list[str] | None = None,
        audit_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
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
        outcome, opa_input = self.run_policies(
            policy_set, "CommercialQuote", context, sim.as_opa_input()
        )
        decision = apply_autonomy(outcome.decision, autonomy)
        floor = self._margin_floor(policy_set, outcome.evaluated)

        simulation_out: dict[str, Any] = {
            "gross_revenue_usd": _num(sim.gross_revenue_usd),
            "total_landed_cost_usd": _num(sim.total_landed_cost_usd),
            "projected_gross_margin_pct": _num(sim.projected_gross_margin_pct),
            "policy_floor_margin_pct": _num(floor) if floor is not None else None,
            "margin_leakage_usd": _num(sim.leakage_vs_floor(floor)) if floor is not None else 0.0,
            "projected_ar_exposure_usd": _num(sim.projected_ar_exposure_usd),
            "credit_utilization_pct": _num(sim.credit_utilization_pct),
        }

        remediation: dict[str, Any] | None = None
        if decision == Decision.QUARANTINE_APPROVAL_REQUIRED:
            actor = quote.actor_context
            summary = {
                "title": (
                    f"Quote {quote.source_system.native_id} for "
                    f"{quote.brand_context.brand_code} / {quote.brand_context.channel}"
                ),
                "actor": actor.agent_id or actor.user_id or actor.actor_type.value,
                "facts": {
                    "Revenue": f"${sim.gross_revenue_usd:,}",
                    "Gross margin": f"{sim.projected_gross_margin_pct}%",
                    "Credit used": f"{sim.credit_utilization_pct}%",
                },
                "violations": outcome.violations,
            }
            remediation = self.open_ticket(
                policy_set,
                quote.tenant_id,
                evaluation_id,
                outcome.violated_ids,
                l2_approvers,
                summary,
            )
        elif decision == Decision.HARD_BLOCK:
            remediation = {
                "approval_ticket_id": None,
                "routed_to": [],
                "instructions": "Hard block: change the transaction; overrides are not allowed.",
            }
        if remediation is not None:
            remediation.update(self._price_suggestions(quote, policy_set, outcome, floor))

        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": decision.value,
            "latency_ms": 0,
            "deterministic_simulation": simulation_out,
            "violated_policies": self.violations_out(outcome),
            "policy_checks_passed": [p for p in outcome.evaluated if p not in outcome.violated_ids],
            "remediation_workflow": remediation,
        }
        if autonomy != Autonomy.L3:
            response["autonomy_level"] = autonomy.value
            response["policy_decision"] = outcome.decision.value
        if outcome.engine_error:
            response["engine_error"] = outcome.engine_error
        response["latency_ms"] = round((time.perf_counter() - started) * 1000)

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
                **(audit_extra or {}),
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

    @staticmethod
    def _price_suggestions(
        quote: CommercialQuote,
        policy_set: PolicySet,
        outcome: PolicyOutcome,
        floor: Decimal | None,
    ) -> dict[str, Any]:
        margin_violated = any(
            policy_set.by_id(pid).type == "margin_floor" for pid in outcome.violated_ids
        )
        if floor is None or not margin_violated:
            return {}
        lines = [
            {
                "line_no": li.line_no,
                "suggested_unit_price": float(
                    compliant_unit_price(li.erp_landed_cost_unit, floor, policy_set.price_increment)
                ),
            }
            for li in quote.line_items
        ]
        out: dict[str, Any] = {"suggested_line_prices": lines}
        if len(lines) == 1:
            out["suggested_compliant_unit_price"] = lines[0]["suggested_unit_price"]
        return out


def preview_policy_change(
    fw: FirewallService, tenant_id: str, draft: PolicySet, limit: int = 200
) -> dict[str, Any]:
    """Replay recent evaluations under a draft policy set and report decisions that change.

    Each audit record stores the exact OPA input it was judged on, so replay is
    exact: same simulation numbers, same context, only the policies differ.
    """
    entries = fw.vault.recent(tenant_id, ("firewall.evaluation", "mcp.tool_intercept"), limit)
    draft_policies = draft.opa_input()
    changes: list[dict[str, Any]] = []
    replayed = 0
    for e in entries:
        opa_input = e.payload.get("opa_input")
        if not opa_input:
            continue
        before = fw.opa.evaluate(OPA_PACKAGE, opa_input)
        after = fw.opa.evaluate(OPA_PACKAGE, {**opa_input, "policies": draft_policies})
        replayed += 1
        if before["decision"] != after["decision"]:
            changes.append(
                {
                    "evaluation_id": e.ref_id,
                    "recorded_at": e.recorded_at,
                    "object": opa_input.get("object"),
                    "before": before["decision"],
                    "after": after["decision"],
                    "violations_after": sorted(v["policy_id"] for v in after.get("violations", [])),
                }
            )
    return {"replayed": replayed, "changed": len(changes), "changes": changes}
