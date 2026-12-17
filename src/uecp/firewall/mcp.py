"""MCP / agent tool-call interceptor (CDM v1.2 section 2.2, FR-C01, FR-D03).

Enterprise AI agents call ``POST /v1/mcp/tool-intercept`` before executing an
ERP/CRM write tool. The gateway:

1. refuses tools it does not know (deny by default);
2. works out the effective autonomy level: the lowest of what the agent asked
   for, the tenant's cap for that tool, and L2 if the write is worth more than
   the tool's L3 value limit;
3. evaluates the canonical write through the policy engine, correcting
   arguments where a policy is AUTO_ADJUST;
4. returns an idempotency key (stable across retries of the same call) and,
   for writes that may proceed, a rollback token whose compensating action is
   stored in the audit vault.
"""

from __future__ import annotations

import time
import uuid
from decimal import ROUND_CEILING, Decimal
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from uecp.audit.vault import canonical_json
from uecp.cdm import CommercialQuote
from uecp.firewall.service import Autonomy, Decision, FirewallService, apply_autonomy
from uecp.ids import prefixed
from uecp.policy import PolicySet
from uecp.reference import ReferenceDataError, ReferenceStore
from uecp.retail.promo import PromotionArgs, simulate_promotion

IDEMPOTENCY_NS = uuid.UUID("6f1c2d0e-8a51-4c1e-9b0e-2f6a7d3c9e10")
CENT = Decimal("0.01")


class ExecutionMode(StrEnum):
    SHADOW_L1 = "SHADOW_L1"
    DRAFT_L2 = "DRAFT_L2"
    AUTONOMOUS_L3 = "AUTONOMOUS_L3"

    @property
    def level(self) -> Autonomy:
        return Autonomy(self.value[-2:])


class ToolInterceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mcp_session_id: str
    agent_identity: str
    target_tool: str
    tool_arguments: dict[str, Any]
    execution_mode: ExecutionMode = ExecutionMode.DRAFT_L2


class StockTransferArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    supplying_plant: str
    receiving_plant: str
    uecp_sku_id: str
    quantity: Decimal = Field(gt=0)
    transfer_price_usd: Decimal = Field(ge=0)


class ToolArgumentsError(ValueError):
    pass


def idempotency_key(tenant_id: str, req: ToolInterceptRequest) -> str:
    """Same tenant + session + tool + arguments -> same key, so retries dedupe downstream."""
    material = canonical_json(
        [tenant_id, req.mcp_session_id, req.target_tool, req.tool_arguments]
    ).decode()
    return f"idem_{uuid.uuid5(IDEMPOTENCY_NS, material)}"


def effective_autonomy(
    requested: Autonomy, cap: Autonomy, value_usd: Decimal, l3_limit: Decimal | None
) -> Autonomy:
    level = min(requested, cap)  # "L1" < "L2" < "L3"
    if level == Autonomy.L3 and l3_limit is not None and value_usd > l3_limit:
        level = Autonomy.L2
    return Autonomy(level)


class McpGateway:
    def __init__(self, firewall: FirewallService, reference: ReferenceStore) -> None:
        self.fw = firewall
        self.ref = reference

    def intercept(self, tenant_id: str, req: ToolInterceptRequest) -> dict[str, Any]:
        started = time.perf_counter()
        policy_set = self.fw.policies.load(tenant_id)
        idem = idempotency_key(tenant_id, req)
        tool_cfg = policy_set.tools.get(req.target_tool)

        if tool_cfg is None:
            result = self._refuse(
                tenant_id, req, idem, f"tool {req.target_tool!r} is not registered with UECP"
            )
        elif req.target_tool == "crm.commit_quote":
            result = self._commit_quote(tenant_id, req, idem, policy_set)
        elif req.target_tool == "sap_s4hana.create_intercompany_sto":
            result = self._create_sto(tenant_id, req, idem, policy_set)
        elif req.target_tool == "commerce.publish_promotion":
            result = self._publish_promotion(tenant_id, req, idem, policy_set)
        else:
            result = self._refuse(
                tenant_id, req, idem, f"tool {req.target_tool!r} has no interception handler yet"
            )
        result["latency_ms"] = round((time.perf_counter() - started) * 1000)
        return result

    # ----------------------------------------------------------------- helpers
    def _refuse(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, reason: str
    ) -> dict[str, Any]:
        evaluation_id = prefixed("eval")
        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": Decision.HARD_BLOCK.value,
            "reason": reason,
            "policy_checks_passed": [],
            "violated_policies": [],
            "adjusted_arguments": None,
            "idempotency_key": idem,
            "rollback_compensation_token": None,
        }
        entry = self.fw.vault.append(
            tenant_id,
            "mcp.tool_intercept",
            evaluation_id,
            {"request": req.model_dump(mode="json"), "response": response},
        )
        response["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        return response

    def _rollback(self, tenant_id: str, evaluation_id: str, compensation: dict[str, Any]) -> str:
        token = f"rbk_{uuid.uuid4().hex[:12]}"
        self.fw.vault.append(
            tenant_id,
            "write.compensation",
            token,
            {"evaluation_id": evaluation_id, "compensation": compensation},
        )
        # Link back from the evaluation, so its audit packet and lineage show the token.
        self.fw.vault.append(
            tenant_id, "write.compensation_available", evaluation_id, {"token": token}
        )
        return token

    # ------------------------------------------------------------------- quote
    def _commit_quote(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        try:
            quote = CommercialQuote.model_validate(req.tool_arguments)
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        if quote.tenant_id != tenant_id:
            raise ToolArgumentsError("tool_arguments.tenant_id does not match the caller's tenant")
        cfg = policy_set.tools[req.target_tool]
        value = sum((li.qty * li.proposed_unit_price for li in quote.line_items), Decimal(0))
        level = effective_autonomy(
            req.execution_mode.level, Autonomy(cfg.max_level), value, cfg.l3_max_value_usd
        )
        result = self.fw.evaluate_quote(
            quote,
            autonomy=level,
            l2_approvers=cfg.l2_approvers,
            audit_extra={
                "mcp": {
                    **req.model_dump(mode="json", exclude={"tool_arguments"}),
                    "idempotency_key": idem,
                }
            },
        )
        result["autonomy_level"] = level.value
        result["adjusted_arguments"] = None
        result["idempotency_key"] = idem
        result["rollback_compensation_token"] = None
        if result["decision"] == Decision.ALLOW_COMMIT:
            result["rollback_compensation_token"] = self._rollback(
                tenant_id,
                result["evaluation_id"],
                {
                    "tool": "crm.revert_quote",
                    "arguments": {"native_id": quote.source_system.native_id},
                    "idempotency_key": idem,
                },
            )
        return result

    # --------------------------------------------------- intercompany transfer
    def _create_sto(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            args = StockTransferArgs.model_validate(req.tool_arguments)
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        evaluation_id = prefixed("eval")
        try:
            cost = self.ref.standard_cost(tenant_id, args.uecp_sku_id)
            on_hand, safety = self.ref.stock(tenant_id, args.supplying_plant, args.uecp_sku_id)
        except ReferenceDataError as exc:
            return self._refuse(tenant_id, req, idem, str(exc))

        markup_pct = (args.transfer_price_usd - cost) / cost * 100 if cost else Decimal(0)
        after = on_hand - args.quantity
        value = args.quantity * args.transfer_price_usd
        simulation = {
            "standard_cost_usd": float(cost),
            "transfer_markup_pct": float(markup_pct.quantize(CENT)),
            "transfer_value_usd": float(value.quantize(CENT)),
            "supplying_qty_before": float(on_hand),
            "supplying_qty_after": float(after),
            "supplying_safety_stock": float(safety),
        }
        context = {"supplying_plant": args.supplying_plant, "receiving_plant": args.receiving_plant}
        outcome, opa_input = self.fw.run_policies(policy_set, "StockTransfer", context, simulation)

        adjusted: dict[str, Any] | None = None
        for v in outcome.violations:
            p = policy_set.by_id(v["policy_id"])
            if p.severity == "AUTO_ADJUST" and p.type == "transfer_price_markup":
                min_markup = Decimal(str(p.params["min_markup_pct"]))
                price = (cost * (1 + min_markup / 100)).quantize(CENT, rounding=ROUND_CEILING)
                adjusted = {
                    "transfer_price_usd": float(price),
                    "adjustment_reason": (
                        f"Arm's-length cost-plus {min_markup.normalize()}% markup on standard "
                        f"cost {cost} applied automatically ({p.policy_id})"
                    ),
                }
                value = args.quantity * price

        cfg = policy_set.tools[req.target_tool]
        level = effective_autonomy(
            req.execution_mode.level, Autonomy(cfg.max_level), value, cfg.l3_max_value_usd
        )
        decision = apply_autonomy(outcome.decision, level)

        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": decision.value,
            "autonomy_level": level.value,
            "deterministic_simulation": simulation,
            "policy_checks_passed": [
                p
                for p in outcome.evaluated
                if p not in outcome.violated_ids
                or (policy_set.by_id(p).severity == "AUTO_ADJUST" and adjusted is not None)
            ],
            "violated_policies": self.fw.violations_out(outcome),
            "adjusted_arguments": adjusted,
            "idempotency_key": idem,
            "rollback_compensation_token": None,
            "remediation_workflow": None,
        }
        if level != Autonomy.L3:
            response["policy_decision"] = outcome.decision.value
        if outcome.engine_error:
            response["engine_error"] = outcome.engine_error
        if decision == Decision.QUARANTINE_APPROVAL_REQUIRED:
            shown_price = adjusted["transfer_price_usd"] if adjusted else args.transfer_price_usd
            summary = {
                "title": (
                    f"Stock transfer {args.quantity} x {args.uecp_sku_id} "
                    f"{args.supplying_plant} -> {args.receiving_plant}"
                ),
                "actor": req.agent_identity,
                "facts": {
                    "Transfer price": f"${shown_price}",
                    "Supplying plant stock after": f"{after} (safety stock {safety})",
                    "Autonomy": level.value,
                },
                "violations": outcome.violations,
            }
            response["remediation_workflow"] = self.fw.open_ticket(
                policy_set,
                tenant_id,
                evaluation_id,
                outcome.violated_ids,
                cfg.l2_approvers,
                summary,
            )

        response["latency_ms"] = round((time.perf_counter() - started) * 1000)
        entry = self.fw.vault.append(
            tenant_id,
            "mcp.tool_intercept",
            evaluation_id,
            {
                "request": req.model_dump(mode="json"),
                "policy_set_version": policy_set.version,
                "rego_ref": self.fw.policies.rego_ref,
                "opa_input": opa_input,
                "response": response,
            },
        )
        response["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        if decision == Decision.ALLOW_COMMIT:
            response["rollback_compensation_token"] = self._rollback(
                tenant_id,
                evaluation_id,
                {
                    "tool": "sap_s4hana.cancel_intercompany_sto",
                    "arguments": {"idempotency_key": idem},
                },
            )
        return response

    # ---------------------------------------------------- retail promotion
    def _publish_promotion(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        """Retail playbook step 1: net margin and MAP check before a promo goes live."""
        started = time.perf_counter()
        try:
            # tenant_id is optional in the arguments: the caller's tenant is implied.
            args = PromotionArgs.model_validate({"tenant_id": tenant_id, **req.tool_arguments})
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        if args.tenant_id != tenant_id:
            raise ToolArgumentsError("tool_arguments.tenant_id does not match the caller's tenant")
        context = {
            "brand_code": args.brand_code,
            "channel": args.channel,
            "actor_type": "AI_AGENT",
        }
        floors = [
            Decimal(str(p.params["min_net_margin_pct"]))
            for p in policy_set.policies
            if p.type == "promo_margin_floor"
            and p.object == "PromotionPublish"
            and all(context.get(k) == v for k, v in p.scope.items())
        ]
        floor = max(floors) if floors else None
        try:
            simulation = simulate_promotion(args, self.ref, floor)
        except ReferenceDataError as exc:
            return self._refuse(tenant_id, req, idem, str(exc))
        evaluation_id = prefixed("eval")
        outcome, opa_input = self.fw.run_policies(
            policy_set, "PromotionPublish", context, simulation
        )
        cfg = policy_set.tools[req.target_tool]
        level = effective_autonomy(
            req.execution_mode.level, Autonomy(cfg.max_level), Decimal(0), None
        )
        decision = apply_autonomy(outcome.decision, level)
        cap = simulation["suggested_max_discount_pct"]
        proposed = None
        if outcome.violations and cap:
            proposed = {
                "discount_pct": cap,
                "reason": (
                    f"Deepest discount that keeps every SKU at or above "
                    f"{floor}% net margin and at or above MAP"
                    if floor is not None
                    else "Deepest discount that keeps every SKU at or above MAP"
                ),
            }
        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": decision.value,
            "autonomy_level": level.value,
            "deterministic_simulation": {
                **simulation,
                "policy_floor_margin_pct": (float(floor) if floor is not None else None),
            },
            "policy_checks_passed": [p for p in outcome.evaluated if p not in outcome.violated_ids],
            "violated_policies": self.fw.violations_out(outcome),
            "adjusted_arguments": None,
            "proposed_arguments": proposed,
            "idempotency_key": idem,
            "rollback_compensation_token": None,
            "remediation_workflow": None,
        }
        if level != Autonomy.L3:
            response["policy_decision"] = outcome.decision.value
        if outcome.engine_error:
            response["engine_error"] = outcome.engine_error
        if decision == Decision.QUARANTINE_APPROVAL_REQUIRED:
            summary = {
                "title": f"Promotion {args.promo_id}: {args.discount_pct}% off "
                f"{len(args.sku_ids)} {args.brand_code} SKU(s) on {args.channel}",
                "actor": req.agent_identity,
                "facts": {
                    "Lowest net margin": f"{simulation['min_net_margin_pct']}% "
                    f"({simulation['worst_sku']})",
                    "MAP undercuts": str(simulation["map_undercut_count"]),
                    "Compliant cap": f"{cap}%" if cap is not None else "n/a",
                },
                "violations": outcome.violations,
            }
            response["remediation_workflow"] = self.fw.open_ticket(
                policy_set,
                tenant_id,
                evaluation_id,
                outcome.violated_ids,
                cfg.l2_approvers,
                summary,
            )
        elif decision == Decision.HARD_BLOCK:
            response["remediation_workflow"] = {
                "approval_ticket_id": None,
                "routed_to": [],
                "instructions": (
                    f"Hard block: republish at {cap}% or less."
                    if cap is not None
                    else "Hard block: change the promotion; overrides are not allowed."
                ),
            }
        response["latency_ms"] = round((time.perf_counter() - started) * 1000)
        entry = self.fw.vault.append(
            tenant_id,
            "mcp.tool_intercept",
            evaluation_id,
            {
                "request": req.model_dump(mode="json"),
                "policy_set_version": policy_set.version,
                "rego_ref": self.fw.policies.rego_ref,
                "opa_input": opa_input,
                "response": response,
            },
        )
        response["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        if decision == Decision.ALLOW_COMMIT:
            response["rollback_compensation_token"] = self._rollback(
                tenant_id,
                evaluation_id,
                {
                    "tool": "commerce.unpublish_promotion",
                    "arguments": {"promo_id": args.promo_id, "channel": args.channel},
                    "idempotency_key": idem,
                },
            )
        return response
