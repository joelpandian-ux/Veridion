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

import hashlib
import time
import uuid
from decimal import ROUND_CEILING, Decimal
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from uecp.audit.vault import canonical_json
from uecp.cdm import CommercialQuote
from uecp.connectors.keys import Keyring, keyring_from_env
from uecp.firewall.service import (
    Autonomy,
    Decision,
    FirewallService,
    PolicyOutcome,
    apply_autonomy,
)
from uecp.healthcare.phi import PhiTokenizer, redact_fhir, redact_hl7
from uecp.healthcare.recall import RecallRegistry
from uecp.healthcare.supply import SupplyOrderArgs, simulate_supply_order
from uecp.ids import prefixed
from uecp.manufacturing.eco import EcoArgs, simulate_eco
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


class PatientSyncArgs(BaseModel):
    """Arguments of ``crm.sync_patient_record``: one FHIR R4 resource or one HL7 v2 message."""

    model_config = ConfigDict(extra="forbid")

    destination: str = Field(min_length=1, max_length=120)
    record_ref: str = Field(min_length=1, max_length=120)
    fhir: dict[str, Any] | None = None
    hl7: str | None = Field(default=None, max_length=200_000)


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
    def __init__(
        self,
        firewall: FirewallService,
        reference: ReferenceStore,
        recalls: RecallRegistry | None = None,
        keyring: Keyring | None = None,
    ) -> None:
        self.fw = firewall
        self.ref = reference
        self.recalls = recalls or RecallRegistry(firewall.vault)
        self._keyring = keyring

    @property
    def keyring(self) -> Keyring:
        if self._keyring is None:
            self._keyring = keyring_from_env()
        return self._keyring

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
        elif req.target_tool == "plm.release_eco":
            result = self._release_eco(tenant_id, req, idem, policy_set)
        elif req.target_tool in ("erp.create_purchase_order", "erp.transfer_stock"):
            result = self._supply_order(tenant_id, req, idem, policy_set)
        elif req.target_tool == "crm.sync_patient_record":
            result = self._sync_patient(tenant_id, req, idem, policy_set)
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

    # ------------------------------------------- shared tail for vertical tools
    def _finish(
        self,
        tenant_id: str,
        req: ToolInterceptRequest,
        idem: str,
        policy_set: PolicySet,
        *,
        evaluation_id: str,
        started: float,
        outcome: PolicyOutcome,
        opa_input: dict[str, Any],
        simulation: dict[str, Any],
        value_usd: Decimal,
        summary: dict[str, Any],
        compensation: dict[str, Any] | None,
        proposed: dict[str, Any] | None = None,
        adjusted: dict[str, Any] | None = None,
        audit_request: dict[str, Any] | None = None,
        hard_block_note: str = "Hard block: change the write; overrides are not allowed.",
    ) -> dict[str, Any]:
        cfg = policy_set.tools[req.target_tool]
        level = effective_autonomy(
            req.execution_mode.level, Autonomy(cfg.max_level), value_usd, cfg.l3_max_value_usd
        )
        decision = apply_autonomy(outcome.decision, level)
        if adjusted is not None and decision == Decision.ALLOW_COMMIT:
            decision = Decision.ALLOW_WITH_REDACTION
        response: dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "decision": decision.value,
            "autonomy_level": level.value,
            "deterministic_simulation": simulation,
            "policy_checks_passed": [
                p
                for p in outcome.evaluated
                if p not in outcome.violated_ids or policy_set.by_id(p).severity == "AUTO_ADJUST"
            ],
            "violated_policies": self.fw.violations_out(outcome),
            "adjusted_arguments": adjusted,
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
            response["remediation_workflow"] = self.fw.open_ticket(
                policy_set,
                tenant_id,
                evaluation_id,
                outcome.violated_ids,
                cfg.l2_approvers,
                {**summary, "actor": req.agent_identity, "violations": outcome.violations},
            )
        elif decision == Decision.HARD_BLOCK:
            response["remediation_workflow"] = {
                "approval_ticket_id": None,
                "routed_to": [],
                "instructions": hard_block_note,
            }
        response["latency_ms"] = round((time.perf_counter() - started) * 1000)
        entry = self.fw.vault.append(
            tenant_id,
            "mcp.tool_intercept",
            evaluation_id,
            {
                "request": audit_request or req.model_dump(mode="json"),
                "policy_set_version": policy_set.version,
                "rego_ref": self.fw.policies.rego_ref,
                "opa_input": opa_input,
                "response": response,
            },
        )
        response["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        allowed = (Decision.ALLOW_COMMIT, Decision.ALLOW_WITH_REDACTION)
        if decision in allowed and compensation is not None:
            response["rollback_compensation_token"] = self._rollback(
                tenant_id, evaluation_id, {**compensation, "idempotency_key": idem}
            )
        return response

    # ------------------------------------------------ manufacturing: ECO release
    def _release_eco(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        """Manufacturing playbook steps 2-3: stop an ECO from stranding old stock."""
        started = time.perf_counter()
        try:
            args = EcoArgs.model_validate(req.tool_arguments)
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        try:
            simulation = simulate_eco(tenant_id, args, self.ref)
        except ReferenceDataError as exc:
            return self._refuse(tenant_id, req, idem, str(exc))
        evaluation_id = prefixed("eval")
        context = {"parent_sku_id": args.parent_sku_id, "actor_type": "AI_AGENT"}
        outcome, opa_input = self.fw.run_policies(
            policy_set, "EngineeringChange", context, simulation
        )
        plants = simulation["plants"]
        proposed = None
        if outcome.violations or simulation["safety_critical"]:
            proposed = {
                "effective_dates": {p["plant"]: p["proposed_effective_date"] for p in plants},
                "cancel_purchase_orders": [po for p in plants for po in p["open_pos"]],
                "quarantine_old_stock_at": [
                    p["plant"]
                    for p in plants
                    if p["proposed_action"] == "cut_over_and_quarantine_old_stock"
                ],
                "reason": (
                    f"{args.old_component} is safety-critical: cut over now and quarantine it"
                    if simulation["safety_critical"]
                    else "Phase the cutover per plant so on-hand stock is consumed first, "
                    "and cancel open POs for the old component"
                ),
            }
        summary = {
            "title": f"ECO {args.eco_number}: {args.old_component} -> {args.new_component} "
            f"in {args.parent_sku_id}",
            "facts": {
                "Old stock at risk": f"${simulation['total_stock_value_usd']:,.2f}",
                "Plants holding stock": ", ".join(simulation["plants_with_stock"]) or "none",
                "Open POs": str(simulation["open_po_count"]),
            },
        }
        return self._finish(
            tenant_id,
            req,
            idem,
            policy_set,
            evaluation_id=evaluation_id,
            started=started,
            outcome=outcome,
            opa_input=opa_input,
            simulation=simulation,
            value_usd=Decimal(str(simulation["total_stock_value_usd"])),
            summary=summary,
            proposed=proposed,
            compensation={"tool": "plm.revert_eco", "arguments": {"eco_number": args.eco_number}},
        )

    # ------------------------------------------- healthcare: supply pre-write
    def _supply_order(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        """Healthcare playbook step 2: no orders or moves of recalled lots, no lapsed vendors."""
        started = time.perf_counter()
        try:
            args = SupplyOrderArgs.model_validate(req.tool_arguments)
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        po = req.target_tool == "erp.create_purchase_order"
        if po and not args.vendor_id:
            raise ToolArgumentsError("erp.create_purchase_order needs vendor_id")
        kind: Literal["purchase_order", "transfer"] = "purchase_order" if po else "transfer"
        try:
            simulation = simulate_supply_order(
                tenant_id, kind, args, self.ref, self.recalls.recalled(tenant_id)
            )
        except ReferenceDataError as exc:
            return self._refuse(tenant_id, req, idem, str(exc))
        evaluation_id = prefixed("eval")
        context = {"kind": kind, "facility": args.facility, "actor_type": "AI_AGENT"}
        outcome, opa_input = self.fw.run_policies(policy_set, "SupplyOrder", context, simulation)
        summary = {
            "title": f"{'Purchase order' if po else 'Stock transfer'} {args.order_ref} "
            f"for {args.facility}",
            "facts": {
                "Lots": ", ".join(simulation["lots"]) or "none",
                "Value": f"${simulation['order_value_usd']:,.2f}",
            },
        }
        notes = []
        if simulation["recalled_lots"]:
            notes.append(f"remove recalled lot(s) {', '.join(simulation['recalled_lots'])}")
        if simulation["expired_credentials"]:
            notes.append("order from a vendor with current credentials")
        return self._finish(
            tenant_id,
            req,
            idem,
            policy_set,
            evaluation_id=evaluation_id,
            started=started,
            outcome=outcome,
            opa_input=opa_input,
            simulation=simulation,
            value_usd=Decimal(str(simulation["order_value_usd"])),
            summary=summary,
            compensation={
                "tool": "erp.cancel_purchase_order" if po else "erp.reverse_transfer",
                "arguments": {"order_ref": args.order_ref},
            },
            hard_block_note="Hard block: " + ("; ".join(notes) or "change the order") + ".",
        )

    # ---------------------------------------------- healthcare: PHI egress
    def _sync_patient(
        self, tenant_id: str, req: ToolInterceptRequest, idem: str, policy_set: PolicySet
    ) -> dict[str, Any]:
        """Healthcare playbook step 1: PHI leaves the network only as tokens.

        The raw record is never written to the audit vault or echoed back: the
        audit entry keeps the redacted record and a SHA-256 of the original.
        """
        started = time.perf_counter()
        try:
            args = PatientSyncArgs.model_validate(req.tool_arguments)
        except ValidationError as exc:
            raise ToolArgumentsError(str(exc)) from exc
        if (args.fhir is None) == (args.hl7 is None):
            raise ToolArgumentsError("send exactly one of fhir or hl7")
        enforce = any(
            p.type == "phi_egress_redaction" and p.object == "PatientDataEgress"
            for p in policy_set.policies
        )
        tok = PhiTokenizer(tenant_id, self.keyring)
        if args.fhir is not None:
            redacted_fhir, fields = redact_fhir(args.fhir, tok)
            redacted: dict[str, Any] = {"fhir": redacted_fhir}
        else:
            redacted_hl7, fields = redact_hl7(args.hl7 or "", tok)
            redacted = {"hl7": redacted_hl7}
        redacted_args = {"destination": args.destination, "record_ref": args.record_ref, **redacted}
        simulation = {
            "destination": args.destination,
            "phi_field_count": len(fields),
            "phi_fields": fields,
            "format": "fhir" if args.fhir is not None else "hl7v2",
            "tokenization_key_version": self.keyring.current_version,
        }
        evaluation_id = prefixed("eval")
        context = {"destination": args.destination, "actor_type": "AI_AGENT"}
        outcome, opa_input = self.fw.run_policies(
            policy_set, "PatientDataEgress", context, simulation
        )
        adjust = enforce and bool(fields)
        audit_request = {
            **req.model_dump(mode="json", exclude={"tool_arguments"}),
            "tool_arguments": redacted_args if enforce else {"withheld": True},
            "tool_arguments_sha256": hashlib.sha256(canonical_json(req.tool_arguments)).hexdigest(),
        }
        return self._finish(
            tenant_id,
            req,
            idem,
            policy_set,
            evaluation_id=evaluation_id,
            started=started,
            outcome=outcome,
            opa_input=opa_input,
            simulation=simulation,
            value_usd=Decimal(0),
            summary={
                "title": f"Patient record {args.record_ref} to {args.destination}",
                "facts": {"PHI fields tokenized": str(len(fields))},
            },
            adjusted=redacted_args if adjust else None,
            audit_request=audit_request,
            compensation={
                "tool": "crm.delete_patient_record",
                "arguments": {"destination": args.destination, "record_ref": args.record_ref},
            },
        )
