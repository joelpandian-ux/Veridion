"""MCP server wrapper: off-the-shelf agents reach ERP/CRM write tools only through UECP.

Point an MCP-capable agent (Claude, an agent framework, an IDE assistant) at
this server instead of at the ERP/CRM tools directly. Each write tool call:

1. goes to ``POST /v1/mcp/tool-intercept`` with the agent's own API client
   credentials;
2. is executed against the target system only if UECP allows it, with any
   ``adjusted_arguments`` (for example an arm's-length transfer price) applied
   and the UECP idempotency key passed through;
3. is held when UECP quarantines it; the agent can call ``check_approval``
   and the write runs once an approver says yes;
4. is reported back to UECP so the audit vault links the decision to the
   receipt from the target system.

Run it with ``uecp-mcp`` (stdio, for local agents) or
``uecp-mcp --transport streamable-http`` (for remote agents).
"""

from __future__ import annotations

import argparse
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from uecp.agent_gateway.client import UecpClient, UecpError
from uecp.agent_gateway.executor import Executor, SandboxExecutor

log = logging.getLogger(__name__)

# MCP tool name -> UECP registered tool name.
TOOLS = {
    "crm_commit_quote": "crm.commit_quote",
    "erp_create_intercompany_sto": "sap_s4hana.create_intercompany_sto",
    "commerce_publish_promotion": "commerce.publish_promotion",
    "plm_release_eco": "plm.release_eco",
    "erp_create_purchase_order": "erp.create_purchase_order",
    "erp_transfer_stock": "erp.transfer_stock",
    "crm_sync_patient_record": "crm.sync_patient_record",
}
ALLOWED = {"ALLOW_COMMIT", "ALLOW_WITH_REDACTION"}
EXECUTION_MODES = ("SHADOW_L1", "DRAFT_L2", "AUTONOMOUS_L3")


@dataclass
class _Pending:
    tool: str
    arguments: dict[str, Any]
    idempotency_key: str
    evaluation_id: str


class GatewayTools:
    """The tool logic, separate from MCP plumbing so it is easy to test."""

    def __init__(
        self,
        uecp: UecpClient,
        executor: Executor,
        agent_identity: str,
        execution_mode: str = "DRAFT_L2",
        session_id: str | None = None,
    ) -> None:
        if execution_mode not in EXECUTION_MODES:
            raise ValueError(f"execution_mode must be one of {EXECUTION_MODES}")
        self.uecp = uecp
        self.executor = executor
        self.agent_identity = agent_identity
        self.execution_mode = execution_mode
        self.session_id = session_id or f"mcp_{uuid.uuid4().hex[:16]}"
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()

    def call(self, mcp_tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        tool = TOOLS[mcp_tool]
        verdict = self.uecp.intercept(
            tool,
            arguments,
            session_id=self.session_id,
            agent_identity=self.agent_identity,
            execution_mode=self.execution_mode,
        )
        decision = verdict["decision"]
        base = {
            "decision": decision,
            "evaluation_id": verdict["evaluation_id"],
            "autonomy_level": verdict.get("autonomy_level"),
            "violated_policies": verdict.get("violated_policies", []),
            "adjusted_arguments": verdict.get("adjusted_arguments"),
            "idempotency_key": verdict["idempotency_key"],
        }
        final_args = _apply_adjustments(arguments, verdict.get("adjusted_arguments"))
        if decision in ALLOWED:
            receipt = self._execute(
                tool, final_args, verdict["idempotency_key"], verdict["evaluation_id"]
            )
            return {
                **base,
                "status": "committed",
                "receipt": receipt,
                "rollback_compensation_token": verdict.get("rollback_compensation_token"),
            }
        workflow = verdict.get("remediation_workflow") or {}
        ticket_id = workflow.get("approval_ticket_id")
        if decision == "QUARANTINE_APPROVAL_REQUIRED" and ticket_id:
            with self._lock:
                self._pending[ticket_id] = _Pending(
                    tool, final_args, verdict["idempotency_key"], verdict["evaluation_id"]
                )
            return {
                **base,
                "status": "pending_approval",
                "approval_ticket_id": ticket_id,
                "routed_to": workflow.get("routed_to", []),
                "next_step": (
                    f"Not written yet. Call check_approval with ticket {ticket_id}; "
                    "the write runs once an approver approves it."
                ),
            }
        return {
            **base,
            "status": "blocked",
            "reason": verdict.get("reason")
            or "; ".join(v.get("message", "") for v in verdict.get("violated_policies", [])),
            "next_step": "Not written. Change the proposal so it meets the policies above.",
        }

    def check_approval(self, ticket_id: str) -> dict[str, Any]:
        ticket = self.uecp.ticket(ticket_id)
        status = ticket["status"]
        with self._lock:
            pending = self._pending.get(ticket_id)
            if status != "PENDING":
                self._pending.pop(ticket_id, None)
        out: dict[str, Any] = {
            "approval_ticket_id": ticket_id,
            "ticket_status": status,
            "decided_by": ticket.get("decided_by"),
            "reason": ticket.get("reason"),
        }
        if status == "PENDING":
            return {**out, "status": "pending_approval"}
        if status == "REJECTED":
            return {**out, "status": "rejected"}
        if pending is None:
            return {
                **out,
                "status": "approved_not_held_here",
                "next_step": "This session has no held write for that ticket.",
            }
        receipt = self._execute(
            pending.tool, pending.arguments, pending.idempotency_key, pending.evaluation_id
        )
        return {**out, "status": "committed", "receipt": receipt}

    def _execute(
        self, tool: str, arguments: dict[str, Any], idem: str, evaluation_id: str
    ) -> dict[str, Any]:
        receipt = self.executor.execute(tool, arguments, idem)
        try:
            self.uecp.report_execution(
                evaluation_id, {"tool": tool, "idempotency_key": idem, "receipt": receipt}
            )
        except UecpError as exc:
            # The write happened; losing the receipt link must not hide that from the agent.
            receipt = {**receipt, "uecp_report_error": str(exc)}
        return receipt

    def run_rollbacks(self) -> list[dict[str, Any]]:
        """Carry out rollbacks people requested in UECP, and report each outcome.

        The compensating write uses the token as its idempotency key, so a
        retried or duplicated pickup never undoes twice.
        """
        done: list[dict[str, Any]] = []
        for rb in self.uecp.pending_rollbacks():
            token = rb["rollback_compensation_token"]
            comp = rb.get("compensation") or {}
            try:
                receipt = self.executor.execute(
                    comp["tool"], dict(comp.get("arguments") or {}), f"rollback:{token}"
                )
                outcome: dict[str, Any] = {"success": True, "receipt": receipt}
            except Exception as exc:  # noqa: BLE001 - any connector failure is reported
                outcome = {"success": False, "error": f"{type(exc).__name__}: {exc}"}
            try:
                self.uecp.report_rollback(token, outcome)
            except UecpError as exc:
                outcome["uecp_report_error"] = str(exc)
            done.append({"rollback_compensation_token": token, **outcome})
        return done


def _apply_adjustments(
    arguments: dict[str, Any], adjusted: dict[str, Any] | None
) -> dict[str, Any]:
    if not adjusted:
        return dict(arguments)
    return {**arguments, **{k: v for k, v in adjusted.items() if k != "adjustment_reason"}}


def build_server(tools: GatewayTools) -> MCPServer[Any]:
    server: MCPServer[Any] = MCPServer(
        name="uecp-agent-gateway",
        instructions=(
            "ERP and CRM write tools guarded by the Veridion UECP policy firewall. "
            "Every call is checked against company margin, credit, discount, transfer-pricing "
            "and stock policies before anything is written. A result with status "
            "'pending_approval' has NOT been written: call check_approval later. "
            "A 'blocked' result has not been written: revise the proposal."
        ),
    )

    @server.tool(
        name="crm_commit_quote",
        description=(
            "Commit a customer quote in the CRM. `quote` is a UECP CommercialQuote "
            "(CDM v1.2) document."
        ),
    )
    def crm_commit_quote(quote: dict[str, Any]) -> dict[str, Any]:
        return tools.call("crm_commit_quote", quote)

    @server.tool(
        name="erp_create_intercompany_sto",
        description=(
            "Create an intercompany stock transfer order in the ERP between two plants. "
            "UECP may correct the transfer price to an arm's-length value."
        ),
    )
    def erp_create_intercompany_sto(
        supplying_plant: str,
        receiving_plant: str,
        uecp_sku_id: str,
        quantity: float,
        transfer_price_usd: float,
    ) -> dict[str, Any]:
        return tools.call(
            "erp_create_intercompany_sto",
            {
                "supplying_plant": supplying_plant,
                "receiving_plant": receiving_plant,
                "uecp_sku_id": uecp_sku_id,
                "quantity": quantity,
                "transfer_price_usd": transfer_price_usd,
            },
        )

    @server.tool(
        name="commerce_publish_promotion",
        description=(
            "Publish a percent-off promotion on a sales channel (Shopify price rule, "
            "marketplace deal, POS). UECP checks net margin after landed cost, FX and channel "
            "commission, and Minimum Advertised Price agreements; when it blocks, it proposes "
            "the deepest compliant discount."
        ),
    )
    def commerce_publish_promotion(
        promo_id: str,
        brand_code: str,
        channel: str,
        discount_pct: float,
        sku_ids: list[str],
        title: str = "",
    ) -> dict[str, Any]:
        return tools.call(
            "commerce_publish_promotion",
            {
                "promo_id": promo_id,
                "title": title,
                "brand_code": brand_code,
                "channel": channel,
                "discount_pct": discount_pct,
                "sku_ids": sku_ids,
            },
        )

    @server.tool(
        name="plm_release_eco",
        description=(
            "Release an Engineering Change Order that swaps one BOM component for another. "
            "UECP checks stock of the old component and open POs at every plant; when the "
            "cutover would strand stock it proposes per-plant effective dates."
        ),
    )
    def plm_release_eco(
        eco_number: str,
        parent_sku_id: str,
        old_component: str,
        new_component: str,
        effective_date: str,
        plants: list[str],
    ) -> dict[str, Any]:
        return tools.call(
            "plm_release_eco",
            {
                "eco_number": eco_number,
                "parent_sku_id": parent_sku_id,
                "old_component": old_component,
                "new_component": new_component,
                "effective_date": effective_date,
                "plants": plants,
            },
        )

    @server.tool(
        name="erp_create_purchase_order",
        description=(
            "Create a purchase order for medical or clinical supplies. UECP blocks lots under "
            "recall and vendors whose licenses or certificates have expired."
        ),
    )
    def erp_create_purchase_order(
        order_ref: str, facility: str, vendor_id: str, lines: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return tools.call(
            "erp_create_purchase_order",
            {"order_ref": order_ref, "facility": facility, "vendor_id": vendor_id, "lines": lines},
        )

    @server.tool(
        name="erp_transfer_stock",
        description="Move stock between locations. UECP blocks lots under recall.",
    )
    def erp_transfer_stock(
        order_ref: str, facility: str, from_location: str, lines: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return tools.call(
            "erp_transfer_stock",
            {
                "order_ref": order_ref,
                "facility": facility,
                "from_location": from_location,
                "lines": lines,
            },
        )

    @server.tool(
        name="crm_sync_patient_record",
        description=(
            "Send a patient record (one FHIR R4 resource or one HL7 v2 message) to a CRM or "
            "outreach tool. UECP replaces PHI with format-preserving tokens first; only the "
            "tokenized record is sent."
        ),
    )
    def crm_sync_patient_record(
        destination: str,
        record_ref: str,
        fhir: dict[str, Any] | None = None,
        hl7: str | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"destination": destination, "record_ref": record_ref}
        if fhir is not None:
            args["fhir"] = fhir
        if hl7 is not None:
            args["hl7"] = hl7
        return tools.call("crm_sync_patient_record", args)

    @server.tool(
        name="check_approval",
        description=(
            "Check a quarantined write's approval ticket. If it was approved, the held write "
            "is executed now and its receipt returned."
        ),
    )
    def check_approval(ticket_id: str) -> dict[str, Any]:
        return tools.check_approval(ticket_id)

    return server


def _rollback_loop(tools: GatewayTools, every: float) -> None:
    while True:
        try:
            for r in tools.run_rollbacks():
                log.info("rollback %s: %s", r["rollback_compensation_token"], r["success"])
        except Exception:  # noqa: BLE001 - keep polling through transient errors
            log.exception("rollback poll failed")
        time.sleep(every)


def main() -> None:
    ap = argparse.ArgumentParser(description="UECP MCP agent gateway")
    ap.add_argument("--url", default=os.environ.get("UECP_URL", "http://localhost:8443"))
    ap.add_argument("--agent", default=os.environ.get("UECP_AGENT_IDENTITY", "mcp_agent"))
    ap.add_argument(
        "--mode",
        default=os.environ.get("UECP_EXECUTION_MODE", "DRAFT_L2"),
        choices=EXECUTION_MODES,
    )
    ap.add_argument("--transport", default="stdio", choices=("stdio", "streamable-http"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    sandbox_log = os.environ.get("UECP_SANDBOX_LOG")
    ap.add_argument(
        "--sandbox-log",
        type=Path,
        default=Path(sandbox_log) if sandbox_log else None,
        help="append sandbox writes to this JSONL file",
    )
    ap.add_argument(
        "--rollback-poll-seconds",
        type=float,
        default=float(os.environ.get("UECP_ROLLBACK_POLL_SECONDS", "15")),
        help="how often to pick up rollbacks requested in UECP (0 turns it off)",
    )
    args = ap.parse_args()
    client = UecpClient(args.url, os.environ["UECP_CLIENT_ID"], os.environ["UECP_CLIENT_SECRET"])
    tools = GatewayTools(client, SandboxExecutor(args.sandbox_log), args.agent, args.mode)
    if args.rollback_poll_seconds > 0:
        threading.Thread(
            target=_rollback_loop, args=(tools, args.rollback_poll_seconds), daemon=True
        ).start()
    server = build_server(tools)
    if args.transport == "stdio":
        server.run("stdio")
    else:
        server.run("streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
