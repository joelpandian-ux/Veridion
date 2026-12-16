"""Compact views of audit entries for the console."""

from __future__ import annotations

from typing import Any

from uecp.audit import AuditEntry


def summarize(entry: AuditEntry) -> dict[str, Any]:
    p = entry.payload
    req = p.get("request", {})
    resp = p.get("response", {})
    out: dict[str, Any] = {
        "evaluation_id": entry.ref_id,
        "recorded_at": entry.recorded_at,
        "kind": entry.kind,
        "decision": resp.get("decision"),
        "policy_decision": resp.get("policy_decision", resp.get("decision")),
        "autonomy_level": resp.get("autonomy_level", "L3"),
        "latency_ms": resp.get("latency_ms"),
        "violated_policies": [
            v["policy_id"]
            for v in resp.get("violated_policies", [])
            if v.get("severity") != "AUTO_ADJUST"
        ],
        "adjusted_policies": [
            v["policy_id"]
            for v in resp.get("violated_policies", [])
            if v.get("severity") == "AUTO_ADJUST"
        ],
        "approval_ticket_id": (resp.get("remediation_workflow") or {}).get("approval_ticket_id"),
        "entry_hash": entry.entry_hash,
    }
    if entry.kind == "firewall.evaluation":
        actor = req.get("actor_context", {})
        sim = resp.get("deterministic_simulation", {})
        out.update(
            object="CommercialQuote",
            tool=(p.get("mcp") or {}).get("target_tool"),
            actor=actor.get("agent_id") or actor.get("user_id") or actor.get("actor_type"),
            title=(
                f"Quote {req.get('source_system', {}).get('native_id', '?')} · "
                f"{req.get('brand_context', {}).get('brand_code', '?')}"
            ),
            value_usd=sim.get("gross_revenue_usd"),
            margin_pct=sim.get("projected_gross_margin_pct"),
        )
    else:
        args = req.get("tool_arguments", {})
        out.update(
            object="ToolCall",
            tool=req.get("target_tool"),
            actor=req.get("agent_identity"),
            title=req.get("target_tool", "tool call"),
            value_usd=(resp.get("deterministic_simulation") or {}).get("transfer_value_usd"),
            margin_pct=None,
            reason=resp.get("reason"),
            adjusted_arguments=resp.get("adjusted_arguments"),
        )
        if "uecp_sku_id" in args:
            out["title"] = (
                f"Transfer {args.get('quantity')} x {args['uecp_sku_id']} "
                f"{args.get('supplying_plant')} → {args.get('receiving_plant')}"
            )
    return out
