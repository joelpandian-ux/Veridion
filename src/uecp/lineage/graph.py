"""Lineage graph for one decision (FR-E02): where the data came from, which
rules judged it, who approved it, what was written and how to undo it.

Built from the hash-chained audit vault, so every node points at the entry
that proves it. Node ids are typed (``source:``, ``eval:``, ``policy:``...)
so the console can lay them out left to right:

    source record -> canonical event -> evaluation -> policies (version, publisher, SOP)
                                  actor ->         -> approval ticket -> decision
                                                   -> write receipt -> rollback
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from uecp.audit import AuditEntry, AuditVault

EVALUATION_KINDS = ("firewall.evaluation", "mcp.tool_intercept")


@dataclass
class Node:
    id: str
    type: str
    label: str
    detail: dict[str, Any] = field(default_factory=dict)
    entry_hash: str | None = None
    recorded_at: str | None = None


@dataclass
class Edge:
    source: str
    target: str
    relation: str


class _Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []

    def node(self, n: Node, entry: AuditEntry | None = None) -> str:
        if entry is not None:
            n.entry_hash = "0x" + entry.entry_hash
            n.recorded_at = entry.recorded_at
        if n.id not in self.nodes:
            self.nodes[n.id] = n
        return n.id

    def edge(self, a: str, b: str, rel: str) -> None:
        e = Edge(a, b, rel)
        if e not in self.edges:
            self.edges.append(e)


def _policy_version_entries(vault: AuditVault, tenant_id: str, version: int) -> list[AuditEntry]:
    return vault.by_ref(tenant_id, f"policyset_v{version}")


def build_lineage(vault: AuditVault, tenant_id: str, evaluation_id: str) -> dict[str, Any]:
    """Raise KeyError if the evaluation is unknown."""
    entries = vault.by_ref(tenant_id, evaluation_id)
    ev = next((e for e in entries if e.kind in EVALUATION_KINDS), None)
    if ev is None:
        raise KeyError(evaluation_id)
    g = _Graph()
    payload = ev.payload
    response = payload.get("response", {})
    request = payload.get("request", {})
    mcp = payload.get("mcp") or (request if ev.kind == "mcp.tool_intercept" else None)

    eval_id = g.node(
        Node(
            f"eval:{evaluation_id}",
            "evaluation",
            f"{response.get('decision', '?')}",
            {
                "decision": response.get("decision"),
                "policy_decision": response.get("policy_decision"),
                "autonomy_level": response.get("autonomy_level"),
                "simulation": response.get("deterministic_simulation"),
            },
        ),
        ev,
    )

    # Where the data came from.
    src = request.get("source_system")
    if src:
        sid = g.node(
            Node(
                f"source:{src['vendor']}/{src.get('instance', '')}/{src['native_id']}",
                "source_record",
                f"{src['vendor']} {src['native_id']}",
                src,
            )
        )
        cid = g.node(
            Node(
                f"event:{request.get('uecp_event_id')}",
                "canonical_event",
                "CommercialQuote",
                {"uecp_event_id": request.get("uecp_event_id")},
            )
        )
        g.edge(sid, cid, "mapped_to")
        g.edge(cid, eval_id, "evaluated_by")
    elif ev.kind == "mcp.tool_intercept":
        tid = g.node(
            Node(
                f"tool_call:{evaluation_id}",
                "tool_call",
                str(request.get("target_tool")),
                {"tool": request.get("target_tool"), "arguments": request.get("tool_arguments")},
            )
        )
        g.edge(tid, eval_id, "evaluated_by")

    # Who acted.
    actor_ctx = request.get("actor_context") or {}
    actor = (
        (mcp or {}).get("agent_identity") or actor_ctx.get("agent_id") or actor_ctx.get("user_id")
    )
    if actor:
        aid = g.node(
            Node(
                f"actor:{actor}",
                "actor",
                actor,
                {
                    "actor_type": actor_ctx.get("actor_type") or "AI_AGENT",
                    "mcp_session_id": (mcp or {}).get("mcp_session_id"),
                },
            )
        )
        g.edge(aid, eval_id, "requested")

    # Which rules judged it, from which policy version, published by whom.
    version = payload.get("policy_set_version")
    if version is not None:
        vid = g.node(
            Node(
                f"policyset:v{version}",
                "policy_set",
                f"policy set v{version}",
                {"rego_ref": payload.get("rego_ref")},
            )
        )
        g.edge(vid, eval_id, "judged")
        for pe in _policy_version_entries(vault, tenant_id, int(version)):
            if pe.kind not in ("policy.published", "policy.activated"):
                continue
            who = (
                pe.payload.get("version", {}).get("published_by")
                or pe.payload.get("activated_by")
                or pe.payload.get("subject")
            )
            pid = g.node(
                Node(
                    f"{pe.kind}:v{version}",
                    pe.kind,
                    f"{pe.kind} by {who}",
                    {"by": who, "draft_id": pe.payload.get("draft_id")},
                ),
                pe,
            )
            g.edge(pid, vid, "produced" if pe.kind == "policy.published" else "activated")
            if pe.payload.get("draft_id"):
                did = g.node(
                    Node(
                        f"draft:{pe.payload['draft_id']}",
                        "sop_draft",
                        "compiled from SOP",
                        {
                            "draft_id": pe.payload["draft_id"],
                            "signature": pe.payload.get("signature"),
                        },
                    )
                )
                g.edge(did, pid, "compiled_into")
    violated = {v["policy_id"]: v for v in response.get("violated_policies", [])}
    for pid_ in response.get("policy_checks_passed", []):
        n = g.node(Node(f"policy:{pid_}", "policy", pid_, {"result": "passed"}))
        g.edge(n, eval_id, "passed")
    for pid_, v in violated.items():
        n = g.node(
            Node(
                f"policy:{pid_}",
                "policy",
                v.get("rule_name", pid_),
                {"result": "violated", "severity": v.get("severity"), "message": v.get("message")},
            )
        )
        g.edge(n, eval_id, "violated")

    # Approval, execution and rollback.
    remediation = response.get("remediation_workflow") or {}
    ticket = remediation.get("approval_ticket_id")
    if ticket:
        tid = g.node(
            Node(
                f"ticket:{ticket}",
                "approval_ticket",
                ticket,
                {"routed_to": remediation.get("routed_to")},
            )
        )
        g.edge(eval_id, tid, "opened")
        for d in (e for e in entries if e.kind == "approval.decision"):
            did = g.node(
                Node(
                    f"decision:{ticket}",
                    "approval_decision",
                    f"{d.payload.get('status')} by {d.payload.get('decided_by')}",
                    {
                        "status": d.payload.get("status"),
                        "decided_by": d.payload.get("decided_by"),
                        "reason": d.payload.get("reason"),
                    },
                ),
                d,
            )
            g.edge(tid, did, "decided")
    last = eval_id
    if ticket:
        dec = g.nodes.get(f"decision:{ticket}")
        if dec is not None:
            last = dec.id
    for w in (e for e in entries if e.kind == "write.executed"):
        wid = g.node(
            Node(
                f"write:{evaluation_id}",
                "write",
                "written to target system",
                {
                    k: w.payload.get(k)
                    for k in ("tool", "receipt", "idempotency_key", "reported_by")
                },
            ),
            w,
        )
        g.edge(last, wid, "executed")
        last = wid
    token = response.get("rollback_compensation_token") or next(
        (e.payload.get("token") for e in entries if e.kind == "write.compensation_available"),
        None,
    )
    if token:
        rid = g.node(Node(f"rollback:{token}", "rollback", "rollback available", {"token": token}))
        g.edge(last, rid, "can_be_undone_by")
        for r in vault.by_ref(tenant_id, token):
            if r.kind == "write.compensation":
                g.nodes[rid].detail["compensation"] = r.payload.get("compensation")
                g.nodes[rid].entry_hash = "0x" + r.entry_hash
            elif r.kind in (
                "write.rollback_requested",
                "write.rolled_back",
                "write.rollback_failed",
            ):
                state = {
                    "write.rollback_requested": "rollback requested",
                    "write.rolled_back": "rolled back",
                    "write.rollback_failed": "rollback failed",
                }[r.kind]
                sid = g.node(
                    Node(
                        f"{r.kind}:{token}",
                        r.kind,
                        state,
                        {k: v for k, v in r.payload.items() if k != "compensation"},
                    ),
                    r,
                )
                g.edge(rid, sid, "status")

    return {
        "evaluation_id": evaluation_id,
        "nodes": [asdict(n) for n in g.nodes.values()],
        "edges": [asdict(e) for e in g.edges],
    }
