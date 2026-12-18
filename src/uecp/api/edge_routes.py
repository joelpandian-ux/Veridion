"""Control channel endpoints (control plane side) and edge status (edge side).

Edges call out; the control plane never calls in. Edges authenticate as API
clients with the ``edge`` role over mutual TLS (see ``deploy/tls``).

* ``GET /v1/edge/bundle`` - the tenant's current signed policy bundle
* ``POST /v1/edge/heartbeat`` - edge reports its audit chain head (hashes only)
* ``GET /v1/edge/nodes`` - fleet view: last seen, bundle lag, chain anomalies
* ``GET /v1/edge/status`` - on an edge node: its own sync state
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from uecp.api.auth import EdgeNode, Reader
from uecp.edge import build_bundle
from uecp.firewall import FirewallService

router = APIRouter()
ONLINE_WINDOW = timedelta(minutes=5)


class Heartbeat(BaseModel):
    edge_id: str = Field(min_length=1, max_length=120)
    bundle_version: int | None = None
    bundle_expires_at: str | None = None
    chain_head_seq: int = Field(ge=0)
    chain_head_hash: str | None = None
    merkle_root: str
    decisions: dict[str, int] = Field(default_factory=dict)
    reported_at: str


def _fw(request: Request) -> FirewallService:
    fw: FirewallService = request.app.state.firewall
    return fw


@router.get("/v1/edge/bundle")
def edge_bundle(p: EdgeNode, request: Request) -> dict[str, Any]:
    if request.app.state.role == "edge":
        raise HTTPException(404, "this node is an edge; bundles come from the control plane")
    fw = _fw(request)
    try:
        b = build_bundle(
            fw.policies,
            request.app.state.rego_dir,
            request.app.state.signer.for_tenant(p.tenant_id),
            p.tenant_id,
        )
    except KeyError as exc:
        raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc
    return b.model_dump()


def _heartbeats(fw: FirewallService, tenant_id: str) -> list[Any]:
    return fw.vault.recent(tenant_id, ("edge.heartbeat",), 2000)


@router.post("/v1/edge/heartbeat")
def edge_heartbeat(body: Heartbeat, p: EdgeNode, request: Request) -> dict[str, Any]:
    fw = _fw(request)
    prev = next(
        (e for e in _heartbeats(fw, p.tenant_id) if e.payload.get("edge_id") == body.edge_id),
        None,
    )
    anomalies: list[str] = []
    if prev is not None:
        pseq = int(prev.payload.get("chain_head_seq", 0))
        if body.chain_head_seq < pseq:
            anomalies.append(f"audit chain went backwards: seq {pseq} -> {body.chain_head_seq}")
        elif body.chain_head_seq == pseq and body.chain_head_hash != prev.payload.get(
            "chain_head_hash"
        ):
            anomalies.append(f"audit chain head at seq {pseq} changed hash (rewritten history)")
        pv = prev.payload.get("bundle_version")
        if pv is not None and body.bundle_version is not None and body.bundle_version < pv:
            anomalies.append(f"edge went back to bundle v{body.bundle_version} from v{pv}")
    entry = fw.vault.append(
        p.tenant_id,
        "edge.heartbeat",
        body.edge_id,
        {**body.model_dump(), "anomalies": anomalies, "client": p.subject},
    )
    try:
        current = fw.policies.load(p.tenant_id).version
    except KeyError:
        current = None
    return {
        "anchored": True,
        "anchor_entry_hash": "0x" + entry.entry_hash,
        "current_bundle_version": current,
        "anomalies": anomalies,
    }


@router.get("/v1/edge/nodes")
def edge_nodes(p: Reader, request: Request) -> dict[str, Any]:
    fw = _fw(request)
    try:
        current = fw.policies.load(p.tenant_id).version
    except KeyError:
        current = None
    now = datetime.now(UTC)
    latest: dict[str, Any] = {}
    flagged: dict[str, list[str]] = {}
    for e in _heartbeats(fw, p.tenant_id):  # newest first
        eid = e.payload.get("edge_id")
        latest.setdefault(eid, e)
        flagged.setdefault(eid, [])
        flagged[eid].extend(e.payload.get("anomalies", []))
    nodes = []
    for eid, e in sorted(latest.items()):
        seen = datetime.fromisoformat(e.recorded_at)
        v = e.payload.get("bundle_version")
        nodes.append(
            {
                "edge_id": eid,
                "last_seen": e.recorded_at,
                "online": now - seen < ONLINE_WINDOW,
                "bundle_version": v,
                "bundle_behind": (current - v) if (current is not None and v is not None) else None,
                "bundle_expires_at": e.payload.get("bundle_expires_at"),
                "chain_head_seq": e.payload.get("chain_head_seq"),
                "chain_head_hash": e.payload.get("chain_head_hash"),
                "decisions": e.payload.get("decisions", {}),
                "anomalies": flagged.get(eid, []),
            }
        )
    return {"current_bundle_version": current, "nodes": nodes}


@router.get("/v1/edge/status")
def edge_status(p: Reader, request: Request) -> dict[str, Any]:
    sync = getattr(request.app.state, "edge_sync", None)
    if sync is None:
        raise HTTPException(404, "this node is not running as an edge")
    status: dict[str, Any] = sync.status()
    return status
