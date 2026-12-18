"""Phase 4 endpoints: entity resolution, lineage, variance to cause, audit export.

* ``POST /v1/entities/resolve`` / ``GET /v1/entities/{kind}`` /
  ``POST /v1/entities/{kind}/review`` / ``GET /v1/entities/{kind}/crosswalk``
* ``GET /v1/lineage/{evaluation_id}``
* ``GET /v1/variance`` - margin change between two periods, explained
* ``GET /v1/audit/export`` - signed evidence bundle for a time window
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError

from uecp.api.auth import PolicyWriter, Reader
from uecp.audit.export import build_export
from uecp.cdm import CommercialQuote
from uecp.connectors import Tokenizer
from uecp.entities import SourceRecord, resolve
from uecp.entities.store import ResolutionRepository, StoredResolution
from uecp.firewall import FirewallService
from uecp.ids import prefixed
from uecp.lineage import build_lineage
from uecp.variance import QuoteFact, explain_variance

router = APIRouter()

Kind = Literal["party", "sku"]
MAX_RECORDS = 20_000
RAW_KEYS = {"tax_id": "tax_id_hash"}  # raw identifiers tokenized on arrival


class RecordIn(BaseModel):
    vendor: str
    instance: str = "default"
    native_id: str
    name: str
    country: str | None = None
    keys: dict[str, str] = Field(default_factory=dict)


class ResolveRequest(BaseModel):
    kind: Kind
    records: list[RecordIn] = Field(min_length=1, max_length=MAX_RECORDS)
    replace: bool = False  # True: forget earlier records of this kind; else add to them
    auto_merge: float = Field(default=0.92, ge=0.5, le=1.0)
    review: float = Field(default=0.75, ge=0.3, le=1.0)


class ReviewIn(BaseModel):
    a: str
    b: str
    same: bool


def _fw(request: Request) -> FirewallService:
    fw: FirewallService = request.app.state.firewall
    return fw


def _store(request: Request) -> ResolutionRepository:
    store: ResolutionRepository = request.app.state.resolutions
    return store


def _tokenize(tenant_id: str, rec: RecordIn, tok: Tokenizer) -> dict[str, Any]:
    keys: dict[str, str] = {}
    for k, v in rec.keys.items():
        if not v:
            continue
        if k in RAW_KEYS:
            keys[RAW_KEYS[k]] = tok.token(tenant_id, k, v.strip().upper())
        else:
            keys[k] = v
    return {**rec.model_dump(), "keys": keys}


def _run(
    tenant_id: str,
    kind: Kind,
    records: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    previous: StoredResolution | None,
    who: str,
    auto_merge: float = 0.92,
    review: float = 0.75,
) -> StoredResolution:
    srs = [SourceRecord(**r) for r in records]
    existing: dict[str, str] = {}
    if previous:
        for g in previous.result.get("golden", []):
            for m in g["source_refs"]:
                existing[f"{m['vendor']}/{m['instance']}/{m['native_id']}"] = g["uecp_id"]
    res = resolve(
        kind,
        srs,
        auto_merge=auto_merge,
        review=review,
        decisions={(d["a"], d["b"]): d["same"] for d in decisions},
        existing=existing,
    )
    return StoredResolution(
        resolution_id=prefixed("res"),
        tenant_id=tenant_id,
        kind=kind,
        created_at=datetime.now(UTC).isoformat(),
        created_by=who,
        records=records,
        decisions=decisions,
        result=res.to_dict(),
    )


@router.post("/v1/entities/resolve")
def resolve_entities(body: ResolveRequest, p: PolicyWriter, request: Request) -> dict[str, Any]:
    store = _store(request)
    tok = Tokenizer()
    prev = store.latest(p.tenant_id, body.kind)
    incoming = [_tokenize(p.tenant_id, r, tok) for r in body.records]
    merged: dict[str, dict[str, Any]] = {}
    if prev and not body.replace:
        for r in prev.records:
            merged[f"{r['vendor']}/{r['instance']}/{r['native_id']}"] = r
    for r in incoming:  # newer data for the same source record wins
        merged[f"{r['vendor']}/{r['instance']}/{r['native_id']}"] = r
    if len(merged) > MAX_RECORDS:
        raise HTTPException(413, f"more than {MAX_RECORDS} records for one kind")
    decisions = prev.decisions if prev else []
    stored = _run(
        p.tenant_id,
        body.kind,
        list(merged.values()),
        decisions,
        prev,
        p.display,
        body.auto_merge,
        body.review,
    )
    store.save(stored)
    _fw(request).vault.append(
        p.tenant_id,
        "entities.resolved",
        stored.resolution_id,
        {"kind": body.kind, "summary": stored.result["summary"], "subject": p.subject},
    )
    return stored.model_dump(exclude={"records"})


@router.get("/v1/entities/{kind}")
def latest_entities(kind: Kind, p: Reader, request: Request) -> dict[str, Any]:
    prev = _store(request).latest(p.tenant_id, kind)
    if prev is None:
        raise HTTPException(404, f"no {kind} resolution yet")
    return prev.model_dump(exclude={"records"})


@router.post("/v1/entities/{kind}/review")
def review_match(kind: Kind, body: ReviewIn, p: PolicyWriter, request: Request) -> dict[str, Any]:
    store = _store(request)
    prev = store.latest(p.tenant_id, kind)
    if prev is None:
        raise HTTPException(404, f"no {kind} resolution yet")
    refs = {f"{r['vendor']}/{r['instance']}/{r['native_id']}" for r in prev.records}
    if body.a not in refs or body.b not in refs or body.a == body.b:
        raise HTTPException(422, "a and b must be two different source refs from the records")
    pair = sorted((body.a, body.b))
    decisions = [d for d in prev.decisions if sorted((d["a"], d["b"])) != pair]
    decisions.append(
        {
            "a": pair[0],
            "b": pair[1],
            "same": body.same,
            "by": p.display,
            "at": datetime.now(UTC).isoformat(),
        }
    )
    stored = _run(p.tenant_id, kind, prev.records, decisions, prev, p.display)
    store.save(stored)
    _fw(request).vault.append(
        p.tenant_id,
        "entities.match_reviewed",
        stored.resolution_id,
        {"kind": kind, "a": pair[0], "b": pair[1], "same": body.same, "subject": p.subject},
    )
    return stored.model_dump(exclude={"records"})


@router.get("/v1/entities/{kind}/crosswalk")
def crosswalk(kind: Kind, p: Reader, request: Request, vendor: str | None = None) -> dict[str, str]:
    """Source id -> golden id. With ``vendor``, keyed by native id: usable as a
    connector lookup table so mapped records carry golden ids."""
    prev = _store(request).latest(p.tenant_id, kind)
    if prev is None:
        raise HTTPException(404, f"no {kind} resolution yet")
    out: dict[str, str] = {}
    for g in prev.result.get("golden", []):
        for m in g["source_refs"]:
            if vendor is None:
                out[f"{m['vendor']}/{m['instance']}/{m['native_id']}"] = g["uecp_id"]
            elif m["vendor"] == vendor:
                out[m["native_id"]] = g["uecp_id"]
    return out


# ------------------------------------------------------------------- lineage
@router.get("/v1/lineage/{evaluation_id}")
def lineage(evaluation_id: str, p: Reader, request: Request) -> dict[str, Any]:
    try:
        return build_lineage(_fw(request).vault, p.tenant_id, evaluation_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown evaluation") from exc


# ------------------------------------------------------------------ variance
def _parse(ts: str, name: str) -> datetime:
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(422, f"{name} must be an ISO date or time") from exc
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _facts(fw: FirewallService, tenant_id: str, start: datetime, end: datetime) -> list[QuoteFact]:
    entries = fw.vault.entries(tenant_id)
    decided: dict[str, bool] = {}
    for e in entries:
        if e.kind == "approval.decision":
            decided[e.ref_id] = e.payload.get("status") == "APPROVED"
    out: list[QuoteFact] = []
    for e in entries:
        if e.kind != "firewall.evaluation":
            continue
        at = datetime.fromisoformat(e.recorded_at)
        if not start <= at < end:
            continue
        try:
            q = CommercialQuote.model_validate(e.payload["request"])
        except (KeyError, ValidationError):
            continue
        resp = e.payload.get("response", {})
        out.append(
            QuoteFact(
                q,
                decision=resp.get("decision", "ALLOW_COMMIT"),
                approved=decided.get(e.ref_id),
                violated=tuple(v["policy_id"] for v in resp.get("violated_policies", [])),
            )
        )
    return out


@router.get("/v1/variance")
def variance(
    p: Reader,
    request: Request,
    base_from: str = Query(...),
    base_to: str = Query(...),
    current_from: str = Query(...),
    current_to: str = Query(...),
) -> dict[str, Any]:
    fw = _fw(request)
    b0, b1 = _parse(base_from, "base_from"), _parse(base_to, "base_to")
    c0, c1 = _parse(current_from, "current_from"), _parse(current_to, "current_to")
    if not (b0 < b1 and c0 < c1):
        raise HTTPException(422, "each period must end after it starts")
    result = explain_variance(_facts(fw, p.tenant_id, b0, b1), _facts(fw, p.tenant_id, c0, c1))
    return {
        "periods": {
            "base": [b0.isoformat(), b1.isoformat()],
            "current": [c0.isoformat(), c1.isoformat()],
        },
        **result,
    }


# --------------------------------------------------------------- audit export
@router.get("/v1/audit/export")
def audit_export(
    p: Reader,
    request: Request,
    start: str = Query(..., alias="from"),
    end: str | None = Query(None, alias="to"),
) -> dict[str, Any]:
    s = _parse(start, "from")
    e = _parse(end, "to") if end else datetime.now(UTC) + timedelta(seconds=1)
    if e <= s:
        raise HTTPException(422, "'to' must be after 'from'")
    fw = _fw(request)
    bundle = build_export(
        p.tenant_id,
        fw.vault.entries(p.tenant_id),
        request.app.state.signer.for_tenant(p.tenant_id),
        s,
        e,
        p.display,
    )
    fw.vault.append(
        p.tenant_id,
        "audit.exported",
        prefixed("exp"),
        {"manifest": bundle["manifest"], "subject": p.subject},
    )
    return bundle
