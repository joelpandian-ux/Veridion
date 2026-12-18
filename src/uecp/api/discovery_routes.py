"""Shadow-mode discovery endpoints (Phase 3: FR-A01..A04).

* ``POST /v1/connectors/suggest-mapping`` - source fields (or a CSV sample) in,
  suggested mappings and a draft YAML spec out.
* ``POST /v1/connectors/preview`` - apply a spec to a few source rows and show
  the canonical objects or the errors, before a full run.
* ``POST /v1/discovery/runs`` - pull records read-only, map them, replay them
  against the active policies and store a Leakage and Exposure Report.
* ``GET /v1/discovery/runs[/{id}[.csv]]`` - list, read and export reports.

Source credentials travel in the request, are used once and are never stored
or written to the audit vault. Live adapters only connect to hosts whose names
end in an allowed suffix (``UECP_CONNECTOR_HOST_SUFFIXES``).
"""

from __future__ import annotations

import base64
import binascii
import os
from datetime import UTC, date, datetime
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError

from uecp.api.auth import PolicyWriter, Reader
from uecp.connectors import (
    ConnectorError,
    ConnectorSpec,
    LookupTables,
    SourceField,
    TransformError,
    map_rows,
)
from uecp.connectors.adapters.csv_file import CsvConnector
from uecp.connectors.adapters.odoo import OdooConnector
from uecp.connectors.adapters.salesforce import SalesforceConnector
from uecp.connectors.adapters.shopify import ShopifyConnector
from uecp.connectors.adapters.stripe import StripeConnector
from uecp.connectors.automap import ClaudeMapper, draft_spec, merge, suggest_rules
from uecp.discovery import build_report
from uecp.discovery.runs import DiscoveryRun, RunRepository
from uecp.firewall import FirewallService
from uecp.ids import prefixed
from uecp.policy import OpaError

router = APIRouter()

MAX_CSV_BYTES = 20 * 1024 * 1024
MAX_RECORDS = 50_000


class CsvSource(BaseModel):
    kind: Literal["csv"] = "csv"
    filename: str = "export.csv"
    text: str | None = None
    content_b64: str | None = None


class SalesforceSource(BaseModel):
    kind: Literal["salesforce"]
    instance_url: str
    access_token: str = Field(repr=False)
    api_version: str = "v62.0"
    children: dict[str, str] | None = None


class OdooSource(BaseModel):
    kind: Literal["odoo"]
    url: str
    db: str
    username: str
    password: str = Field(repr=False)
    children: dict[str, str] | None = None


class ShopifySource(BaseModel):
    kind: Literal["shopify"]
    shop_domain: str  # your-store.myshopify.com
    access_token: str = Field(repr=False)  # Admin API token with read scopes only
    api_version: str = "2025-10"


class StripeSource(BaseModel):
    kind: Literal["stripe"]
    api_key: str = Field(repr=False)  # restricted read-only key (rk_...)
    stripe_account: str | None = None  # Connect: read a connected account


Source = CsvSource | SalesforceSource | OdooSource | ShopifySource | StripeSource


class SuggestRequest(BaseModel):
    source: Source | None = None
    source_object: str = ""
    fields: list[dict[str, str]] | None = None  # [{name, type}] when no source is sent
    line_prefixes: list[str] = Field(default_factory=list)
    group_by: str | None = None
    cursor_field: str | None = None
    use_claude: bool = False


class RunRequest(BaseModel):
    source: Source = Field(discriminator="kind")
    spec_yaml: str
    lookups: dict[str, dict[str, Any]] = Field(default_factory=dict)
    since: str | None = None
    limit: int | None = Field(default=None, ge=1, le=MAX_RECORDS)
    as_of: date | None = None


class PreviewRequest(RunRequest):
    limit: int | None = Field(default=20, ge=1, le=200)


def _state(request: Request) -> tuple[FirewallService, RunRepository]:
    return request.app.state.firewall, request.app.state.discovery_runs


def _check_host(url: str, request: Request) -> None:
    allowed: tuple[str, ...] = request.app.state.connector_host_suffixes
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host:
        raise HTTPException(422, "source URL must be https")
    if not any(host == s.lstrip(".") or host.endswith("." + s.lstrip(".")) for s in allowed):
        raise HTTPException(
            422,
            f"host {host} is not an allowed connector host; set UECP_CONNECTOR_HOST_SUFFIXES",
        )


def _connector(source: Source, request: Request) -> Any:
    if isinstance(source, CsvSource):
        try:
            if source.content_b64:
                raw = base64.b64decode(source.content_b64, validate=True)
            elif source.text is not None:
                raw = source.text.encode()
            else:
                raise HTTPException(422, "send text or content_b64 for a CSV source")
        except binascii.Error as exc:
            raise HTTPException(422, f"bad base64: {exc}") from exc
        if len(raw) > MAX_CSV_BYTES:
            raise HTTPException(413, "CSV is larger than 20 MB")
        return CsvConnector(raw.decode("utf-8-sig"))
    http = getattr(request.app.state, "connector_http", None)
    try:
        if isinstance(source, ShopifySource):
            _check_host(f"https://{source.shop_domain}", request)
            return ShopifyConnector(
                source.shop_domain, source.access_token, source.api_version, http=http
            )
        if isinstance(source, StripeSource):
            # Fixed host (api.stripe.com), so no host allowlist check is needed.
            return StripeConnector(source.api_key, http=http, stripe_account=source.stripe_account)
    except ConnectorError as exc:
        raise HTTPException(422, str(exc)) from exc
    if isinstance(source, SalesforceSource):
        _check_host(source.instance_url, request)
        return SalesforceConnector(
            source.instance_url, source.access_token, source.api_version, source.children
        )
    _check_host(source.url, request)
    return OdooConnector(source.url, source.db, source.username, source.password, source.children)


def _describe(source: Source, source_object: str, conn: Any) -> dict[str, Any]:
    """Non-secret description of where the data came from."""
    out: dict[str, Any] = {"kind": source.kind, "source_object": source_object}
    if isinstance(source, CsvSource):
        out["filename"] = source.filename
    elif isinstance(source, SalesforceSource):
        out["instance"] = urlparse(source.instance_url).hostname
    elif isinstance(source, ShopifySource):
        out["instance"] = source.shop_domain
    elif isinstance(source, StripeSource):
        out["instance"] = "api.stripe.com"
        if source.stripe_account:
            out["account"] = source.stripe_account
    else:
        out["instance"] = urlparse(source.url).hostname
        out["db"] = source.db
    return out


def _spec(text: str) -> ConnectorSpec:
    try:
        return ConnectorSpec.from_yaml(text)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, f"invalid connector spec: {exc}") from exc


def _lookups(body: RunRequest, request: Request) -> LookupTables:
    lt = LookupTables(request.app.state.lookup_dir)
    for name, table in body.lookups.items():
        lt.register(name, table)
    return lt


def _pull(
    body: RunRequest, request: Request, limit: int | None
) -> tuple[ConnectorSpec, Any, list[dict[str, Any]]]:
    spec = _spec(body.spec_yaml)
    conn = _connector(body.source, request)
    fields = sorted(
        {m.source for m in spec.field_mappings} | ({spec.group_by} if spec.group_by else set())
    )
    try:
        rows: list[dict[str, Any]] = []
        for r in conn.read(spec.source_object, fields, spec.cursor_field, body.since, limit):
            rows.append(r)
            if len(rows) > MAX_RECORDS:
                raise HTTPException(413, f"more than {MAX_RECORDS} rows; narrow with since/limit")
    except ConnectorError as exc:
        raise HTTPException(502, str(exc)) from exc
    return spec, conn, rows


@router.post("/v1/connectors/suggest-mapping")
def suggest_mapping(body: SuggestRequest, p: PolicyWriter, request: Request) -> dict[str, Any]:
    samples: list[dict[str, Any]] = []
    if body.source is not None:
        conn = _connector(body.source, request)
        try:
            fields = conn.describe(body.source_object)
            if isinstance(conn, CsvConnector):
                samples = conn.sample(5)
        except ConnectorError as exc:
            raise HTTPException(502, str(exc)) from exc
        adapter = conn.adapter
    elif body.fields:
        fields = [SourceField(f["name"], f.get("type", "string")) for f in body.fields]
        adapter = "custom"
    else:
        raise HTTPException(422, "send a source or a list of fields")
    prefixes = tuple(body.line_prefixes) or tuple(
        f"{rel}."
        for rel in {f.name.split(".")[0] for f in fields if "." in f.name}
        if rel in ("QuoteLineItems", "order_line", "lines", "line_items")
    )
    suggestions = suggest_rules(fields, prefixes)
    proposer = "rules"
    note = None
    if body.use_claude:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            note = "Claude suggestions skipped: ANTHROPIC_API_KEY is not set on the server"
        else:
            try:
                model = ClaudeMapper(request.app.state.compiler_model).propose(fields, samples)
                suggestions = merge(suggestions, model)
                proposer = "rules+claude"
            except Exception as exc:  # noqa: BLE001 - suggestions degrade to rules only
                note = f"Claude suggestions failed, showing rule-based ones: {exc}"
    spec = draft_spec(adapter, body.source_object, suggestions, body.group_by, body.cursor_field)
    return {
        "fields": [f.to_dict() for f in fields],
        "suggestions": [s.to_dict() for s in suggestions],
        "proposer": proposer,
        "note": note,
        "draft_spec_yaml": spec.to_yaml(),
    }


@router.post("/v1/connectors/preview")
def preview(body: PreviewRequest, p: PolicyWriter, request: Request) -> dict[str, Any]:
    spec, _, rows = _pull(body, request, body.limit)
    res = map_rows(spec, rows, p.tenant_id, _lookups(body, request))
    return {
        "rows": res.rows,
        "objects": [
            o.model_dump(mode="json", by_alias=True, exclude_none=True) for o in res.objects
        ],
        "errors": res.errors,
    }


@router.post("/v1/discovery/runs")
def start_run(body: RunRequest, p: PolicyWriter, request: Request) -> dict[str, Any]:
    fw, runs = _state(request)
    spec, conn, rows = _pull(body, request, body.limit)
    try:
        res = map_rows(spec, rows, p.tenant_id, _lookups(body, request))
    except TransformError as exc:  # e.g. a lookup table that does not exist
        raise HTTPException(422, str(exc)) from exc
    try:
        policy_set = fw.policies.load(p.tenant_id)
    except KeyError as exc:
        raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc
    source = {**_describe(body.source, spec.source_object, conn), "adapter_id": spec.adapter_id}
    try:
        report = build_report(
            fw.opa,
            policy_set,
            res.objects,
            source=source,
            records_read=res.rows,
            mapping_errors=res.errors,
            as_of=body.as_of,
        )
    except OpaError as exc:
        raise HTTPException(503, f"policy engine unavailable: {exc}") from exc
    run = DiscoveryRun(
        run_id=prefixed("disc"),
        tenant_id=p.tenant_id,
        created_at=datetime.now(UTC).isoformat(),
        created_by=p.display,
        source=source,
        spec_yaml=body.spec_yaml,
        report=report.to_dict(),
    )
    runs.save(run, report.to_csv())
    fw.vault.append(
        p.tenant_id,
        kind="discovery.run",
        ref_id=run.run_id,
        payload={
            "source": source,
            "spec_yaml": body.spec_yaml,
            "policy_set_version": policy_set.version,
            "records_read": res.rows,
            "totals": run.report["totals"],
            "subject": p.subject,
        },
    )
    return run.model_dump()


@router.get("/v1/discovery/runs")
def list_runs(p: Reader, request: Request, limit: int = 50) -> dict[str, Any]:
    _, runs = _state(request)
    return {"runs": [r.listing() for r in runs.list(p.tenant_id, min(limit, 200))]}


@router.get("/v1/discovery/runs/{run_id}.csv", response_class=PlainTextResponse)
def run_csv(run_id: str, p: Reader, request: Request) -> PlainTextResponse:
    _, runs = _state(request)
    try:
        text = runs.csv(p.tenant_id, run_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown run") from exc
    return PlainTextResponse(
        text,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{run_id}.csv"'},
    )


@router.get("/v1/discovery/runs/{run_id}")
def get_run(run_id: str, p: Reader, request: Request) -> dict[str, Any]:
    _, runs = _state(request)
    try:
        return runs.get(p.tenant_id, run_id).model_dump()
    except KeyError as exc:
        raise HTTPException(404, "unknown run") from exc
