"""Retail pack endpoints.

* ``POST /v1/retail/promotions/simulate`` - what-if for a promotion (no audit, no ticket)
* ``POST /v1/retail/settlements/reconcile`` - Stripe payouts vs GL, with L3 clearing
  journals for small benign variances and approval tickets for everything else.
  Payouts come from the request body, the bundled sample, or live from Stripe
  (``stripe: {api_key: "rk_...", payout_ids: [...]}``, read-only restricted key).

Promotion *publishing* goes through the agent gateway like any other write:
``POST /v1/mcp/tool-intercept`` with ``target_tool = commerce.publish_promotion``.
"""

from __future__ import annotations

import json
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

from uecp.api.auth import Reader, Reconciler
from uecp.config import REPO_ROOT
from uecp.connectors.adapters.stripe import StripeConnector
from uecp.connectors.base import ConnectorError
from uecp.firewall import FirewallService
from uecp.firewall.service import Decision
from uecp.ids import prefixed
from uecp.reference import ReferenceDataError
from uecp.retail.promo import PromotionArgs, simulate_promotion
from uecp.retail.settlement import BENIGN, journal, payouts_from_stripe, reconcile_settlements

router = APIRouter()
SAMPLE_DIR = REPO_ROOT / "fixtures" / "retail"


class StripePull(BaseModel):
    api_key: str = Field(repr=False)  # restricted read-only key (rk_...)
    payout_ids: list[str] = Field(min_length=1, max_length=200)
    stripe_account: str | None = None


class ReconcileRequest(BaseModel):
    sample: bool = False
    stripe: StripePull | None = None
    payouts: list[dict[str, Any]] = Field(default_factory=list)
    gl_lines: list[dict[str, Any]] = Field(default_factory=list)
    return_scans: list[dict[str, Any]] = Field(default_factory=list)
    contract_fee_pct: Decimal = Decimal("2.9")
    cutoff: datetime | None = None


def load_sample(root: Path = SAMPLE_DIR) -> ReconcileRequest:
    data = json.loads((root / "settlement_sample.json").read_text())
    return ReconcileRequest.model_validate(data)


def _fw(request: Request) -> FirewallService:
    fw: FirewallService = request.app.state.firewall
    return fw


@router.post("/v1/retail/promotions/simulate")
def simulate(body: dict[str, Any], p: Reader, request: Request) -> dict[str, Any]:
    try:
        args = PromotionArgs.model_validate({**body, "tenant_id": p.tenant_id})
    except ValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    fw = _fw(request)
    ps = fw.policies.load(p.tenant_id)
    floors = [
        Decimal(str(x.num("min_net_margin_pct")))
        for x in ps.policies
        if x.type == "promo_margin_floor"
        and all(
            {"brand_code": args.brand_code, "channel": args.channel}.get(k) == v
            for k, v in x.scope.items()
        )
    ]
    try:
        return simulate_promotion(args, request.app.state.mcp.ref, max(floors) if floors else None)
    except ReferenceDataError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.post("/v1/retail/settlements/reconcile")
def reconcile(body: ReconcileRequest, p: Reconciler, request: Request) -> dict[str, Any]:
    """Reconcile payouts; run every variance through the settlement_auto_clear policy."""
    fw = _fw(request)
    req = load_sample() if body.sample else body
    if body.stripe and not body.sample:
        conn_http = getattr(request.app.state, "connector_http", None)
        try:
            conn = StripeConnector(
                body.stripe.api_key, http=conn_http, stripe_account=body.stripe.stripe_account
            )
            pulled = payouts_from_stripe(conn, body.stripe.payout_ids)
        except ConnectorError as exc:
            raise HTTPException(502 if "Stripe " in str(exc) else 422, str(exc)) from exc
        req = body.model_copy(update={"payouts": pulled})
    if not req.cutoff:
        raise HTTPException(422, "cutoff is required")
    ref = request.app.state.mcp.ref
    fx: dict[str, Decimal] = {}
    for cur in {str(x.get("currency", "USD")).upper() for x in req.payouts} - {"USD"}:
        try:
            fx[cur] = ref.fx_to_usd(p.tenant_id, cur)
        except ReferenceDataError as exc:
            raise HTTPException(422, str(exc)) from exc
    payouts = [{**x, "currency": str(x.get("currency", "USD")).upper()} for x in req.payouts]
    result = reconcile_settlements(
        payouts, req.gl_lines, req.return_scans, req.contract_fee_pct, req.cutoff, fx
    )
    ps = fw.policies.load(p.tenant_id)
    by_id = {x["payout_id"]: x for x in payouts}
    cleared: list[dict[str, Any]] = []
    escalated: list[dict[str, Any]] = []
    for v in result["variances"]:
        evaluation_id = prefixed("eval")
        sim = {"cause": v["cause"], "abs_variance_usd": abs(v["variance_usd"])}
        outcome, opa_input = fw.run_policies(ps, "SettlementVariance", {"channel": "STRIPE"}, sim)
        je = None
        if v["cause"] in BENIGN:
            je = journal(
                by_id[v["payout_id"]],
                v["cause"],
                Decimal(str(v["variance"])),
                f"{v['payout_id']} {v['component']}: {v['detail']}",
            )
        v["evaluation_id"] = evaluation_id
        v["violated_policies"] = fw.violations_out(outcome)
        if outcome.decision == Decision.ALLOW_COMMIT and je is not None:
            v["resolution"] = "auto_cleared"
            v["journal"] = {**je, "status": "auto_approved_L3", "evaluation_id": evaluation_id}
            cleared.append(v)
        else:
            v["resolution"] = "escalated"
            if je is not None:
                v["journal"] = {**je, "status": "proposed", "evaluation_id": evaluation_id}
            summary = {
                "title": f"Settlement variance on {v['payout_id']} ({v['cause']})",
                "actor": "settlement-autopilot",
                "facts": {
                    "Variance": f"{v['variance']} {v['currency']} (${abs(v['variance_usd'])})",
                    "Component": v["component"],
                    "Detail": v["detail"],
                },
                "violations": outcome.violations,
            }
            v["remediation_workflow"] = fw.open_ticket(
                ps, p.tenant_id, evaluation_id, outcome.violated_ids, None, summary
            )
            escalated.append(v)
        entry = fw.vault.append(
            p.tenant_id,
            "settlement.variance",
            evaluation_id,
            {
                "variance": v,
                "policy_set_version": ps.version,
                "rego_ref": fw.policies.rego_ref,
                "opa_input": opa_input,
                "response": {"decision": outcome.decision.value, "resolution": v["resolution"]},
                "subject": p.subject,
            },
        )
        v["audit_vault_entry_hash"] = "0x" + entry.entry_hash
    tied = sum(1 for x in result["payouts"] if x["status"] == "tied_out")
    n = len(result["variances"])
    totals: dict[str, Any] = {
        "payouts": len(result["payouts"]),
        "tied_out": tied,
        "variances": n,
        "auto_cleared": len(cleared),
        "escalated": len(escalated),
        "auto_cleared_pct": round(100 * len(cleared) / n, 1) if n else 100.0,
        "auto_cleared_usd": round(sum(abs(float(v["variance_usd"])) for v in cleared), 2),
        "escalated_usd": round(sum(abs(float(v["variance_usd"])) for v in escalated), 2),
    }
    fw.vault.append(
        p.tenant_id,
        "settlement.reconciliation",
        prefixed("rec"),
        {"summary": totals, "cutoff": req.cutoff.isoformat()},
    )
    return {"summary": totals, **result}
