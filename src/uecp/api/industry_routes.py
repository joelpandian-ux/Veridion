"""Manufacturing and Healthcare pack endpoints, compliance evidence and audit export.

Writes still go through the agent gateway (``POST /v1/mcp/tool-intercept``):
``plm.release_eco``, ``erp.create_purchase_order``, ``erp.transfer_stock`` and
``crm.sync_patient_record``. These endpoints are the read-side analyses and
the L3 recall action:

* ``POST /v1/manufacturing/eco/simulate`` - ECO pre-flight what-if (no audit)
* ``POST /v1/manufacturing/rebates`` - missed volume rebates across subsidiaries
* ``GET  /v1/manufacturing/rebalance`` - shortage rebalancing proposals
* ``POST /v1/healthcare/recalls`` - quarantine a lot everywhere (audited, L3)
* ``GET  /v1/healthcare/recalls`` - recalls issued for the tenant
* ``POST /v1/healthcare/phi/redact`` - preview what PHI tokenization does to a record
* ``GET  /v1/compliance/evidence`` - SOC 2 / ISO 27001 control evidence snapshot
* ``GET  /v1/audit/events`` - cursor feed of audit entries for SIEM / Kafka / NATS
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from uecp.api.auth import Decider, Reader
from uecp.audit.vault import verify_chain
from uecp.compiler.signing import SignerRegistry, SigningKeyError
from uecp.config import REPO_ROOT, Settings
from uecp.firewall import FirewallService
from uecp.firewall.mcp import McpGateway, PatientSyncArgs
from uecp.healthcare.phi import PhiTokenizer, redact_fhir, redact_hl7
from uecp.healthcare.recall import RECALL_KIND, plan_recall
from uecp.ids import prefixed
from uecp.manufacturing import EcoArgs, missed_rebates, propose_rebalancing, simulate_eco
from uecp.reference import ReferenceDataError

router = APIRouter()
SAMPLE_DIR = REPO_ROOT / "fixtures" / "manufacturing"


def _fw(request: Request) -> FirewallService:
    fw: FirewallService = request.app.state.firewall
    return fw


def _gw(request: Request) -> McpGateway:
    gw: McpGateway = request.app.state.mcp
    return gw


# ------------------------------------------------------------- manufacturing
@router.post("/v1/manufacturing/eco/simulate")
def eco_simulate(body: dict[str, Any], p: Reader, request: Request) -> dict[str, Any]:
    try:
        args = EcoArgs.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        return simulate_eco(p.tenant_id, args, _gw(request).ref)
    except ReferenceDataError as exc:
        raise HTTPException(404, str(exc)) from exc


class RebateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sample: bool = False
    vendors: list[dict[str, Any]] = Field(default_factory=list, max_length=50_000)
    tiers: dict[str, Any] = Field(default_factory=dict)


@router.post("/v1/manufacturing/rebates")
def rebates(body: RebateRequest, p: Reader) -> dict[str, Any]:
    if body.sample:
        data = json.loads((SAMPLE_DIR / "vendors_sample.json").read_text())
        body = RebateRequest(vendors=data["vendors"], tiers=data["tiers"])
    if not body.vendors:
        raise HTTPException(422, "send vendors (and tiers), or sample=true")
    try:
        return missed_rebates(body.vendors, body.tiers)
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(422, f"bad vendor row: {exc}") from exc


@router.get("/v1/manufacturing/rebalance")
def rebalance(p: Reader, request: Request, cover_days: int = 14) -> dict[str, Any]:
    ps = _fw(request).policies.load(p.tenant_id)
    markups = [x.num("min_markup_pct") for x in ps.policies if x.type == "transfer_price_markup"]
    markup = Decimal(str(max(markups))) if markups else Decimal(0)
    try:
        proposals = propose_rebalancing(
            p.tenant_id, _gw(request).ref, markup, max(0, min(cover_days, 120))
        )
    except ReferenceDataError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {
        "transfer_markup_pct": float(markup),
        "cover_days": cover_days,
        "proposals": proposals,
    }


# ---------------------------------------------------------------- healthcare
class RecallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lot_number: str = Field(min_length=1, max_length=60)
    reason: str = Field(min_length=1, max_length=2000)
    source: str = "manufacturer_notice"


@router.post("/v1/healthcare/recalls")
def issue_recall(body: RecallRequest, p: Decider, request: Request) -> dict[str, Any]:
    """Quarantine a lot at every location and plan RMAs and patient outreach (L3).

    From this call on, the gateway hard-blocks purchase orders and transfers
    naming the lot (``recalled_lot_block``).
    """
    gw = _gw(request)
    try:
        trace = gw.ref.section(p.tenant_id, "lot_trace") or []
        coordinators = gw.ref.section(p.tenant_id, "coordinators") or {}
    except ReferenceDataError as exc:
        raise HTTPException(404, str(exc)) from exc
    plan = plan_recall(body.lot_number, trace, coordinators)
    recall_id = prefixed("rcl")
    record = {
        "recall_id": recall_id,
        "lot_number": body.lot_number,
        "reason": body.reason,
        "source": body.source,
        "issued_by": p.subject,
        "issued_at": datetime.now(UTC).isoformat(),
        "plan": plan,
    }
    entry = gw.fw.vault.append(p.tenant_id, RECALL_KIND, recall_id, record)
    gw.recalls.add(p.tenant_id, body.lot_number)
    return {**record, "audit_vault_entry_hash": "0x" + entry.entry_hash}


@router.get("/v1/healthcare/recalls")
def list_recalls(p: Reader, request: Request) -> list[dict[str, Any]]:
    entries = _fw(request).vault.recent(p.tenant_id, (RECALL_KIND,), 200)
    return [{**e.payload, "audit_vault_entry_hash": "0x" + e.entry_hash} for e in entries]


@router.post("/v1/healthcare/phi/redact")
def phi_redact(body: dict[str, Any], p: Reader, request: Request) -> dict[str, Any]:
    """What ``crm.sync_patient_record`` would send. Nothing is stored or audited."""
    try:
        args = PatientSyncArgs.model_validate(
            {"destination": "preview", "record_ref": "preview", **body}
        )
    except ValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    if (args.fhir is None) == (args.hl7 is None):
        raise HTTPException(422, "send exactly one of fhir or hl7")
    tok = PhiTokenizer(p.tenant_id, _gw(request).keyring)
    if args.fhir is not None:
        fhir, fields = redact_fhir(args.fhir, tok)
        return {"fhir": fhir, "phi_fields": fields}
    hl7, fields = redact_hl7(args.hl7 or "", tok)
    return {"hl7": hl7, "phi_fields": fields}


# ---------------------------------------------------------------- compliance
def _signing_control(registry: SignerRegistry, tenant_id: str) -> tuple[str, str]:
    """UECP-AUD-03: policies must be signed with the customer's own managed key."""
    try:
        signer = registry.for_tenant(tenant_id)
    except SigningKeyError as exc:
        return "fail", str(exc)
    if signer.ephemeral:
        return "fail", "UECP_POLICY_SIGNING_KEY not set (throwaway key)"
    if registry.has_tenant_key(tenant_id):
        return "pass", f"customer-held Ed25519 key ({getattr(signer, 'source', 'pem')})"
    return "pass", "Ed25519 key from UECP_POLICY_SIGNING_KEY"


def _control(
    cid: str, title: str, soc2: list[str], iso: list[str], status: str, evidence: str
) -> dict[str, Any]:
    return {
        "control_id": cid,
        "title": title,
        "soc2": soc2,
        "iso27001_2022": iso,
        "status": status,  # pass | fail | manual
        "evidence": evidence,
    }


@router.get("/v1/compliance/evidence")
def compliance_evidence(p: Reader, request: Request) -> dict[str, Any]:
    """Point-in-time evidence for the controls UECP itself can show.

    This supports a SOC 2 Type II or ISO 27001 audit; it is not one. Controls
    the platform cannot see (HR, vendor management, physical security, change
    approval in GitHub) are listed as ``manual``.
    """
    state = request.app.state
    s: Settings = state.settings
    fw = _fw(request)
    ps = fw.policies.load(p.tenant_id)
    entries = fw.vault.entries(p.tenant_id)
    broken = verify_chain(entries)
    archiver = state.archiver
    archive_status, archive_note = "fail", "no sealed archive configured (UECP_ARCHIVE_URI)"
    if archiver is not None:
        from uecp.audit.archive import verify_archive

        rep = verify_archive(
            archiver.sink, p.tenant_id, archiver.signer.for_tenant(p.tenant_id).public_key_pem
        )
        unsealed = (entries[-1].seq if entries else 0) - rep["sealed_through_seq"]
        ok = rep.get("intact", False)
        archive_status = "pass" if ok else "fail"
        archive_note = (
            f"{archiver.sink.describe().get('kind', 'sink')}: sealed through seq "
            f"{rep['sealed_through_seq']}, {unsealed} entries not yet sealed"
        )
    keyring = _gw(request).keyring
    controls = [
        _control(
            "UECP-AUD-01",
            "Tamper-evident audit trail of every agent write decision",
            ["CC7.2", "CC7.3"],
            ["A.8.15", "A.8.16"],
            "pass" if broken is None else "fail",
            f"hash chain over {len(entries)} entries "
            + ("intact" if broken is None else f"broken at seq {broken}"),
        ),
        _control(
            "UECP-AUD-02",
            "Audit evidence retained in write-once storage",
            ["CC7.2", "A1.2"],
            ["A.5.33", "A.8.13"],
            archive_status,
            archive_note,
        ),
        _control(
            "UECP-AUD-03",
            "Policy versions signed with a managed key",
            ["CC8.1"],
            ["A.8.32"],
            *_signing_control(state.signer, p.tenant_id),
        ),
        _control(
            "UECP-IAM-01",
            "People sign in through the corporate identity provider",
            ["CC6.1", "CC6.2"],
            ["A.5.16", "A.8.5"],
            "fail" if s.dev_login or not s.oidc_issuers else "pass",
            ("dev login is ON; " if s.dev_login else "")
            + f"{len(s.oidc_issuers)} OIDC issuer(s) configured",
        ),
        _control(
            "UECP-IAM-02",
            "Least privilege: separate roles for agents, approvers, policy authors",
            ["CC6.3"],
            ["A.5.15", "A.8.2"],
            "pass",
            "role permissions are enforced per endpoint (see /v1/me for the caller's)",
        ),
        _control(
            "UECP-CHG-01",
            "Agent writes are blocked when the policy engine is down (fail closed)",
            ["CC7.4", "A1.1"],
            ["A.8.6"],
            "pass" if ps.fail_mode == "closed" else "fail",
            f"tenant fail_mode = {ps.fail_mode}",
        ),
        _control(
            "UECP-CRY-01",
            "Sensitive values tokenized with a managed, versioned key",
            ["CC6.1", "C1.1"],
            ["A.8.24"],
            "fail" if keyring.source == "local-dev" else "pass",
            f"key source {keyring.source}, current version {keyring.current_version}",
        ),
        _control(
            "UECP-NET-01",
            "Traffic encrypted in transit (TLS 1.3, mTLS between edge and control plane)",
            ["CC6.7"],
            ["A.8.20", "A.8.24"],
            "manual",
            "set by deployment (UECP_TLS_CERT / Helm values); check the ingress certificate",
        ),
        _control(
            "UECP-RES-01",
            "Tenant data stays in its region",
            ["C1.1", "P4.1"],
            ["A.5.34"],
            "pass" if s.region and ps.region in (None, s.region) else "manual",
            f"node region {s.region or 'unset'}, tenant region {ps.region or 'unset'}",
        ),
        _control(
            "UECP-OPS-01",
            "Change management, HR security, vendor and physical controls",
            ["CC1.x", "CC8.1", "CC9.2"],
            ["A.5.x", "A.6.x", "A.7.x"],
            "manual",
            "outside the platform: collect from GitHub, HR and vendor systems",
        ),
    ]
    counts = {k: sum(1 for c in controls if c["status"] == k) for k in ("pass", "fail", "manual")}
    return {
        "tenant_id": p.tenant_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "policy_set_version": ps.version,
        "summary": counts,
        "controls": controls,
    }


# -------------------------------------------------------------- audit export
@router.get("/v1/audit/events")
def audit_events(
    p: Reader, request: Request, after_seq: int = 0, limit: int = 500
) -> dict[str, Any]:
    """Audit entries after ``after_seq``, oldest first, for streaming to a SIEM or bus.

    A consumer keeps ``next_after_seq`` and polls; each entry carries its hash
    and the previous hash, so the consumer can verify the chain as it goes.
    """
    limit = max(1, min(limit, 5000))
    entries = [e for e in _fw(request).vault.entries(p.tenant_id) if e.seq > after_seq][:limit]
    return {
        "tenant_id": p.tenant_id,
        "events": [e.to_dict() for e in entries],
        "next_after_seq": entries[-1].seq if entries else after_seq,
    }
