"""Policy compiler endpoints (Phase 2: FR-B01..B03, ``POST /v1/policies/compile``).

Flow: a policy admin uploads an SOP -> Claude extracts rules into the IR ->
the deterministic compiler checks and compiles them -> the draft shows each
rule with its source quote, issues, generated tests, conflicts and the
impact on recent decisions -> a *different* policy admin approves -> the
merged policy set is published as a new version and signed.
"""

from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ValidationError

from uecp.api.auth import PolicyWriter, Reader
from uecp.compiler import (
    DocumentError,
    DraftRepository,
    ExtractionError,
    Extractor,
    PolicyDraft,
    compile_extraction,
    document_hash,
    document_text,
    vocabulary_for,
)
from uecp.compiler.signing import SignerRegistry
from uecp.firewall import FirewallService
from uecp.firewall.service import preview_policy_change
from uecp.ids import prefixed
from uecp.policy import OpaError, PolicyConflictError
from uecp.policy.analysis import find_conflicts

router = APIRouter()


class CompileRequest(BaseModel):
    filename: str = "document.txt"
    text: str | None = None
    content_b64: str | None = None  # for PDFs and other binary uploads
    note: str | None = None


class ReviewRequest(BaseModel):
    approve: bool
    note: str | None = None


def _state(request: Request) -> tuple[FirewallService, Extractor, DraftRepository, SignerRegistry]:
    s = request.app.state
    return s.firewall, s.extractor, s.drafts, s.signer


@router.post("/v1/policies/compile")
def compile_document(body: CompileRequest, p: PolicyWriter, request: Request) -> dict[str, Any]:
    fw, extractor, drafts, _ = _state(request)
    try:
        if body.content_b64:
            text = document_text(base64.b64decode(body.content_b64, validate=True), body.filename)
        elif body.text:
            text = document_text(body.text.encode(), body.filename)
        else:
            raise HTTPException(422, "send text or content_b64")
    except (DocumentError, binascii.Error) as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        current = fw.policies.load(p.tenant_id)
    except KeyError as exc:
        raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc

    vocab = vocabulary_for(current)
    try:
        extraction = extractor.extract(text, vocab)
    except ExtractionError as exc:
        raise HTTPException(502, f"rule extraction failed: {exc}") from exc

    sha = document_hash(text)
    draft_id = prefixed("pdr")
    source = {"draft_id": draft_id, "document": body.filename, "document_sha256": sha}
    result = compile_extraction(extraction, text, current, source, opa=fw.opa, vocabulary=vocab)
    try:
        impact: dict[str, Any] = preview_policy_change(fw, p.tenant_id, result.draft)
    except OpaError as exc:
        impact = {"error": f"policy engine unavailable: {exc}"}
    payload = {
        "summary": result.summary(),
        "rules": [r.to_dict() for r in result.rules],
        "unsupported_statements": result.unsupported_statements,
        "conflicts": find_conflicts(result.draft),
        "impact": impact,
        "note": body.note,
    }
    policy_set = result.draft.model_dump(mode="json", exclude={"tenant_id", "version"})
    draft = PolicyDraft(
        draft_id=draft_id,
        tenant_id=p.tenant_id,
        created_at=_now(),
        created_by=p.display,
        created_by_subject=p.subject,
        filename=body.filename,
        document_sha256=sha,
        document_text=text,
        extractor=extractor.name,
        base_version=current.version,
        result=payload,
        policy_set=policy_set,
    )
    drafts.save(draft)
    fw.vault.append(
        p.tenant_id,
        "policy.compiled",
        draft_id,
        {
            "document": body.filename,
            "document_sha256": sha,
            "extractor": extractor.name,
            "base_version": current.version,
            "summary": payload["summary"],
            "extraction": extraction.model_dump(),
            "subject": p.subject,
        },
    )
    return draft.model_dump()


def _now() -> str:
    return datetime.now(UTC).isoformat()


@router.get("/v1/policies/drafts")
def list_drafts(p: Reader, request: Request) -> list[dict[str, Any]]:
    _, _, drafts, _ = _state(request)
    return [d.listing() for d in drafts.list(p.tenant_id)]


@router.get("/v1/policies/drafts/{draft_id}")
def get_draft(draft_id: str, p: Reader, request: Request) -> dict[str, Any]:
    _, _, drafts, _ = _state(request)
    try:
        return drafts.get(p.tenant_id, draft_id).model_dump()
    except KeyError as exc:
        raise HTTPException(404, "unknown draft") from exc


@router.post("/v1/policies/drafts/{draft_id}/review")
def review_draft(
    draft_id: str, body: ReviewRequest, p: PolicyWriter, request: Request
) -> dict[str, Any]:
    fw, _, drafts, signer = _state(request)
    try:
        d = drafts.get(p.tenant_id, draft_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown draft") from exc
    if d.status != "DRAFT":
        raise HTTPException(409, f"draft is already {d.status}")
    # Four-eyes: whoever uploaded the document cannot sign it off.
    if d.created_by_subject == p.subject:
        raise HTTPException(403, "a different policy admin must review this draft")

    if not body.approve:
        d = drafts.review(
            p.tenant_id, draft_id, "REJECTED", {"reviewed_by": p.display, "review_note": body.note}
        )
        fw.vault.append(
            p.tenant_id,
            "policy.draft_rejected",
            draft_id,
            {"reviewed_by": p.display, "note": body.note, "subject": p.subject},
        )
        return d.model_dump()

    summary = d.result.get("summary", {})
    if not summary.get("compiled"):
        raise HTTPException(422, "nothing in this draft compiled; there is nothing to publish")
    if summary.get("tests_failed"):
        raise HTTPException(422, "generated policy tests failed; recompile before approving")
    current = fw.policies.load(p.tenant_id)
    if current.version != d.base_version:
        raise HTTPException(
            409,
            f"the policy set changed (v{d.base_version} -> v{current.version}) since this "
            "draft was compiled; compile the document again",
        )
    try:
        d = drafts.review(
            p.tenant_id, draft_id, "APPROVED", {"reviewed_by": p.display, "review_note": body.note}
        )
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    note = f"compiled from {d.filename} ({draft_id})" + (f": {body.note}" if body.note else "")
    try:
        v = fw.policies.publish(p.tenant_id, d.policy_set, p.display, note)
    except (ValidationError, PolicyConflictError) as exc:
        raise HTTPException(422, str(exc)) from exc
    tenant_signer = signer.for_tenant(p.tenant_id)
    signature = tenant_signer.sign(
        {
            "tenant_id": p.tenant_id,
            "policy_set_version": v.version,
            "content_hash": v.content_hash,
            "draft_id": draft_id,
            "document_sha256": d.document_sha256,
            "compiled_by": d.created_by,
            "approved_by": p.display,
        }
    )
    d = drafts.attach(
        p.tenant_id, draft_id, {"published_version": v.version, "signature": signature}
    )
    fw.vault.append(
        p.tenant_id,
        "policy.published",
        f"policyset_v{v.version}",
        {
            "version": v.model_dump(),
            "policy_set": d.policy_set,
            "subject": p.subject,
            "draft_id": draft_id,
            "signature": signature,
            "public_key_pem": tenant_signer.public_key_pem,
        },
    )
    return d.model_dump()


@router.get("/v1/policies/signing-key")
def signing_key(p: Reader, request: Request) -> dict[str, Any]:
    _, _, _, registry = _state(request)
    signer = registry.for_tenant(p.tenant_id)
    return {
        "key_id": signer.key_id,
        "alg": "Ed25519",
        "public_key_pem": signer.public_key_pem,
        "ephemeral": signer.ephemeral,
        "customer_held": registry.has_tenant_key(p.tenant_id),
        "source": getattr(signer, "source", "pem"),
    }
