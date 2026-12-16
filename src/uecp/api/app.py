"""Edge-node HTTP API (CDM v1.2 contracts, section 2).

Authentication (mTLS + OAuth2 client credentials) is not built yet; for now the
caller names its tenant in the ``X-Tenant-Id`` header and every request is
checked against it.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ValidationError

from uecp import __version__
from uecp.api.summaries import summarize
from uecp.audit import AuditVault, InMemoryAuditVault, merkle_root
from uecp.audit.vault import verify_chain
from uecp.cdm import CommercialQuote
from uecp.config import Settings
from uecp.firewall import (
    ApprovalRepository,
    ApprovalStore,
    FirewallService,
    PostgresApprovalStore,
    TicketNotifier,
)
from uecp.firewall.approvals import ApprovalStatus
from uecp.firewall.mcp import McpGateway, ToolArgumentsError, ToolInterceptRequest
from uecp.policy import (
    FilePolicyStore,
    OpaClient,
    PolicyConflictError,
    PolicyRepository,
    PostgresPolicyStore,
)
from uecp.reference import ReferenceStore


def _tenant(x_tenant_id: Annotated[str, Header()]) -> str:
    return x_tenant_id


def _firewall(request: Request) -> FirewallService:
    svc: FirewallService = request.app.state.firewall
    return svc


Tenant = Annotated[str, Depends(_tenant)]
Firewall = Annotated[FirewallService, Depends(_firewall)]


def _gateway(request: Request) -> McpGateway:
    gw: McpGateway = request.app.state.mcp
    return gw


Gateway = Annotated[McpGateway, Depends(_gateway)]


class ApprovalDecision(BaseModel):
    approve: bool
    approver: str
    reason: str | None = None


class PolicyPublish(BaseModel):
    """A full policy set to publish as the tenant's next active version."""

    published_by: str
    note: str | None = None
    policy_set: dict[str, Any]


EVALUATION_KINDS = ("firewall.evaluation", "mcp.tool_intercept")


def build_stores(
    settings: Settings,
) -> tuple[AuditVault, ApprovalRepository, PolicyRepository]:
    """Postgres-backed stores when a database is configured, otherwise in-memory."""
    if settings.database_url:
        from uecp import db
        from uecp.audit.postgres import PostgresAuditVault

        if settings.run_migrations:
            db.migrate(settings.database_url)
        return (
            PostgresAuditVault(settings.database_url),
            PostgresApprovalStore(settings.database_url),
            PostgresPolicyStore(settings.database_url, settings.policy_dir),
        )
    return InMemoryAuditVault(), ApprovalStore(), FilePolicyStore(settings.policy_dir)


def build_notifier(settings: Settings) -> TicketNotifier | None:
    if settings.slack_bot_token:
        from uecp.integrations.slack import SlackNotifier

        return SlackNotifier(settings.slack_bot_token)
    return None


def create_app(
    settings: Settings | None = None,
    vault: AuditVault | None = None,
    notifier: TicketNotifier | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="Veridion UECP edge node", version=__version__)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Tenant-Id"],
    )
    opa = OpaClient(settings.opa_url)
    default_vault, approvals, policies = build_stores(settings)
    audit = vault or default_vault
    firewall = FirewallService(
        policies, opa, audit, approvals, notifier or build_notifier(settings)
    )
    app.state.firewall = firewall
    app.state.mcp = McpGateway(firewall, ReferenceStore(settings.reference_dir))

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "opa": opa.healthy()}

    @app.post("/v1/firewall/evaluate")
    def evaluate(quote: CommercialQuote, tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        if quote.tenant_id != tenant_id:
            raise HTTPException(403, "tenant_id in body does not match X-Tenant-Id")
        try:
            return svc.evaluate_quote(quote)
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {tenant_id}") from exc

    @app.post("/v1/mcp/tool-intercept")
    def tool_intercept(req: ToolInterceptRequest, tenant_id: Tenant, gw: Gateway) -> dict[str, Any]:
        try:
            return gw.intercept(tenant_id, req)
        except ToolArgumentsError as exc:
            raise HTTPException(422, f"invalid tool_arguments: {exc}") from exc
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {tenant_id}") from exc

    @app.post("/v1/writes/rollback/{token}")
    def rollback(token: str, tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        """Record a rollback request for a write UECP let through.

        Executing the compensating call needs write-back connectors (Phase 4);
        until then this returns the compensation plan with status PLANNED.
        """
        entries = svc.vault.by_ref(tenant_id, token)
        comp = [e for e in entries if e.kind == "write.compensation"]
        if not comp:
            raise HTTPException(404, "unknown rollback token")
        if any(e.kind == "write.rollback_requested" for e in entries):
            raise HTTPException(409, "rollback already requested")
        plan = comp[0].payload
        entry = svc.vault.append(tenant_id, "write.rollback_requested", token, plan)
        return {
            "rollback_compensation_token": token,
            "status": "PLANNED",
            **plan,
            "audit_vault_entry_hash": "0x" + entry.entry_hash,
        }

    @app.get("/v1/audit/packets/{evaluation_id}")
    def audit_packet(evaluation_id: str, tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        entries = svc.vault.by_ref(tenant_id, evaluation_id)
        if not entries:
            raise HTTPException(404, "unknown evaluation")
        return {
            "evaluation_id": evaluation_id,
            "tenant_id": tenant_id,
            "entries": [e.to_dict() for e in entries],
        }

    @app.get("/v1/audit/verify")
    def audit_verify(tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        entries = svc.vault.entries(tenant_id)
        broken = verify_chain(entries)
        return {
            "tenant_id": tenant_id,
            "entries": len(entries),
            "intact": broken is None,
            "first_broken_seq": broken,
            "merkle_root": "0x" + merkle_root([e.entry_hash for e in entries]),
        }

    @app.get("/v1/evaluations")
    def list_evaluations(tenant_id: Tenant, svc: Firewall, limit: int = 50) -> list[dict[str, Any]]:
        """Recent firewall and agent tool-call evaluations, newest first."""
        entries = svc.vault.recent(tenant_id, EVALUATION_KINDS, max(1, min(limit, 500)))
        return [summarize(e) for e in entries]

    @app.get("/v1/approvals")
    def list_approvals(
        tenant_id: Tenant, svc: Firewall, status: ApprovalStatus | None = None
    ) -> list[dict[str, Any]]:
        return [asdict(t) for t in svc.approvals.list(tenant_id, status)]

    @app.post("/v1/approvals/{ticket_id}/decision")
    def decide(
        ticket_id: str, body: ApprovalDecision, tenant_id: Tenant, svc: Firewall
    ) -> dict[str, Any]:
        try:
            t = svc.approvals.decide(tenant_id, ticket_id, body.approve, body.approver, body.reason)
        except KeyError as exc:
            raise HTTPException(404, "unknown approval ticket") from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        record = asdict(t)
        entry = svc.vault.append(tenant_id, "approval.decision", t.evaluation_id, record)
        record["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        return record

    @app.get("/v1/policies")
    def active_policies(tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        try:
            ps = svc.policies.load(tenant_id)
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {tenant_id}") from exc
        return {**ps.model_dump(mode="json"), "rego_ref": svc.policies.rego_ref}

    @app.get("/v1/policies/versions")
    def policy_versions(tenant_id: Tenant, svc: Firewall) -> list[dict[str, Any]]:
        return [v.model_dump() for v in svc.policies.versions(tenant_id)]

    @app.post("/v1/policies")
    def publish_policies(body: PolicyPublish, tenant_id: Tenant, svc: Firewall) -> dict[str, Any]:
        try:
            v = svc.policies.publish(tenant_id, body.policy_set, body.published_by, body.note)
        except (ValidationError, PolicyConflictError) as exc:
            raise HTTPException(422, str(exc)) from exc
        svc.vault.append(
            tenant_id,
            "policy.published",
            f"policyset_v{v.version}",
            {"version": v.model_dump(), "policy_set": body.policy_set},
        )
        return v.model_dump()

    @app.post("/v1/policies/versions/{version}/activate")
    def activate_policies(
        version: int, tenant_id: Tenant, svc: Firewall, activated_by: str
    ) -> dict[str, Any]:
        try:
            v = svc.policies.activate(tenant_id, version)
        except KeyError as exc:
            raise HTTPException(404, "unknown policy version") from exc
        svc.vault.append(
            tenant_id,
            "policy.activated",
            f"policyset_v{v.version}",
            {"version": v.model_dump(), "activated_by": activated_by},
        )
        return v.model_dump()

    @app.post("/v1/integrations/slack/actions")
    async def slack_actions(request: Request) -> Response:
        """Approve / Reject button clicks from Slack approval cards."""
        from uecp.integrations.slack import parse_action, verify_signature

        if not settings.slack_signing_secret:
            raise HTTPException(404, "Slack integration is not configured")
        body = await request.body()
        ok = verify_signature(
            settings.slack_signing_secret,
            request.headers.get("X-Slack-Request-Timestamp", ""),
            body,
            request.headers.get("X-Slack-Signature", ""),
        )
        if not ok:
            raise HTTPException(401, "bad Slack signature")
        try:
            action = parse_action(body)
        except (KeyError, ValueError, IndexError) as exc:
            raise HTTPException(400, "unrecognised Slack payload") from exc
        try:
            t = firewall.approvals.decide(
                action.tenant_id, action.ticket_id, action.approve, action.slack_user, "via Slack"
            )
        except KeyError as exc:
            raise HTTPException(404, "unknown approval ticket") from exc
        except ValueError:
            t = firewall.approvals.get(action.tenant_id, action.ticket_id)
        else:
            firewall.vault.append(action.tenant_id, "approval.decision", t.evaluation_id, asdict(t))
        firewall.notifier.ticket_decided(t, action.response_url)
        return Response(status_code=200)

    return app
