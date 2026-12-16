"""Edge-node HTTP API (CDM v1.2 contracts, section 2).

Authentication (mTLS + OAuth2 client credentials) is not built yet; for now the
caller names its tenant in the ``X-Tenant-Id`` header and every request is
checked against it.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from uecp import __version__
from uecp.audit import AuditVault, InMemoryAuditVault, merkle_root
from uecp.audit.vault import verify_chain
from uecp.cdm import CommercialQuote
from uecp.config import Settings
from uecp.firewall import ApprovalStore, FirewallService
from uecp.firewall.mcp import McpGateway, ToolArgumentsError, ToolInterceptRequest
from uecp.policy import FilePolicyStore, OpaClient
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


def build_vault(settings: Settings) -> AuditVault:
    if settings.database_url:
        from uecp.audit.postgres import PostgresAuditVault

        vault = PostgresAuditVault(settings.database_url)
        if settings.run_migrations:
            vault.migrate()
        return vault
    return InMemoryAuditVault()


def create_app(settings: Settings | None = None, vault: AuditVault | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="Veridion UECP edge node", version=__version__)
    opa = OpaClient(settings.opa_url)
    approvals = ApprovalStore()
    audit = vault or build_vault(settings)
    firewall = FirewallService(FilePolicyStore(settings.policy_dir), opa, audit, approvals)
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

    @app.get("/v1/approvals")
    def list_approvals(tenant_id: Tenant, svc: Firewall) -> list[dict[str, Any]]:
        return [asdict(t) for t in svc.approvals.list(tenant_id)]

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

    return app
