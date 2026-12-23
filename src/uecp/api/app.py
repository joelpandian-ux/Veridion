"""Edge-node HTTP API (CDM v1.2 contracts, section 2).

Every call except ``/healthz``, ``/oauth/token``, ``/.well-known/jwks.json`` and
the Slack-signed webhook needs a bearer token. The token fixes the caller's tenant and roles; see
``uecp.auth`` and ADR 004.
"""

from __future__ import annotations

import base64
import logging
from dataclasses import asdict
from typing import Annotated, Any
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from starlette.middleware.base import BaseHTTPMiddleware

from uecp import __version__
from uecp.api.archive_routes import build_archiver, start_sealing
from uecp.api.archive_routes import router as archive_router
from uecp.api.auth import (
    Agent,
    Authenticator,
    ClientAdmin,
    ClientStates,
    CurrentPrincipal,
    Decider,
    PolicyWriter,
    Reader,
    Rollbacker,
)
from uecp.api.compiler_routes import router as compiler_router
from uecp.api.discovery_routes import router as discovery_router
from uecp.api.edge_routes import router as edge_router
from uecp.api.industry_routes import router as industry_router
from uecp.api.ratelimit import RateLimiter
from uecp.api.retail_routes import router as retail_router
from uecp.api.summaries import summarize
from uecp.api.trace_routes import router as trace_router
from uecp.audit import AuditVault, InMemoryAuditVault, merkle_root
from uecp.audit.vault import verify_chain
from uecp.auth import ROLES, Permission, Principal, TokenIssuer
from uecp.auth.clients import ClientRepository, InMemoryClientStore, PostgresClientStore
from uecp.auth.oidc import OidcIssuer, OidcVerifier
from uecp.auth.tokens import KeyTokenIssuer
from uecp.cdm import CommercialQuote
from uecp.compiler import (
    ClaudeExtractor,
    DraftRepository,
    Extractor,
    InMemoryDraftStore,
    PolicySigner,
    PostgresDraftStore,
    RecordedExtractor,
)
from uecp.compiler.signing import SignerRegistry, SigningKeyError
from uecp.config import Settings, production_problems
from uecp.discovery.runs import (
    InMemoryRunStore,
    PostgresRunStore,
    RunRepository,
)
from uecp.edge import BundlePolicyStore, EdgeSync, GuardedOpa
from uecp.edge.tls import edge_http_client
from uecp.entities.store import InMemoryResolutionStore, PostgresResolutionStore
from uecp.firewall import (
    ApprovalRepository,
    ApprovalStore,
    FirewallService,
    PostgresApprovalStore,
    TicketNotifier,
)
from uecp.firewall.approvals import ApprovalStatus
from uecp.firewall.mcp import McpGateway, ToolArgumentsError, ToolInterceptRequest
from uecp.firewall.service import preview_policy_change
from uecp.policy import (
    FilePolicyStore,
    OpaClient,
    OpaError,
    PolicyConflictError,
    PolicyRepository,
    PolicySet,
    PostgresPolicyStore,
    ResidencyError,
    ResidencyGuard,
)
from uecp.policy.analysis import find_conflicts
from uecp.reference import ReferenceStore


def _firewall(request: Request) -> FirewallService:
    svc: FirewallService = request.app.state.firewall
    return svc


Firewall = Annotated[FirewallService, Depends(_firewall)]


def _gateway(request: Request) -> McpGateway:
    gw: McpGateway = request.app.state.mcp
    return gw


Gateway = Annotated[McpGateway, Depends(_gateway)]


class ApprovalDecision(BaseModel):
    approve: bool
    reason: str | None = None


class PolicyPublish(BaseModel):
    """A full policy set to publish as the tenant's next active version."""

    note: str | None = None
    policy_set: dict[str, Any]


class PolicyDraft(BaseModel):
    policy_set: dict[str, Any]
    limit: int = 200


class ExecutionReport(BaseModel):
    """What the target system returned after an allowed write (from the MCP gateway)."""

    tool: str
    idempotency_key: str
    receipt: dict[str, Any]


class RollbackResult(BaseModel):
    """Outcome of a compensating write, reported by the agent gateway."""

    success: bool
    receipt: dict[str, Any] | None = None
    error: str | None = None


class NewClient(BaseModel):
    name: str
    roles: list[str]


class DevLogin(BaseModel):
    email: str
    tenant_id: str
    roles: list[str]


log = logging.getLogger(__name__)

EVALUATION_KINDS = ("firewall.evaluation", "mcp.tool_intercept")


def build_stores(
    settings: Settings,
) -> tuple[AuditVault, ApprovalRepository, PolicyRepository, ClientRepository, DraftRepository]:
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
            PostgresClientStore(settings.database_url),
            PostgresDraftStore(settings.database_url),
        )
    return (
        InMemoryAuditVault(),
        ApprovalStore(),
        FilePolicyStore(settings.policy_dir),
        InMemoryClientStore(),
        InMemoryDraftStore(),
    )


def build_run_store(settings: Settings) -> RunRepository:
    if settings.database_url:
        return PostgresRunStore(settings.database_url)
    return InMemoryRunStore()


def build_extractor(settings: Settings) -> Extractor:
    if settings.compiler_recorded_dir:
        return RecordedExtractor(settings.compiler_recorded_dir)
    return ClaudeExtractor(settings.compiler_model)


def build_authenticator(settings: Settings, clients: ClientRepository) -> Authenticator:
    if settings.token_signing_keys:
        # Only these keys count: a shared secret left in the environment signs nothing.
        issuer: TokenIssuer = KeyTokenIssuer(settings.token_signing_keys)
    else:
        issuer = TokenIssuer(settings.auth_secret or Authenticator.ephemeral_secret())
    oidc = None
    if settings.oidc_issuers:
        oidc = OidcVerifier([OidcIssuer.model_validate(i) for i in settings.oidc_issuers])
    return Authenticator(issuer, ClientStates(clients), oidc)


def build_notifier(settings: Settings) -> TicketNotifier | None:
    if settings.slack_bot_token:
        from uecp.integrations.slack import SlackDirectory, SlackNotifier

        return SlackNotifier(
            settings.slack_bot_token,
            directory=SlackDirectory(settings.slack_bot_token, settings.slack_user_map),
        )
    return None


def build_edge(
    settings: Settings, vault: AuditVault, opa: OpaClient, http: Any = None
) -> tuple[EdgeSync, BundlePolicyStore, OpaClient]:
    """An edge node: policies only from verified bundles, synced outbound."""
    missing = [
        n
        for n, v in (
            ("UECP_EDGE_TENANT_ID", settings.edge_tenant_id),
            ("UECP_CONTROL_PLANE_URL", settings.control_plane_url),
            ("UECP_EDGE_CLIENT_ID", settings.edge_client_id),
            ("UECP_EDGE_CLIENT_SECRET", settings.edge_client_secret),
            ("UECP_CONTROL_PLANE_PUBLIC_KEY", settings.control_plane_public_key),
        )
        if not v
    ]
    if missing:
        raise RuntimeError(f"edge role needs {', '.join(missing)}")
    assert settings.edge_tenant_id and settings.control_plane_url
    assert settings.edge_client_id and settings.edge_client_secret
    assert settings.control_plane_public_key
    store = BundlePolicyStore(settings.edge_tenant_id)
    sync = EdgeSync(
        control_url=settings.control_plane_url,
        tenant_id=settings.edge_tenant_id,
        edge_id=settings.edge_id or f"edge-{settings.edge_tenant_id}",
        client_id=settings.edge_client_id,
        client_secret=settings.edge_client_secret,
        public_key_pem=settings.control_plane_public_key,
        cache_dir=settings.edge_cache_dir,
        store=store,
        vault=vault,
        opa_url=settings.opa_url,
        http=http or edge_http_client(settings),
    )
    if not sync.load_cached():
        log.warning("no cached policy bundle yet: writes follow the fail mode until first sync")
    if settings.edge_sync_seconds > 0:
        sync.start(settings.edge_sync_seconds)
    return sync, store, GuardedOpa(opa, store)


def create_app(
    settings: Settings | None = None,
    vault: AuditVault | None = None,
    notifier: TicketNotifier | None = None,
    extractor: Extractor | None = None,
    edge_http: Any = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    if settings.environment == "production" and (problems := production_problems(settings)):
        raise RuntimeError(
            "refusing to start with UECP_ENVIRONMENT=production: " + "; ".join(problems)
        )
    app = FastAPI(title="Veridion UECP edge node", version=__version__)
    # Added first so it runs inside CORS: a 429 still carries CORS headers.
    app.add_middleware(
        BaseHTTPMiddleware,
        dispatch=RateLimiter(
            settings.rate_limit_token_per_min,
            settings.rate_limit_api_per_min,
            settings.database_url,
        ),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
    )
    opa = OpaClient(settings.opa_url)
    default_vault, approvals, policies, clients, drafts = build_stores(settings)
    auth = build_authenticator(settings, clients)
    app.state.auth = auth
    audit = vault or default_vault
    app.state.role = settings.role
    app.state.rego_dir = settings.policy_dir / "uecp"
    edge_sync: EdgeSync | None = None
    if settings.role == "edge":
        edge_sync, policies, opa = build_edge(settings, audit, opa, edge_http)
    app.state.edge_sync = edge_sync
    app.state.settings = settings
    if settings.region:
        policies = ResidencyGuard(policies, settings.region)
    firewall = FirewallService(
        policies, opa, audit, approvals, notifier or build_notifier(settings)
    )
    app.state.firewall = firewall
    app.state.mcp = McpGateway(firewall, ReferenceStore(settings.reference_dir))
    app.state.extractor = extractor or build_extractor(settings)
    app.state.drafts = drafts
    app.state.signer = SignerRegistry(
        PolicySigner(settings.policy_signing_key),
        settings.tenant_signing_keys,
        # A production control plane never signs for a customer with a key it holds.
        require_tenant_keys=settings.role == "control" and settings.environment == "production",
    )
    if app.state.signer.ephemeral:
        log.warning("UECP_POLICY_SIGNING_KEY not set: policy signatures use a throwaway key")
    app.include_router(compiler_router)
    app.state.discovery_runs = build_run_store(settings)
    app.state.connector_host_suffixes = settings.connector_host_suffixes
    app.state.lookup_dir = settings.lookup_dir
    app.state.compiler_model = settings.compiler_model
    app.include_router(discovery_router)
    app.state.resolutions = (
        PostgresResolutionStore(settings.database_url)
        if settings.database_url
        else InMemoryResolutionStore()
    )
    app.include_router(trace_router)
    app.include_router(edge_router)
    app.state.archiver = build_archiver(settings, audit, app.state.signer)
    if app.state.archiver and settings.archive_seconds > 0 and settings.archive_tenants:
        start_sealing(app.state.archiver, settings.archive_tenants, settings.archive_seconds)
    app.include_router(archive_router)
    app.include_router(retail_router)
    app.include_router(industry_router)

    @app.exception_handler(ResidencyError)
    def _residency(request: Request, exc: ResidencyError) -> JSONResponse:
        # 421 Misdirected Request: the caller should use its tenant's regional endpoint.
        return JSONResponse({"detail": str(exc)}, status_code=421)

    @app.exception_handler(SigningKeyError)
    def _no_key(request: Request, exc: SigningKeyError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(PermissionError)
    def _read_only(request: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "opa": opa.healthy()}

    # ------------------------------------------------------------------ auth
    @app.post("/oauth/token")
    async def token(request: Request) -> dict[str, Any]:
        """OAuth2 client-credentials grant (RFC 6749 section 4.4) for agents and systems."""
        form = parse_qs((await request.body()).decode())

        def field(name: str) -> str | None:
            v = form.get(name)
            return v[0] if v else None

        client_id, client_secret = field("client_id"), field("client_secret")
        basic = request.headers.get("Authorization", "")
        if basic.lower().startswith("basic "):
            try:
                client_id, _, client_secret = base64.b64decode(basic[6:]).decode().partition(":")
            except ValueError as exc:
                raise HTTPException(400, {"error": "invalid_request"}) from exc
        if field("grant_type") != "client_credentials":
            raise HTTPException(400, {"error": "unsupported_grant_type"})
        if not client_id or not client_secret:
            raise HTTPException(400, {"error": "invalid_request"})
        client = clients.authenticate(client_id, client_secret)
        if client is None:
            raise HTTPException(401, {"error": "invalid_client"})
        p = Principal(
            subject=client.client_id,
            tenant_id=client.tenant_id,
            roles=frozenset(client.roles),
            kind="client",
        )
        return {
            "access_token": auth.issuer.issue(p),
            "token_type": "Bearer",
            "expires_in": auth.issuer.ttl_s,
        }

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict[str, Any]:
        """Public keys for checking access tokens issued here."""
        return auth.issuer.jwks()

    @app.get("/v1/me")
    def me(p: CurrentPrincipal) -> dict[str, Any]:
        return {
            "subject": p.subject,
            "email": p.email,
            "tenant_id": p.tenant_id,
            "kind": p.kind,
            "roles": sorted(p.roles),
            "permissions": sorted(x.value for x in p.permissions),
        }

    if settings.dev_login:
        log.warning("UECP_DEV_LOGIN is on: anyone can sign in as anyone. Never use in production.")

        @app.post("/v1/dev/login")
        def dev_login(body: DevLogin) -> dict[str, Any]:
            """Local development only: issue a user token without an identity provider."""
            bad = [r for r in body.roles if r not in ROLES]
            if bad:
                raise HTTPException(422, f"unknown roles: {', '.join(bad)}")
            p = Principal(
                subject=f"dev:{body.email}",
                tenant_id=body.tenant_id,
                roles=frozenset(body.roles),
                email=body.email,
            )
            return {"access_token": auth.issuer.issue(p, ttl_s=8 * 3600), "token_type": "Bearer"}

    @app.get("/v1/clients")
    def list_clients(p: ClientAdmin) -> list[dict[str, Any]]:
        return [asdict(c) for c in clients.list(p.tenant_id)]

    @app.post("/v1/clients")
    def create_client(body: NewClient, p: ClientAdmin, svc: Firewall) -> dict[str, Any]:
        try:
            c, secret = clients.create(p.tenant_id, body.name, body.roles, p.display)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        svc.vault.append(p.tenant_id, "client.created", c.client_id, asdict(c))
        return {**asdict(c), "client_secret": secret}

    @app.post("/v1/clients/{client_id}/disable")
    def disable_client(client_id: str, p: ClientAdmin, svc: Firewall) -> dict[str, Any]:
        try:
            c = clients.disable(p.tenant_id, client_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown client") from exc
        svc.vault.append(
            p.tenant_id, "client.disabled", c.client_id, {**asdict(c), "by": p.display}
        )
        auth.clients.forget(client_id)
        return asdict(c)

    @app.post("/v1/clients/{client_id}/revoke-tokens")
    def revoke_client_tokens(client_id: str, p: ClientAdmin, svc: Firewall) -> dict[str, Any]:
        """Refuse every token this client holds now, e.g. after one leaked.

        The client can fetch a new token with its secret. If the secret itself
        leaked, disable the client and create another.
        """
        try:
            c = clients.revoke_tokens(p.tenant_id, client_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown client") from exc
        svc.vault.append(
            p.tenant_id, "client.tokens_revoked", c.client_id, {**asdict(c), "by": p.display}
        )
        auth.clients.forget(client_id)
        return asdict(c)

    # -------------------------------------------------------------- firewall
    @app.post("/v1/firewall/evaluate")
    def evaluate(quote: CommercialQuote, p: Agent, svc: Firewall) -> dict[str, Any]:
        if quote.tenant_id != p.tenant_id:
            raise HTTPException(403, "tenant_id in body does not match the caller's tenant")
        try:
            return svc.evaluate_quote(quote, audit_extra={"caller": p.subject})
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc

    @app.post("/v1/mcp/tool-intercept")
    def tool_intercept(req: ToolInterceptRequest, p: Agent, gw: Gateway) -> dict[str, Any]:
        try:
            return gw.intercept(p.tenant_id, req)
        except ToolArgumentsError as exc:
            raise HTTPException(422, f"invalid tool_arguments: {exc}") from exc
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc

    @app.get("/v1/mcp/tickets/{ticket_id}")
    def mcp_ticket(ticket_id: str, p: Agent, svc: Firewall) -> dict[str, Any]:
        """Status of an approval ticket, for the agent waiting on it."""
        try:
            t = svc.approvals.get(p.tenant_id, ticket_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown approval ticket") from exc
        return {
            "approval_ticket_id": t.approval_ticket_id,
            "evaluation_id": t.evaluation_id,
            "status": t.status.value,
            "decided_by": t.decided_by,
            "decided_at": t.decided_at,
            "reason": t.reason,
        }

    @app.post("/v1/mcp/executions/{evaluation_id}")
    def mcp_execution(
        evaluation_id: str, body: ExecutionReport, p: Agent, svc: Firewall
    ) -> dict[str, Any]:
        """Link an allowed (or approved) write to the target system's receipt."""
        entries = svc.vault.by_ref(p.tenant_id, evaluation_id)
        # Agent writes are recorded as mcp.tool_intercept, or as firewall.evaluation
        # (with an "mcp" section) when the tool goes through the quote firewall.
        intercept = next(
            (
                e
                for e in entries
                if e.kind == "mcp.tool_intercept"
                or (e.kind == "firewall.evaluation" and "mcp" in e.payload)
            ),
            None,
        )
        if intercept is None:
            raise HTTPException(404, "unknown evaluation")
        response = intercept.payload.get("response", intercept.payload)
        expected = response.get("idempotency_key") or intercept.payload.get("mcp", {}).get(
            "idempotency_key"
        )
        if body.idempotency_key != expected:
            raise HTTPException(409, "idempotency_key does not match the evaluation")
        decision = response.get("decision")
        approved = any(
            e.kind == "approval.decision" and e.payload.get("status") == "APPROVED" for e in entries
        )
        if decision not in ("ALLOW_COMMIT", "ALLOW_WITH_REDACTION") and not approved:
            raise HTTPException(409, f"evaluation was {decision} and has not been approved")
        done = next((e for e in entries if e.kind == "write.executed"), None)
        if done is None:
            done = svc.vault.append(
                p.tenant_id,
                "write.executed",
                evaluation_id,
                {**body.model_dump(), "reported_by": p.subject},
            )
        return {
            "evaluation_id": evaluation_id,
            "recorded": True,
            "audit_vault_entry_hash": "0x" + done.entry_hash,
        }

    @app.post("/v1/writes/rollback/{token}")
    def rollback(token: str, p: Rollbacker, svc: Firewall) -> dict[str, Any]:
        """Request the compensating action for a write UECP let through.

        The request is queued (status PLANNED). The MCP agent gateway that holds
        the write-back connection picks it up from ``GET /v1/mcp/rollbacks``,
        runs the compensating tool and reports the outcome, which moves the
        status to ROLLED_BACK or FAILED (see ``GET /v1/writes/rollback/{token}``).
        """
        entries = svc.vault.by_ref(p.tenant_id, token)
        comp = [e for e in entries if e.kind == "write.compensation"]
        if not comp:
            raise HTTPException(404, "unknown rollback token")
        if any(e.kind == "write.rollback_requested" for e in entries):
            raise HTTPException(409, "rollback already requested")
        plan = {**comp[0].payload, "requested_by": p.display}
        entry = svc.vault.append(p.tenant_id, "write.rollback_requested", token, plan)
        return {
            "rollback_compensation_token": token,
            "status": "PLANNED",
            **plan,
            "audit_vault_entry_hash": "0x" + entry.entry_hash,
        }

    def _rollback_state(entries: list[Any]) -> str:
        kinds = {e.kind for e in entries}
        if "write.rolled_back" in kinds:
            return "ROLLED_BACK"
        if "write.rollback_failed" in kinds:
            return "FAILED"
        if "write.rollback_requested" in kinds:
            return "PLANNED"
        return "AVAILABLE"

    @app.get("/v1/writes/rollback/{token}")
    def rollback_status(token: str, p: Reader, svc: Firewall) -> dict[str, Any]:
        entries = svc.vault.by_ref(p.tenant_id, token)
        comp = next((e for e in entries if e.kind == "write.compensation"), None)
        if comp is None:
            raise HTTPException(404, "unknown rollback token")
        done = next(
            (e for e in entries if e.kind in ("write.rolled_back", "write.rollback_failed")), None
        )
        return {
            "rollback_compensation_token": token,
            "status": _rollback_state(entries),
            **comp.payload,
            "result": done.payload if done else None,
        }

    @app.get("/v1/mcp/rollbacks")
    def pending_rollbacks(p: Agent, svc: Firewall, limit: int = 50) -> dict[str, Any]:
        """Rollbacks requested and not yet carried out, oldest first, for the gateway."""
        out = []
        for e in reversed(svc.vault.recent(p.tenant_id, ("write.rollback_requested",), 500)):
            entries = svc.vault.by_ref(p.tenant_id, e.ref_id)
            if _rollback_state(entries) != "PLANNED":
                continue
            out.append(
                {
                    "rollback_compensation_token": e.ref_id,
                    "evaluation_id": e.payload.get("evaluation_id"),
                    "compensation": e.payload.get("compensation"),
                    "requested_by": e.payload.get("requested_by"),
                    "requested_at": e.recorded_at,
                }
            )
            if len(out) >= limit:
                break
        return {"rollbacks": out}

    @app.post("/v1/mcp/rollbacks/{token}/result")
    def rollback_result(
        token: str, body: RollbackResult, p: Agent, svc: Firewall
    ) -> dict[str, Any]:
        entries = svc.vault.by_ref(p.tenant_id, token)
        state = _rollback_state(entries)
        if state == "AVAILABLE":
            raise HTTPException(409, "no rollback was requested for this token")
        if state != "PLANNED":
            raise HTTPException(409, f"rollback already {state.lower().replace('_', ' ')}")
        kind = "write.rolled_back" if body.success else "write.rollback_failed"
        entry = svc.vault.append(
            p.tenant_id, kind, token, {**body.model_dump(), "reported_by": p.subject}
        )
        return {
            "rollback_compensation_token": token,
            "status": "ROLLED_BACK" if body.success else "FAILED",
            "audit_vault_entry_hash": "0x" + entry.entry_hash,
        }

    # ----------------------------------------------------------------- audit
    @app.get("/v1/audit/packets/{evaluation_id}")
    def audit_packet(evaluation_id: str, p: Reader, svc: Firewall) -> dict[str, Any]:
        entries = svc.vault.by_ref(p.tenant_id, evaluation_id)
        if not entries:
            raise HTTPException(404, "unknown evaluation")
        return {
            "evaluation_id": evaluation_id,
            "tenant_id": p.tenant_id,
            "entries": [e.to_dict() for e in entries],
        }

    @app.get("/v1/audit/verify")
    def audit_verify(p: Reader, svc: Firewall) -> dict[str, Any]:
        entries = svc.vault.entries(p.tenant_id)
        broken = verify_chain(entries)
        return {
            "tenant_id": p.tenant_id,
            "entries": len(entries),
            "intact": broken is None,
            "first_broken_seq": broken,
            "merkle_root": "0x" + merkle_root([e.entry_hash for e in entries]),
        }

    @app.get("/v1/evaluations")
    def list_evaluations(p: Reader, svc: Firewall, limit: int = 50) -> list[dict[str, Any]]:
        """Recent firewall and agent tool-call evaluations, newest first."""
        entries = svc.vault.recent(p.tenant_id, EVALUATION_KINDS, max(1, min(limit, 500)))
        return [summarize(e) for e in entries]

    # ------------------------------------------------------------- approvals
    @app.get("/v1/approvals")
    def list_approvals(
        p: Reader, svc: Firewall, status: ApprovalStatus | None = None
    ) -> list[dict[str, Any]]:
        return [asdict(t) for t in svc.approvals.list(p.tenant_id, status)]

    @app.post("/v1/approvals/{ticket_id}/decision")
    def decide(ticket_id: str, body: ApprovalDecision, p: Decider, svc: Firewall) -> dict[str, Any]:
        try:
            current = svc.approvals.get(p.tenant_id, ticket_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown approval ticket") from exc
        # Approvers may only decide tickets routed to them; approval admins may decide any.
        if not p.can(Permission.DECIDE_ANY) and (p.email or "") not in current.routed_to:
            raise HTTPException(403, "this ticket is not routed to you")
        try:
            t = svc.approvals.decide(p.tenant_id, ticket_id, body.approve, p.display, body.reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        record = asdict(t)
        entry = svc.vault.append(
            p.tenant_id, "approval.decision", t.evaluation_id, {**record, "subject": p.subject}
        )
        record["audit_vault_entry_hash"] = "0x" + entry.entry_hash
        return record

    # -------------------------------------------------------------- policies
    @app.get("/v1/policies")
    def active_policies(p: Reader, svc: Firewall) -> dict[str, Any]:
        try:
            ps = svc.policies.load(p.tenant_id)
        except KeyError as exc:
            raise HTTPException(404, f"no policy set for tenant {p.tenant_id}") from exc
        return {
            **ps.model_dump(mode="json"),
            "rego_ref": svc.policies.rego_ref,
            "conflicts": find_conflicts(ps),
        }

    @app.get("/v1/policies/versions")
    def policy_versions(p: Reader, svc: Firewall) -> list[dict[str, Any]]:
        return [v.model_dump() for v in svc.policies.versions(p.tenant_id)]

    def _parse_draft(tenant_id: str, draft: dict[str, Any]) -> PolicySet:
        try:
            body = {k: v for k, v in draft.items() if k not in ("conflicts", "rego_ref")}
            ps = PolicySet.model_validate({**body, "tenant_id": tenant_id, "version": 0})
        except ValidationError as exc:
            raise HTTPException(422, str(exc)) from exc
        return ps

    @app.post("/v1/policies/preview")
    def preview_policies(body: PolicyDraft, p: Reader, svc: Firewall) -> dict[str, Any]:
        """Check a draft before publishing: conflicts, and which recent decisions would change."""
        ps = _parse_draft(p.tenant_id, body.policy_set)
        try:
            impact = preview_policy_change(svc, p.tenant_id, ps, max(1, min(body.limit, 1000)))
        except OpaError as exc:
            raise HTTPException(503, f"policy engine unavailable: {exc}") from exc
        return {"conflicts": find_conflicts(ps), **impact}

    @app.post("/v1/policies")
    def publish_policies(body: PolicyPublish, p: PolicyWriter, svc: Firewall) -> dict[str, Any]:
        draft = {k: v for k, v in body.policy_set.items() if k not in ("conflicts", "rego_ref")}
        try:
            v = svc.policies.publish(p.tenant_id, draft, p.display, body.note)
        except (ValidationError, PolicyConflictError) as exc:
            raise HTTPException(422, str(exc)) from exc
        svc.vault.append(
            p.tenant_id,
            "policy.published",
            f"policyset_v{v.version}",
            {"version": v.model_dump(), "policy_set": draft, "subject": p.subject},
        )
        return v.model_dump()

    @app.post("/v1/policies/versions/{version}/activate")
    def activate_policies(version: int, p: PolicyWriter, svc: Firewall) -> dict[str, Any]:
        try:
            v = svc.policies.activate(p.tenant_id, version)
        except KeyError as exc:
            raise HTTPException(404, "unknown policy version") from exc
        svc.vault.append(
            p.tenant_id,
            "policy.activated",
            f"policyset_v{v.version}",
            {"version": v.model_dump(), "activated_by": p.display, "subject": p.subject},
        )
        return v.model_dump()

    # ----------------------------------------------------------------- slack
    @app.post("/v1/integrations/slack/actions")
    async def slack_actions(request: Request) -> Response:
        """Approve / Reject button clicks from Slack approval cards (Slack-signed, no bearer)."""
        from uecp.integrations.slack import (
            SlackDirectory,
            may_decide,
            parse_action,
            verify_signature,
        )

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
            current = firewall.approvals.get(action.tenant_id, action.ticket_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown approval ticket") from exc

        directory = getattr(firewall.notifier, "directory", None)
        if not isinstance(directory, SlackDirectory):
            directory = SlackDirectory(settings.slack_bot_token, settings.slack_user_map)
        email = directory.email_for(action.slack_user_id) if action.slack_user_id else None
        admins = firewall.policies.load(action.tenant_id).approval_admins
        if not may_decide(email, current, admins):
            firewall.vault.append(
                action.tenant_id,
                "approval.refused",
                current.evaluation_id,
                {
                    "approval_ticket_id": current.approval_ticket_id,
                    "slack_user": action.slack_user,
                    "email": email,
                    "reason": "not a named approver for this ticket",
                },
            )
            who = email or "your Slack account (no email found)"
            named = ", ".join(r for r in current.routed_to if "://" not in r) or "an approval admin"
            firewall.notifier.click_refused(
                action.response_url,
                f"Your click was not recorded: ticket {current.approval_ticket_id} needs "
                f"{named}, and {who} is not on that list.",
            )
            return Response(status_code=200)
        try:
            t = firewall.approvals.decide(
                action.tenant_id,
                action.ticket_id,
                action.approve,
                email or action.slack_user,
                f"via Slack ({action.slack_user})",
            )
        except ValueError:
            t = firewall.approvals.get(action.tenant_id, action.ticket_id)
        else:
            firewall.vault.append(action.tenant_id, "approval.decision", t.evaluation_id, asdict(t))
        firewall.notifier.ticket_decided(t, action.response_url)
        return Response(status_code=200)

    return app
