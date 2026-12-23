"""Request authentication for the API."""

from __future__ import annotations

import logging
import secrets
import time
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from uecp.auth import AuthError, Permission, Principal, TokenIssuer
from uecp.auth.clients import ApiClient, ClientRepository
from uecp.auth.oidc import OidcVerifier

log = logging.getLogger(__name__)


CLIENT_CACHE_S = 5.0


class ClientStates:
    """Whether an API client may still use its tokens, cached for a few seconds.

    So disabling a client or revoking its tokens takes effect at once in the
    process that did it and within ``CLIENT_CACHE_S`` in every other one.
    """

    def __init__(self, clients: ClientRepository) -> None:
        self._clients = clients
        self._cache: dict[str, tuple[float, ApiClient | None]] = {}

    def forget(self, client_id: str) -> None:
        self._cache.pop(client_id, None)

    def check(self, client_id: str, issued_at: float) -> None:
        now = time.monotonic()
        cached = self._cache.get(client_id)
        if cached is None or now - cached[0] > CLIENT_CACHE_S:
            cached = (now, self._clients.get(client_id))
            self._cache[client_id] = cached
        client = cached[1]
        if client is None or client.disabled:
            raise AuthError("client is disabled or unknown")
        if issued_at <= client.tokens_valid_after:
            raise AuthError("token has been revoked")


class Authenticator:
    def __init__(
        self, issuer: TokenIssuer, clients: ClientStates, oidc: OidcVerifier | None = None
    ) -> None:
        self.issuer = issuer
        self.clients = clients
        self.oidc = oidc

    @classmethod
    def ephemeral_secret(cls) -> str:
        log.warning(
            "UECP_TOKEN_SIGNING_KEYS is not set: using a random secret. "
            "Tokens stop working on restart."
        )
        return secrets.token_urlsafe(48)

    def authenticate(self, token: str) -> Principal:
        if self.oidc is not None and self.oidc.handles(token):
            return self.oidc.verify(token)
        p, issued_at = self.issuer.verify_with_time(token)
        if p.kind == "client":
            self.clients.check(p.subject, issued_at)
        return p


def _bearer(request: Request) -> str:
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            401, "missing bearer token", headers={"WWW-Authenticate": 'Bearer realm="uecp"'}
        )
    return token


def current_principal(request: Request) -> Principal:
    auth: Authenticator = request.app.state.auth
    request.state.authenticated = False  # read by the rate limiter
    try:
        p = auth.authenticate(_bearer(request))
        request.state.authenticated = True
        return p
    except AuthError as exc:
        raise HTTPException(
            401,
            f"invalid token: {exc}",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]


def require(perm: Permission) -> Callable[[Principal], Principal]:
    def dep(p: CurrentPrincipal) -> Principal:
        if not p.can(perm):
            raise HTTPException(403, f"missing permission: {perm.value}")
        return p

    return dep


Reader = Annotated[Principal, Depends(require(Permission.READ))]
Agent = Annotated[Principal, Depends(require(Permission.EVALUATE))]
Decider = Annotated[Principal, Depends(require(Permission.DECIDE))]
PolicyWriter = Annotated[Principal, Depends(require(Permission.POLICY_WRITE))]
Rollbacker = Annotated[Principal, Depends(require(Permission.ROLLBACK))]
ClientAdmin = Annotated[Principal, Depends(require(Permission.MANAGE_CLIENTS))]
Reconciler = Annotated[Principal, Depends(require(Permission.RECONCILE))]
Archiver = Annotated[Principal, Depends(require(Permission.ARCHIVE))]
EdgeNode = Annotated[Principal, Depends(require(Permission.EDGE_SYNC))]
