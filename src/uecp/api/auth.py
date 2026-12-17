"""Request authentication for the API."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from uecp.auth import AuthError, Permission, Principal, TokenIssuer
from uecp.auth.oidc import OidcVerifier

log = logging.getLogger(__name__)


class Authenticator:
    def __init__(self, issuer: TokenIssuer, oidc: OidcVerifier | None = None) -> None:
        self.issuer = issuer
        self.oidc = oidc

    @classmethod
    def ephemeral_secret(cls) -> str:
        log.warning(
            "UECP_AUTH_SECRET is not set: using a random secret. Tokens stop working on restart."
        )
        return secrets.token_urlsafe(48)

    def authenticate(self, token: str) -> Principal:
        if self.oidc is not None and self.oidc.handles(token):
            return self.oidc.verify(token)
        return self.issuer.verify(token)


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
    try:
        return auth.authenticate(_bearer(request))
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
