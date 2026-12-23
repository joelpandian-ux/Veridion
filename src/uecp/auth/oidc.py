"""Verify access tokens from a customer's own identity provider (Okta, Entra ID, Google...).

Configure one entry per trusted issuer::

    UECP_OIDC_ISSUERS='[{"issuer": "https://login.example.com/",
                         "audience": "api://uecp",
                         "tenant_id": "tnt_global_mfg_retail_01",
                         "roles_claim": "groups",
                         "role_map": {"uecp-approvers": "approver", "uecp-admins": "admin"}}]'

Each issuer maps to exactly one UECP tenant, so a token from one company's
identity provider can never act on another tenant. Roles come from a claim in
the token, mapped through ``role_map``; unmapped groups grant nothing.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx
import jwt
from pydantic import BaseModel, Field

from uecp.auth.principal import ROLES, Principal
from uecp.auth.tokens import AuthError

ALLOWED_ALGS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


class OidcIssuer(BaseModel):
    issuer: str
    audience: str
    tenant_id: str
    jwks_uri: str | None = None  # discovered from the issuer when omitted
    roles_claim: str = "roles"
    role_map: dict[str, str] = Field(default_factory=dict)
    email_claim: str = "email"


class JwksCache:
    def __init__(self, client: httpx.Client | None = None, ttl_s: int = 3600) -> None:
        self._client = client or httpx.Client(timeout=5)
        self._ttl = ttl_s
        self._keys: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def _jwks_uri(self, iss: OidcIssuer) -> str:
        if iss.jwks_uri:
            return iss.jwks_uri
        conf = self._client.get(iss.issuer.rstrip("/") + "/.well-known/openid-configuration")
        conf.raise_for_status()
        uri: str = conf.json()["jwks_uri"]
        return uri

    def key(self, iss: OidcIssuer, kid: str | None, force: bool = False) -> Any:
        with self._lock:
            cached = self._keys.get(iss.issuer)
            if force or cached is None or time.time() - cached[0] > self._ttl:
                resp = self._client.get(self._jwks_uri(iss))
                resp.raise_for_status()
                cached = (time.time(), resp.json())
                self._keys[iss.issuer] = cached
        for k in cached[1].get("keys", []):
            if k.get("use") == "enc":  # providers publish encryption keys in the same list
                continue
            if kid is None or k.get("kid") == kid:
                return jwt.PyJWK(k).key
        if not force:
            return self.key(iss, kid, force=True)  # key rotation: refetch once
        raise AuthError(f"no signing key {kid!r} for issuer {iss.issuer}")


class OidcVerifier:
    def __init__(self, issuers: list[OidcIssuer], jwks: JwksCache | None = None) -> None:
        self._issuers = {i.issuer: i for i in issuers}
        self._jwks = jwks or JwksCache()

    def handles(self, token: str) -> bool:
        try:
            iss = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError:
            return False
        return iss in self._issuers

    def verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
            iss_name = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError as exc:
            raise AuthError(str(exc)) from exc
        iss = self._issuers.get(iss_name or "")
        if iss is None:
            raise AuthError("untrusted issuer")
        if header.get("alg") not in ALLOWED_ALGS:
            raise AuthError(f"algorithm {header.get('alg')!r} not allowed")
        try:
            claims = jwt.decode(
                token,
                self._jwks.key(iss, header.get("kid")),
                algorithms=ALLOWED_ALGS,
                audience=iss.audience,
                issuer=iss.issuer,
                options={"require": ["exp", "sub", "aud", "iss"]},
            )
        except (jwt.PyJWTError, httpx.HTTPError) as exc:
            raise AuthError(str(exc)) from exc
        raw = claims.get(iss.roles_claim, [])
        groups = [raw] if isinstance(raw, str) else list(raw)
        roles = frozenset(
            iss.role_map[g] for g in groups if g in iss.role_map and iss.role_map[g] in ROLES
        )
        return Principal(
            subject=f"{iss.issuer}#{claims['sub']}",
            tenant_id=iss.tenant_id,
            roles=roles,
            kind="user",
            email=claims.get(iss.email_claim),
        )
