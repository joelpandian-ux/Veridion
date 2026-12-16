"""UECP-issued access tokens (HS256 JWT).

Used for OAuth2 client-credentials tokens (agents and systems) and the local
dev login. Tokens from a customer's identity provider are verified by
``uecp.auth.oidc`` instead.
"""

from __future__ import annotations

import time
from typing import Any

import jwt

from uecp.auth.principal import Principal

ISSUER = "urn:uecp:edge"
AUDIENCE = "urn:uecp:api"


class AuthError(Exception):
    pass


class TokenIssuer:
    def __init__(self, secret: str, ttl_s: int = 3600) -> None:
        if len(secret.encode()) < 32:
            raise ValueError("auth secret must be at least 32 bytes")
        self._secret = secret
        self.ttl_s = ttl_s

    def issue(self, p: Principal, ttl_s: int | None = None) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": p.subject,
            "iat": now,
            "exp": now + (ttl_s or self.ttl_s),
            "tenant_id": p.tenant_id,
            "roles": sorted(p.roles),
            "kind": p.kind,
        }
        if p.email:
            claims["email"] = p.email
        return jwt.encode(claims, self._secret, algorithm="HS256")

    def verify(self, token: str) -> Principal:
        try:
            c = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(str(exc)) from exc
        return Principal(
            subject=c["sub"],
            tenant_id=c["tenant_id"],
            roles=frozenset(c.get("roles", [])),
            kind=c.get("kind", "user"),
            email=c.get("email"),
        )

    @staticmethod
    def is_ours(token: str) -> bool:
        try:
            return jwt.decode(token, options={"verify_signature": False}).get("iss") == ISSUER
        except jwt.PyJWTError:
            return False
