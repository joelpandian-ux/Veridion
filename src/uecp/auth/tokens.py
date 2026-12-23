"""UECP-issued access tokens (JWT).

Used for OAuth2 client-credentials tokens (agents and systems) and the local
dev login. Tokens from a customer's identity provider are verified by
``uecp.auth.oidc`` instead.

``KeyTokenIssuer`` signs with an Ed25519 private key and is what production
uses: other systems can check tokens with the public keys from
``/.well-known/jwks.json``, and keys rotate without downtime. ``TokenIssuer``
signs with one shared HS256 secret and is for development and tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from uecp.auth.principal import Principal

ISSUER = "urn:uecp:edge"
AUDIENCE = "urn:uecp:api"


class AuthError(Exception):
    pass


class TokenIssuer:
    algorithm = "HS256"

    def __init__(self, secret: str, ttl_s: int = 3600) -> None:
        if len(secret.encode()) < 32:
            raise ValueError("auth secret must be at least 32 bytes")
        self._secret = secret
        self.ttl_s = ttl_s

    def _signing_key(self) -> tuple[Any, str | None]:
        return self._secret, None

    def _verifying_key(self, kid: str | None) -> Any:
        return self._secret

    def jwks(self) -> dict[str, Any]:
        """Public keys for checking our tokens; none for a shared secret."""
        return {"keys": []}

    def issue(self, p: Principal, ttl_s: int | None = None) -> str:
        now = time.time()
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": p.subject,
            "iat": now,  # with fractions, so a revocation can tell tokens apart within a second
            "exp": int(now) + (ttl_s or self.ttl_s),
            "tenant_id": p.tenant_id,
            "roles": sorted(p.roles),
            "kind": p.kind,
        }
        if p.email:
            claims["email"] = p.email
        key, kid = self._signing_key()
        headers = {"kid": kid} if kid else None
        return jwt.encode(claims, key, algorithm=self.algorithm, headers=headers)

    def verify(self, token: str) -> Principal:
        return self.verify_with_time(token)[0]

    def verify_with_time(self, token: str) -> tuple[Principal, float]:
        """The caller, and when the token was issued."""
        try:
            kid = jwt.get_unverified_header(token).get("kid")
            c = jwt.decode(
                token,
                self._verifying_key(kid),
                algorithms=[self.algorithm],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(str(exc)) from exc
        p = Principal(
            subject=c["sub"],
            tenant_id=c["tenant_id"],
            roles=frozenset(c.get("roles", [])),
            kind=c.get("kind", "user"),
            email=c.get("email"),
        )
        return p, float(c["iat"])


def _jwk(key: Ed25519PublicKey) -> dict[str, str]:
    raw = key.public_bytes_raw()
    x = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    # RFC 7638 thumbprint: the same key always gets the same id.
    canonical = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).digest()
    kid = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid, "use": "sig", "alg": "EdDSA"}


class KeyTokenIssuer(TokenIssuer):
    """Signs with the first PEM key; tokens signed by any listed key verify.

    To rotate: put a new private key first and keep the old one (or only its
    public key) after it until the old tokens have expired, then remove it.
    """

    algorithm = "EdDSA"

    def __init__(self, pems: str, ttl_s: int = 3600) -> None:
        self.ttl_s = ttl_s
        blocks = list(re.finditer(r"-----BEGIN ([A-Z ]+)-----.+?-----END \1-----", pems, re.S))
        if not blocks:
            raise ValueError("UECP_TOKEN_SIGNING_KEYS must hold PEM keys")
        self._public: dict[str, Ed25519PublicKey] = {}
        self._jwks: list[dict[str, str]] = []
        for n, block in enumerate(blocks):
            pem, private = block[0].encode(), None
            public: Any
            if block[1] == "PUBLIC KEY":
                public = serialization.load_pem_public_key(pem)
            else:
                private = serialization.load_pem_private_key(pem, password=None)
                public = private.public_key()
            if not isinstance(public, Ed25519PublicKey):
                raise ValueError("UECP_TOKEN_SIGNING_KEYS must hold Ed25519 keys")
            jwk = _jwk(public)
            if n == 0:
                if not isinstance(private, Ed25519PrivateKey):
                    raise ValueError("the first key in UECP_TOKEN_SIGNING_KEYS must be private")
                self._private, self._kid = private, jwk["kid"]
            self._public[jwk["kid"]] = public
            self._jwks.append(jwk)

    def _signing_key(self) -> tuple[Any, str | None]:
        return self._private, self._kid

    def _verifying_key(self, kid: str | None) -> Any:
        key = self._public.get(kid or "")
        if key is None:
            raise jwt.InvalidTokenError("unknown signing key")
        return key

    def jwks(self) -> dict[str, Any]:
        return {"keys": self._jwks}
