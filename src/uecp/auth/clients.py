"""API clients for machine callers (OAuth2 client credentials)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, LiteralString, Protocol

from uecp import db
from uecp.auth.principal import ROLES

_ITER = 210_000


def hash_secret(secret: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, _ITER)
    return f"pbkdf2_sha256${_ITER}${salt.hex()}${dk.hex()}"


def check_secret(secret: str, stored: str) -> bool:
    try:
        algo, iters, salt, digest = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), bytes.fromhex(salt), int(iters))
    return hmac.compare_digest(dk.hex(), digest)


@dataclass(frozen=True)
class ApiClient:
    client_id: str
    tenant_id: str
    name: str
    roles: list[str]
    created_at: str
    created_by: str
    disabled: bool = False
    tokens_valid_after: float = 0  # Unix time; tokens issued earlier are refused


class ClientRepository(Protocol):
    def create(
        self, tenant_id: str, name: str, roles: list[str], created_by: str
    ) -> tuple[ApiClient, str]:
        """Return the client and its secret. The secret is shown once and never stored."""
        ...

    def authenticate(self, client_id: str, secret: str) -> ApiClient | None: ...

    def list(self, tenant_id: str) -> list[ApiClient]: ...

    def get(self, client_id: str) -> ApiClient | None:
        """Look a client up by id alone, for checking a token it presents."""
        ...

    def disable(self, tenant_id: str, client_id: str) -> ApiClient: ...

    def revoke_tokens(self, tenant_id: str, client_id: str) -> ApiClient:
        """Refuse every token issued to the client so far. Its secret keeps working."""
        ...


def _validate_roles(roles: list[str]) -> None:
    bad = [r for r in roles if r not in ROLES]
    if bad:
        raise ValueError(f"unknown roles: {', '.join(bad)}")


def _new_ids() -> tuple[str, str]:
    return f"cli_{secrets.token_hex(8)}", f"uecs_{secrets.token_urlsafe(32)}"


def _now() -> str:
    return datetime.now(UTC).isoformat()


class InMemoryClientStore:
    def __init__(self) -> None:
        self._rows: dict[str, tuple[ApiClient, str]] = {}
        self._lock = threading.Lock()

    def create(
        self, tenant_id: str, name: str, roles: list[str], created_by: str
    ) -> tuple[ApiClient, str]:
        _validate_roles(roles)
        cid, secret = _new_ids()
        c = ApiClient(cid, tenant_id, name, sorted(roles), _now(), created_by)
        with self._lock:
            self._rows[cid] = (c, hash_secret(secret))
        return c, secret

    def authenticate(self, client_id: str, secret: str) -> ApiClient | None:
        row = self._rows.get(client_id)
        if row is None or row[0].disabled or not check_secret(secret, row[1]):
            return None
        return row[0]

    def list(self, tenant_id: str) -> list[ApiClient]:
        return [c for c, _ in self._rows.values() if c.tenant_id == tenant_id]

    def get(self, client_id: str) -> ApiClient | None:
        row = self._rows.get(client_id)
        return row[0] if row else None

    def _update(self, tenant_id: str, client_id: str, **changes: Any) -> ApiClient:
        with self._lock:
            row = self._rows.get(client_id)
            if row is None or row[0].tenant_id != tenant_id:
                raise KeyError(client_id)
            c = replace(row[0], **changes)
            self._rows[client_id] = (c, row[1])
            return c

    def disable(self, tenant_id: str, client_id: str) -> ApiClient:
        return self._update(tenant_id, client_id, disabled=True)

    def revoke_tokens(self, tenant_id: str, client_id: str) -> ApiClient:
        return self._update(tenant_id, client_id, tokens_valid_after=time.time())


def _row(r: dict[str, Any]) -> ApiClient:
    return ApiClient(
        client_id=r["client_id"],
        tenant_id=r["tenant_id"],
        name=r["name"],
        roles=list(r["roles"]),
        created_at=r["created_at"],
        created_by=r["created_by"],
        disabled=r["disabled"],
        tokens_valid_after=r["tokens_valid_after"],
    )


class PostgresClientStore:
    """Lookups by client_id happen before we know the tenant, so they go through
    a SECURITY DEFINER function rather than a cross-tenant table read."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def create(
        self, tenant_id: str, name: str, roles: list[str], created_by: str
    ) -> tuple[ApiClient, str]:
        _validate_roles(roles)
        cid, secret = _new_ids()
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            r = conn.execute(
                """INSERT INTO api_clients (client_id, tenant_id, name, roles, secret_hash,
                       created_at, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *""",
                (
                    cid,
                    tenant_id,
                    name,
                    json.dumps(sorted(roles)),
                    hash_secret(secret),
                    _now(),
                    created_by,
                ),
            ).fetchone()
        assert r is not None
        return _row(r), secret

    def _lookup(self, client_id: str) -> dict[str, Any] | None:
        with db.tenant_tx(self.dsn, "") as conn:
            r = conn.execute("SELECT * FROM api_client_lookup(%s)", (client_id,)).fetchone()
        return r if r and r["client_id"] else None

    def get(self, client_id: str) -> ApiClient | None:
        r = self._lookup(client_id)
        return _row(r) if r else None

    def authenticate(self, client_id: str, secret: str) -> ApiClient | None:
        r = self._lookup(client_id)
        if r is None or r["disabled"]:
            return None
        if not check_secret(secret, r["secret_hash"]):
            return None
        return _row(r)

    def list(self, tenant_id: str) -> list[ApiClient]:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            rows = conn.execute(
                "SELECT * FROM api_clients WHERE tenant_id = %s ORDER BY created_at", (tenant_id,)
            ).fetchall()
        return [_row(r) for r in rows]

    def _update(
        self, tenant_id: str, client_id: str, change: LiteralString, *values: Any
    ) -> ApiClient:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            r = conn.execute(
                "UPDATE api_clients SET " + change + " WHERE tenant_id = %s AND client_id = %s "
                "RETURNING *",
                (*values, tenant_id, client_id),
            ).fetchone()
        if r is None:
            raise KeyError(client_id)
        return _row(r)

    def disable(self, tenant_id: str, client_id: str) -> ApiClient:
        return self._update(tenant_id, client_id, "disabled = true")

    def revoke_tokens(self, tenant_id: str, client_id: str) -> ApiClient:
        return self._update(tenant_id, client_id, "tokens_valid_after = %s", time.time())
