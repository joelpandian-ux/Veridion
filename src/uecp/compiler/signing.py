"""Ed25519 signatures over published policy bundles (FR-B02, ADR 005).

When a reviewer approves a compiled draft, the control plane signs the
published version's content hash. Edge nodes (Phase 5) verify the signature
before enforcing a bundle, so a policy can only take effect if it went
through review. Set UECP_POLICY_SIGNING_KEY to a PEM (PKCS#8) Ed25519 private
key; without one a throwaway key is generated per process (dev only).

Customer-held keys: each customer owns the key that signs its policies, audit
exports and archive manifests, never Veridion. On a multi-tenant control plane
set UECP_TENANT_SIGNING_KEYS to a JSON object mapping tenant id to either

* ``vault-transit://<host>[:port]/<mount>/<key>`` - the customer's own Vault
  signs (transit ``ed25519`` key); the private key never leaves their Vault.
  The token comes from ``UECP_VAULT_TOKEN_<TENANT>`` (tenant upper-cased,
  non-alphanumerics as ``_``) or ``VAULT_TOKEN``.
* a PEM Ed25519 private key the customer handed over (single-tenant installs).

With UECP_ENVIRONMENT=production a control plane refuses to sign for a tenant
that has no key of its own (see ``SignerRegistry.for_tenant``).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
from collections.abc import Mapping
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


class Signer(Protocol):
    key_id: str
    ephemeral: bool

    @property
    def public_key_pem(self) -> str: ...

    def sign(self, payload: dict[str, Any]) -> dict[str, Any]: ...


class TenantSigners(Protocol):
    """Anything that hands out the signer for a tenant (PolicySigner or SignerRegistry)."""

    @property
    def ephemeral(self) -> bool: ...

    def for_tenant(self, tenant_id: str) -> Signer: ...


class SigningKeyError(RuntimeError):
    """No usable signing key for a tenant."""


def _key_id(public_pem: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_pem).hexdigest()[:16]


class PolicySigner:
    def __init__(self, private_key_pem: str | None = None) -> None:
        if private_key_pem:
            key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("UECP_POLICY_SIGNING_KEY must be an Ed25519 private key")
            self._key = key
            self.ephemeral = False
        else:
            self._key = Ed25519PrivateKey.generate()
            self.ephemeral = True
        pub = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.public_key_pem = pub.decode()
        self.key_id = _key_id(pub)
        self.source = "ephemeral" if self.ephemeral else "pem"

    def for_tenant(self, tenant_id: str) -> PolicySigner:
        """A single signer serves every tenant (standalone installs and tests)."""
        return self

    def sign(self, payload: dict[str, Any]) -> dict[str, Any]:
        sig = self._key.sign(_canonical(payload))
        return {
            "alg": "Ed25519",
            "key_id": self.key_id,
            "signed": payload,
            "signature": base64.b64encode(sig).decode(),
        }


class VaultTransitSigner:
    """Signs with an ``ed25519`` key in the customer's HashiCorp Vault (transit engine)."""

    ephemeral = False
    source = "vault-transit"

    def __init__(self, uri: str, token: str, http: httpx.Client | None = None) -> None:
        u = urlparse(uri)
        mount, _, name = u.path.strip("/").rpartition("/")
        if u.scheme != "vault-transit" or not u.netloc or not name:
            raise SigningKeyError(f"bad Vault transit key URI {uri!r}")
        self.base = f"https://{u.netloc}/v1/{mount or 'transit'}"
        self.name = name
        self.http = http or httpx.Client(timeout=10)
        self.headers = {"X-Vault-Token": token}
        self._pems: dict[int, bytes] = {}
        self._load_keys()

    def _load_keys(self) -> None:
        r = self.http.get(f"{self.base}/keys/{self.name}", headers=self.headers)
        if r.status_code != 200:
            raise SigningKeyError(f"Vault transit key {self.name}: HTTP {r.status_code}")
        data = r.json()["data"]
        if data.get("type") != "ed25519":
            raise SigningKeyError(
                f"Vault transit key {self.name} is {data.get('type')}, not ed25519"
            )
        self._pems = {
            int(version): Ed25519PublicKey.from_public_bytes(
                base64.b64decode(k["public_key"])
            ).public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            for version, k in data["keys"].items()
        }
        self.key_id = _key_id(self._pems[int(data["latest_version"])])

    @property
    def public_key_pem(self) -> str:
        """Every key version Vault still holds, newest first.

        The customer can rotate the key at any time, and audit segments signed
        before that must keep verifying, so ask Vault for the current list. If
        it can't be reached, the versions already known are still valid.
        """
        with contextlib.suppress(httpx.HTTPError, SigningKeyError):
            self._load_keys()
        return "".join(self._pems[v].decode() for v in sorted(self._pems, reverse=True))

    def sign(self, payload: dict[str, Any]) -> dict[str, Any]:
        r = self.http.post(
            f"{self.base}/sign/{self.name}",
            headers=self.headers,
            json={"input": base64.b64encode(_canonical(payload)).decode()},
        )
        if r.status_code != 200:
            raise SigningKeyError(f"Vault transit sign: HTTP {r.status_code}")
        vault_sig: str = r.json()["data"]["signature"]  # vault:v<N>:<base64>
        _, version, signature = vault_sig.split(":", 2)
        n = int(version.removeprefix("v"))
        if n not in self._pems:  # rotated since we last looked
            self._load_keys()
        return {
            "alg": "Ed25519",
            "key_id": _key_id(self._pems[n]),
            "signed": payload,
            "signature": signature,
        }


def tenant_env_suffix(tenant_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", tenant_id).upper()


def signer_from_ref(
    ref: str, tenant_id: str, http: httpx.Client | None = None, env: Mapping[str, str] = os.environ
) -> Signer:
    if ref.startswith("vault-transit://"):
        token = env.get(f"UECP_VAULT_TOKEN_{tenant_env_suffix(tenant_id)}") or env.get(
            "VAULT_TOKEN"
        )
        if not token:
            raise SigningKeyError(f"no Vault token for tenant {tenant_id}")
        return VaultTransitSigner(ref, token, http)
    if "PRIVATE KEY" in ref:
        return PolicySigner(ref)
    raise SigningKeyError(f"tenant {tenant_id}: signing key must be a vault-transit:// URI or PEM")


class SignerRegistry:
    """Picks the signing key for a tenant: the customer's own key, else the default.

    ``require_tenant_keys`` (control plane in production) turns the fallback off,
    so nothing is ever signed for a customer with a key Veridion holds.
    """

    def __init__(
        self,
        default: PolicySigner,
        tenant_refs: Mapping[str, str] | None = None,
        require_tenant_keys: bool = False,
        http: httpx.Client | None = None,
    ) -> None:
        self.default = default
        self.refs = dict(tenant_refs or {})
        self.require_tenant_keys = require_tenant_keys
        self.http = http
        self._cache: dict[str, Signer] = {}

    @property
    def ephemeral(self) -> bool:
        return self.default.ephemeral and not self.refs

    def has_tenant_key(self, tenant_id: str) -> bool:
        return tenant_id in self.refs

    def for_tenant(self, tenant_id: str) -> Signer:
        if tenant_id in self._cache:
            return self._cache[tenant_id]
        ref = self.refs.get(tenant_id)
        if ref is None:
            if self.require_tenant_keys:
                raise SigningKeyError(
                    f"tenant {tenant_id} has no customer-held signing key "
                    "(add it to UECP_TENANT_SIGNING_KEYS)"
                )
            return self.default
        signer = signer_from_ref(ref, tenant_id, self.http)
        self._cache[tenant_id] = signer
        return signer


def split_pems(pems: str) -> list[str]:
    """One or more PEM public keys in one string (key rotation: old and new pinned)."""
    blocks = re.findall(r"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----", pems, re.S)
    return blocks or [pems]


def verify(signature: dict[str, Any], public_key_pem: str) -> bool:
    """True if any of the PEM public keys in ``public_key_pem`` verifies the signature."""
    for pem in split_pems(public_key_pem):
        try:
            key = serialization.load_pem_public_key(pem.encode())
        except ValueError:
            continue
        if not isinstance(key, Ed25519PublicKey):
            continue
        try:
            key.verify(base64.b64decode(signature["signature"]), _canonical(signature["signed"]))
        except (InvalidSignature, KeyError, ValueError):
            continue
        return True
    return False
