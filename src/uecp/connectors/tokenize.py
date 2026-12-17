"""Deterministic tokenization of sensitive fields (spec privacy_guardrails).

A field listed in ``tokenize_fields`` is replaced before it leaves the edge
by ``tok_<keyversion>_`` + a keyed HMAC-SHA256 of the value. The same value
always yields the same token within a tenant and key version, so records
still join and de-duplicate, but the raw value never reaches UECP storage,
the control plane or a model. Keys come from the customer's KMS (see
``connectors.keys``); rotate by adding a key version.
"""

from __future__ import annotations

import base64
import hashlib
import hmac

from uecp.connectors.keys import Keyring, keyring_from_env


class Tokenizer:
    def __init__(self, key: bytes | None = None, keyring: Keyring | None = None) -> None:
        if keyring is None:
            keyring = Keyring([("v0", key)]) if key else keyring_from_env()
        self.keyring = keyring

    @staticmethod
    def _mac(key: bytes, tenant_id: str, field: str, value: object) -> str:
        msg = f"{tenant_id}\x1f{field}\x1f{value}".encode()
        digest = hmac.new(key, msg, hashlib.sha256).digest()[:15]
        return base64.b32encode(digest).decode().lower()

    def token(self, tenant_id: str, field: str, value: object) -> str:
        v = self.keyring.current_version
        return f"tok_{v}_{self._mac(self.keyring.key(v), tenant_id, field, value)}"

    def candidates(self, tenant_id: str, field: str, value: object) -> list[str]:
        """The value's token under every configured key version (for matching across rotation)."""
        return [
            f"tok_{v}_{self._mac(self.keyring.key(v), tenant_id, field, value)}"
            for v in self.keyring.versions
        ]
