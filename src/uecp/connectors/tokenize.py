"""Deterministic tokenization of sensitive fields (spec privacy_guardrails).

A field listed in ``tokenize_fields`` is replaced before it leaves the
connector by ``tok_`` + a keyed HMAC-SHA256 of the value. The same value
always yields the same token within a tenant, so records still join and
de-duplicate, but the raw value never reaches UECP storage or a model.
Customer-managed KMS keys and format-preserving encryption come with the
edge split (Phase 5); until then the key is UECP_TOKENIZATION_KEY.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os


class Tokenizer:
    def __init__(self, key: bytes | None = None) -> None:
        env = os.environ.get("UECP_TOKENIZATION_KEY")
        self._key = key or (env.encode() if env else b"uecp-dev-tokenization-key")

    def token(self, tenant_id: str, field: str, value: object) -> str:
        msg = f"{tenant_id}\x1f{field}\x1f{value}".encode()
        digest = hmac.new(self._key, msg, hashlib.sha256).digest()[:15]
        return "tok_" + base64.b32encode(digest).decode().lower()
