"""Ed25519 signatures over published policy bundles (FR-B02, ADR 005).

When a reviewer approves a compiled draft, the control plane signs the
published version's content hash. Edge nodes (Phase 5) verify the signature
before enforcing a bundle, so a policy can only take effect if it went
through review. Set UECP_POLICY_SIGNING_KEY to a PEM (PKCS#8) Ed25519 private
key; without one a throwaway key is generated per process (dev only).
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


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
        self.key_id = "ed25519:" + hashlib.sha256(pub).hexdigest()[:16]

    def sign(self, payload: dict[str, Any]) -> dict[str, Any]:
        sig = self._key.sign(_canonical(payload))
        return {
            "alg": "Ed25519",
            "key_id": self.key_id,
            "signed": payload,
            "signature": base64.b64encode(sig).decode(),
        }


def verify(signature: dict[str, Any], public_key_pem: str) -> bool:
    key = serialization.load_pem_public_key(public_key_pem.encode())
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(base64.b64decode(signature["signature"]), _canonical(signature["signed"]))
    except (InvalidSignature, KeyError, ValueError):
        return False
    return True
