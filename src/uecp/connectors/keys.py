"""Tokenization keys from customer-managed key services (BYOK), with rotation.

Tokens are keyed HMACs, so the secret is a 32-byte data key. Customers keep
the master key in their own KMS; UECP only ever holds data keys *wrapped*
(encrypted) by it and asks the KMS to unwrap them at startup. The plaintext
data key lives in edge memory only.

Configure with ``UECP_TOKENIZATION_KMS_URI`` (or a spec's
``privacy_guardrails.kms_key_uri``) and ``UECP_TOKENIZATION_WRAPPED_KEYS``,
a comma list of ``<version>:<base64 ciphertext>``; the last one is current:

* ``aws-kms://arn:aws:kms:<region>:<acct>:key/<id>`` - AWS KMS ``Decrypt``
  (needs ``boto3`` and an instance role allowed ``kms:Decrypt``)
* ``vault-transit://<host>[:port]/<mount>/<key>`` - HashiCorp Vault transit
  ``decrypt`` (token in ``VAULT_TOKEN``)
* ``azure-kv://<vault-name>/<key>[/<version>]`` - Azure Key Vault
  ``unwrapKey`` RSA-OAEP-256 (managed identity, or ``AZURE_ACCESS_TOKEN``)
* ``local://`` - plaintext keys from ``UECP_TOKENIZATION_KEYS`` (dev and tests)

Rotation: add a new version and make it current. New tokens use it; old
tokens stay valid for matching because ``Tokenizer.candidates`` returns the
token under every version still configured.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

Unwrap = Callable[[bytes], bytes]


class KeyError_(RuntimeError):
    pass


class Keyring:
    """Versioned data keys; the last added is current."""

    def __init__(self, keys: list[tuple[str, bytes]], source: str = "local") -> None:
        if not keys:
            raise KeyError_("no tokenization keys configured")
        for v, k in keys:
            if not v.replace("-", "").replace("_", "").isalnum():
                raise KeyError_(f"bad key version {v!r}")
            if len(k) < 16:
                raise KeyError_(f"key {v} is shorter than 16 bytes")
        self._keys = dict(keys)
        self.current_version = keys[-1][0]
        self.source = source

    @property
    def versions(self) -> list[str]:
        return list(self._keys)

    def key(self, version: str | None = None) -> bytes:
        return self._keys[version or self.current_version]


def parse_wrapped(spec: str) -> list[tuple[str, bytes]]:
    out = []
    for part in (p.strip() for p in spec.split(",") if p.strip()):
        version, _, b64 = part.partition(":")
        if not b64:
            raise KeyError_("wrapped keys look like v1:<base64>,v2:<base64>")
        out.append((version, base64.b64decode(b64)))
    return out


def aws_kms_unwrap(arn: str, client: Any = None) -> Unwrap:
    def unwrap(blob: bytes) -> bytes:
        kms = client
        if kms is None:
            import boto3  # type: ignore[import-not-found]  # optional, AWS-hosted edges only

            region = arn.split(":")[3] if arn.count(":") >= 5 else None
            kms = boto3.client("kms", region_name=region)
        r = kms.decrypt(CiphertextBlob=blob, KeyId=arn)
        plaintext: bytes = r["Plaintext"]
        return plaintext

    return unwrap


def vault_transit_unwrap(uri: str, http: httpx.Client | None = None) -> Unwrap:
    u = urlparse(uri)
    mount, _, name = u.path.strip("/").rpartition("/")
    base = f"https://{u.netloc}"

    def unwrap(blob: bytes) -> bytes:
        token = os.environ.get("VAULT_TOKEN")
        if not token:
            raise KeyError_("VAULT_TOKEN is not set")
        c = http or httpx.Client(timeout=10)
        r = c.post(
            f"{base}/v1/{mount or 'transit'}/decrypt/{name}",
            headers={"X-Vault-Token": token},
            json={"ciphertext": blob.decode()},
        )
        r.raise_for_status()
        return base64.b64decode(r.json()["data"]["plaintext"])

    return unwrap


def azure_kv_unwrap(uri: str, http: httpx.Client | None = None) -> Unwrap:
    u = urlparse(uri)
    parts = u.path.strip("/").split("/")
    key = "/".join(parts)
    base = f"https://{u.netloc}.vault.azure.net/keys/{key}"

    def token(c: httpx.Client) -> str:
        if t := os.environ.get("AZURE_ACCESS_TOKEN"):
            return t
        r = c.get(
            "http://169.254.169.254/metadata/identity/oauth2/token",
            params={"api-version": "2018-02-01", "resource": "https://vault.azure.net"},
            headers={"Metadata": "true"},
        )
        r.raise_for_status()
        access: str = r.json()["access_token"]
        return access

    def unwrap(blob: bytes) -> bytes:
        c = http or httpx.Client(timeout=10)
        r = c.post(
            f"{base}/unwrapkey",
            params={"api-version": "7.4"},
            headers={"Authorization": f"Bearer {token(c)}"},
            json={
                "alg": "RSA-OAEP-256",
                "value": base64.urlsafe_b64encode(blob).decode().rstrip("="),
            },
        )
        r.raise_for_status()
        v = r.json()["value"]
        return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))

    return unwrap


def unwrapper_for(uri: str, **kw: Any) -> Unwrap:
    scheme = uri.split("://", 1)[0]
    if scheme == "aws-kms":
        return aws_kms_unwrap(uri.split("://", 1)[1], kw.get("client"))
    if scheme == "vault-transit":
        return vault_transit_unwrap(uri, kw.get("http"))
    if scheme == "azure-kv":
        return azure_kv_unwrap(uri, kw.get("http"))
    raise KeyError_(f"unsupported KMS URI scheme {scheme!r}")


def keyring_from_env(**kw: Any) -> Keyring:
    """Keyring per the environment; falls back to the single legacy/dev key."""
    uri = os.environ.get("UECP_TOKENIZATION_KMS_URI", "")
    if uri and not uri.startswith("local://"):
        wrapped = parse_wrapped(os.environ.get("UECP_TOKENIZATION_WRAPPED_KEYS", ""))
        unwrap = unwrapper_for(uri, **kw)
        return Keyring([(v, unwrap(blob)) for v, blob in wrapped], source=uri.split("://")[0])
    if plain := os.environ.get("UECP_TOKENIZATION_KEYS"):
        return Keyring(parse_wrapped(plain), source="local")
    legacy = os.environ.get("UECP_TOKENIZATION_KEY")
    return Keyring(
        [("v0", legacy.encode() if legacy else b"uecp-dev-tokenization-key")],
        source="local-dev" if not legacy else "local",
    )
