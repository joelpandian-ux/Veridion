"""HashiCorp Vault transit: unwrapping data keys and customer-held signing keys."""

from __future__ import annotations

import base64
import os
import uuid

import httpx
import pytest

from uecp.compiler.signing import SigningKeyError, VaultTransitSigner, verify
from uecp.connectors.keys import keyring_from_env

HOST = "localhost:18200"


def _key(vault: httpx.Client, kind: str) -> str:
    name = f"uecp-{uuid.uuid4().hex[:8]}"
    vault.post(f"/transit/keys/{name}", json={"type": kind}).raise_for_status()
    return name


def _token(vault: httpx.Client, rules: str) -> str:
    """A token limited to ``rules``, as docs/deploy.md tells customers to issue."""
    policy = f"p-{uuid.uuid4().hex[:8]}"
    vault.put(f"/sys/policies/acl/{policy}", json={"policy": rules}).raise_for_status()
    r = vault.post("/auth/token/create", json={"policies": [policy], "ttl": "10m"})
    token: str = r.raise_for_status().json()["auth"]["client_token"]
    return token


def _wrap(vault: httpx.Client, name: str, data_key: bytes) -> str:
    r = vault.post(
        f"/transit/encrypt/{name}", json={"plaintext": base64.b64encode(data_key).decode()}
    )
    ciphertext: str = r.raise_for_status().json()["data"]["ciphertext"]
    return base64.b64encode(ciphertext.encode()).decode()


def test_unwraps_tokenization_keys_across_a_rotation(
    vault: httpx.Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = _key(vault, "aes256-gcm96")
    old, new = os.urandom(32), os.urandom(32)
    wrapped_old = _wrap(vault, name, old)
    vault.post(f"/transit/keys/{name}/rotate").raise_for_status()
    wrapped_new = _wrap(vault, name, new)
    token = _token(vault, f'path "transit/decrypt/{name}" {{ capabilities = ["update"] }}')
    monkeypatch.setenv("VAULT_TOKEN", token)
    monkeypatch.setenv("UECP_TOKENIZATION_KMS_URI", f"vault-transit://{HOST}/transit/{name}")
    monkeypatch.setenv("UECP_TOKENIZATION_WRAPPED_KEYS", f"v1:{wrapped_old},v2:{wrapped_new}")

    ring = keyring_from_env()

    assert (ring.key("v1"), ring.key("v2"), ring.current_version) == (old, new, "v2")


def test_a_revoked_vault_token_stops_unwrapping(
    vault: httpx.Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = _key(vault, "aes256-gcm96")
    token = _token(vault, f'path "transit/decrypt/{name}" {{ capabilities = ["update"] }}')
    monkeypatch.setenv("UECP_TOKENIZATION_KMS_URI", f"vault-transit://{HOST}/transit/{name}")
    monkeypatch.setenv("UECP_TOKENIZATION_WRAPPED_KEYS", f"v1:{_wrap(vault, name, os.urandom(32))}")
    monkeypatch.setenv("VAULT_TOKEN", token)
    keyring_from_env()
    vault.post("/auth/token/revoke", json={"token": token}).raise_for_status()
    with pytest.raises(httpx.HTTPStatusError):
        keyring_from_env()


def _signer(vault: httpx.Client, name: str) -> VaultTransitSigner:
    token = _token(
        vault,
        f'path "transit/sign/{name}" {{ capabilities = ["update"] }}\n'
        f'path "transit/keys/{name}" {{ capabilities = ["read"] }}',
    )
    return VaultTransitSigner(f"vault-transit://{HOST}/transit/{name}", token)


def test_signs_with_a_least_privilege_token(vault: httpx.Client) -> None:
    signer = _signer(vault, _key(vault, "ed25519"))
    sig = signer.sign({"tenant_id": "tnt_x", "version": 3})
    assert verify(sig, signer.public_key_pem)
    sig["signed"]["version"] = 4
    assert not verify(sig, signer.public_key_pem)


def test_signatures_still_match_the_public_key_after_the_customer_rotates(
    vault: httpx.Client,
) -> None:
    name = _key(vault, "ed25519")
    signer = _signer(vault, name)
    before, old_pem = signer.sign({"n": 1}), signer.public_key_pem
    vault.post(f"/transit/keys/{name}/rotate").raise_for_status()
    after = signer.sign({"n": 2})
    assert after["key_id"] == signer.key_id
    assert verify(after, signer.public_key_pem)
    assert verify(before, old_pem)
    # An edge that pins old and new keys accepts both.
    assert all(verify(s, old_pem + signer.public_key_pem) for s in (before, after))


def test_refuses_a_key_of_another_type_and_a_token_without_access(vault: httpx.Client) -> None:
    with pytest.raises(SigningKeyError, match="not ed25519"):
        _signer(vault, _key(vault, "aes256-gcm96"))
    other = _token(vault, 'path "transit/keys/none" { capabilities = ["read"] }')
    with pytest.raises(SigningKeyError, match="403"):
        VaultTransitSigner(f"vault-transit://{HOST}/transit/{_key(vault, 'ed25519')}", other)
