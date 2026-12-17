"""Phase 5: mutual TLS 1.3 on the control channel, and KMS-backed tokenization keys."""

from __future__ import annotations

import base64
import os
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TEST_SECRET, _free_port

from uecp.connectors.keys import KeyError_, Keyring, keyring_from_env, unwrapper_for
from uecp.connectors.tokenize import Tokenizer
from uecp.edge.tls import client_ssl_context

ROOT = Path(__file__).resolve().parents[1]


def _get(url: str, ctx: ssl.SSLContext, timeout: float = 5) -> httpx.Response:
    # trust_env=False: never route the loopback handshake through an HTTPS proxy.
    with httpx.Client(verify=ctx, trust_env=False, timeout=timeout) as c:
        return c.get(url)


# --------------------------------------------------------------------- mTLS
@pytest.fixture(scope="module")
def mtls_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, Path]]:
    certs = tmp_path_factory.mktemp("certs")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_dev_certs.py"), str(certs)], check=True
    )
    port = _free_port()
    env = {
        **os.environ,
        "UECP_TLS_CERT": str(certs / "server.pem"),
        "UECP_TLS_KEY": str(certs / "server-key.pem"),
        "UECP_TLS_CA": str(certs / "ca.pem"),
        "UECP_TLS_REQUIRE_CLIENT_CERT": "true",
        "UECP_AUTH_SECRET": TEST_SECRET,
        "UECP_DATABASE_URL": "",
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "uecp.serve", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"https://127.0.0.1:{port}"
    ok = client_ssl_context(
        str(certs / "ca.pem"), str(certs / "edge.pem"), str(certs / "edge-key.pem")
    )
    try:
        for _ in range(150):
            try:
                if _get(f"{url}/healthz", ok, 0.3).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("uecp-serve did not start")
        yield url, certs
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_mtls_accepts_edge_certificate(mtls_server: tuple[str, Path]) -> None:
    url, certs = mtls_server
    ctx = client_ssl_context(
        str(certs / "ca.pem"), str(certs / "edge.pem"), str(certs / "edge-key.pem")
    )
    assert _get(f"{url}/healthz", ctx).status_code == 200


def test_mtls_refuses_missing_client_cert(mtls_server: tuple[str, Path]) -> None:
    url, certs = mtls_server
    with pytest.raises((httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError)):
        _get(f"{url}/healthz", client_ssl_context(str(certs / "ca.pem")))


def test_mtls_refuses_tls12(mtls_server: tuple[str, Path]) -> None:
    url, certs = mtls_server
    ctx = ssl.create_default_context(cafile=str(certs / "ca.pem"))
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(certs / "edge.pem"), str(certs / "edge-key.pem"))
    with pytest.raises(httpx.ConnectError):
        _get(f"{url}/healthz", ctx)


def test_mtls_refuses_cert_from_another_ca(mtls_server: tuple[str, Path], tmp_path: Path) -> None:
    url, certs = mtls_server
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_dev_certs.py"), str(tmp_path)], check=True
    )
    ctx = client_ssl_context(
        str(certs / "ca.pem"), str(tmp_path / "edge.pem"), str(tmp_path / "edge-key.pem")
    )
    with pytest.raises((httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError)):
        _get(f"{url}/healthz", ctx)


# ------------------------------------------------------------- tokenization
def test_rotation_keeps_old_tokens_matchable() -> None:
    old = Tokenizer(keyring=Keyring([("v1", b"k1" * 16)]))
    rotated = Tokenizer(keyring=Keyring([("v1", b"k1" * 16), ("v2", b"k2" * 16)]))
    t_old = old.token("tnt", "tax_id", "DE811234567")
    t_new = rotated.token("tnt", "tax_id", "DE811234567")
    assert t_old.startswith("tok_v1_") and t_new.startswith("tok_v2_") and t_old != t_new
    assert rotated.candidates("tnt", "tax_id", "DE811234567") == [t_old, t_new]
    # Tenant and field are bound into the token.
    assert rotated.token("other", "tax_id", "DE811234567") != t_new
    assert rotated.token("tnt", "email", "DE811234567") != t_new


def test_keyring_from_env_local_and_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    for n in (
        "UECP_TOKENIZATION_KMS_URI",
        "UECP_TOKENIZATION_WRAPPED_KEYS",
        "UECP_TOKENIZATION_KEYS",
        "UECP_TOKENIZATION_KEY",
    ):
        monkeypatch.delenv(n, raising=False)
    assert keyring_from_env().source == "local-dev"
    monkeypatch.setenv("UECP_TOKENIZATION_KEY", "legacy-key-0123456789")
    kr = keyring_from_env()
    assert kr.versions == ["v0"] and kr.key() == b"legacy-key-0123456789"
    k1, k2 = base64.b64encode(b"a" * 32).decode(), base64.b64encode(b"b" * 32).decode()
    monkeypatch.setenv("UECP_TOKENIZATION_KEYS", f"v1:{k1},v2:{k2}")
    kr = keyring_from_env()
    assert kr.versions == ["v1", "v2"] and kr.current_version == "v2" and kr.key("v1") == b"a" * 32


def test_aws_kms_unwrap_uses_customer_key(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    class FakeKms:
        def decrypt(self, **kw: Any) -> dict[str, Any]:
            calls.append(kw)
            return {"Plaintext": kw["CiphertextBlob"][::-1]}

    arn = "arn:aws:kms:eu-central-1:111122223333:key/abcd"
    monkeypatch.setenv("UECP_TOKENIZATION_KMS_URI", f"aws-kms://{arn}")
    blob = base64.b64encode(b"wrapped-key-bytes").decode()
    monkeypatch.setenv("UECP_TOKENIZATION_WRAPPED_KEYS", f"v7:{blob}")
    kr = keyring_from_env(client=FakeKms())
    assert kr.source == "aws-kms" and kr.current_version == "v7"
    assert kr.key() == b"wrapped-key-bytes"[::-1]
    assert calls[0]["KeyId"] == arn


def test_vault_transit_and_azure_unwrap(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if "vault" in req.url.host and "azure" not in req.url.host:
            return httpx.Response(
                200, json={"data": {"plaintext": base64.b64encode(b"vault-key").decode()}}
            )
        v = base64.urlsafe_b64encode(b"azure-key").decode().rstrip("=")
        return httpx.Response(200, json={"value": v})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setenv("VAULT_TOKEN", "s.test")
    unwrap = unwrapper_for("vault-transit://vault.corp:8200/transit/uecp-tok", http=http)
    assert unwrap(b"vault:v1:abc") == b"vault-key"
    assert seen[-1].url.path == "/v1/transit/decrypt/uecp-tok"
    assert seen[-1].headers["X-Vault-Token"] == "s.test"

    monkeypatch.setenv("AZURE_ACCESS_TOKEN", "az-token")
    unwrap = unwrapper_for("azure-kv://acme-kv/uecp-tok/1", http=http)
    assert unwrap(b"\x01\x02") == b"azure-key"
    assert seen[-1].url.host == "acme-kv.vault.azure.net"
    assert seen[-1].url.path == "/keys/uecp-tok/1/unwrapkey"

    with pytest.raises(KeyError_):
        unwrapper_for("gcp-kms://nope")
