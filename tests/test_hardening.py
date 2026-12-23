"""Gaps from the v0.1.0 docs review: rate limits, customer-held signing keys,
Shopify/Stripe wired into the API."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TEST_SECRET, bearer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.api.ratelimit import TokenBucket
from uecp.audit import InMemoryAuditVault
from uecp.compiler.signing import (
    PolicySigner,
    SignerRegistry,
    SigningKeyError,
    VaultTransitSigner,
    verify,
)
from uecp.config import Settings, production_problems
from uecp.edge.bundle import BundleError, verify_bundle

ROOT = Path(__file__).resolve().parents[1]
T = "tnt_omni_apparel_01"
AGENT = bearer(["agent"], email=None, tenant=T)
ADMIN = bearer(["policy_admin", "viewer"], "admin@example.com", tenant=T)


def _settings(opa_url: str, **kw: Any) -> Settings:
    return Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        **kw,
    )


def _pem() -> str:
    return (
        Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


# ------------------------------------------------------------- rate limits
def test_token_bucket_refills() -> None:
    b = TokenBucket(60, burst=2)
    assert b.take("k", now=0) == 0 and b.take("k", now=0) == 0
    assert b.take("k", now=0) == pytest.approx(1.0)
    assert b.take("other", now=0) == 0  # buckets are per key
    assert b.take("k", now=1.0) == 0  # one token back after a second


def test_oauth_token_is_rate_limited_per_ip(opa_url: str) -> None:
    c = TestClient(create_app(_settings(opa_url, rate_limit_token_per_min=3)))
    form = {"grant_type": "client_credentials", "client_id": "x", "client_secret": "y"}
    codes = [c.post("/oauth/token", data=form).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    r = c.post("/oauth/token", data=form)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    assert c.get("/healthz").status_code == 200  # never limited


def test_api_is_rate_limited_per_token(opa_url: str) -> None:
    c = TestClient(create_app(_settings(opa_url, rate_limit_api_per_min=12)))
    # A token's first call counts against the IP; after that it has its own burst of 12 // 6 = 2.
    me = [c.get("/v1/me", headers=ADMIN).status_code for _ in range(4)]
    assert me == [200, 200, 200, 429]
    assert c.get("/v1/me", headers=AGENT).status_code == 200  # another token, own bucket


@pytest.mark.parametrize("path", ["/v1/me", "/no/such/path", "/.well-known/jwks.json"])
def test_random_tokens_share_the_callers_ip_limit(opa_url: str, path: str) -> None:
    c = TestClient(create_app(_settings(opa_url, rate_limit_api_per_min=12)))
    codes = [
        c.get(path, headers={"Authorization": f"Bearer made-up-{i}"}).status_code for i in range(4)
    ]
    assert codes[2:] == [429, 429]


# ------------------------------------------------- customer-held signing keys
def test_registry_uses_customer_key_and_refuses_fallback_when_required() -> None:
    default = PolicySigner()
    pem = _pem()
    reg = SignerRegistry(default, {"tnt_a": pem})
    a = reg.for_tenant("tnt_a")
    assert a is not default and a.public_key_pem != default.public_key_pem
    assert reg.for_tenant("tnt_b") is default
    strict = SignerRegistry(default, {"tnt_a": pem}, require_tenant_keys=True)
    assert verify(strict.for_tenant("tnt_a").sign({"x": 1}), a.public_key_pem)
    with pytest.raises(SigningKeyError, match="customer-held"):
        strict.for_tenant("tnt_b")


def test_vault_transit_signer_keeps_key_in_customer_vault() -> None:
    key = Ed25519PrivateKey.generate()
    raw_pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        assert req.headers["X-Vault-Token"] == "s.customer"
        if req.method == "GET":
            assert req.url.path == "/v1/transit/keys/uecp-policy"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "type": "ed25519",
                        "latest_version": 1,
                        "keys": {"1": {"public_key": base64.b64encode(raw_pub).decode()}},
                    }
                },
            )
        assert req.url.path == "/v1/transit/sign/uecp-policy"
        sig = key.sign(base64.b64decode(json.loads(req.content)["input"]))
        return httpx.Response(
            200, json={"data": {"signature": "vault:v1:" + base64.b64encode(sig).decode()}}
        )

    http = httpx.Client(transport=httpx.MockTransport(handler))
    s = VaultTransitSigner(
        "vault-transit://vault.customer.example:8200/transit/uecp-policy", "s.customer", http
    )
    assert seen[0].url.host == "vault.customer.example" and seen[0].url.port == 8200
    sig = s.sign({"tenant_id": T, "policy_set_version": 4})
    assert verify(sig, s.public_key_pem)
    assert not verify(
        {**sig, "signed": {"tenant_id": T, "policy_set_version": 5}}, s.public_key_pem
    )


def test_vault_signer_follows_a_key_rotation_in_the_customer_vault() -> None:
    keys = [Ed25519PrivateKey.generate()]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET":
            public = {
                str(i): {"public_key": base64.b64encode(k.public_key().public_bytes_raw()).decode()}
                for i, k in enumerate(keys, 1)
            }
            data = {"type": "ed25519", "latest_version": len(keys), "keys": public}
            return httpx.Response(200, json={"data": data})
        sig = keys[-1].sign(base64.b64decode(json.loads(req.content)["input"]))
        signature = f"vault:v{len(keys)}:{base64.b64encode(sig).decode()}"
        return httpx.Response(200, json={"data": {"signature": signature}})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    s = VaultTransitSigner("vault-transit://vault.example/transit/k", "t", http)
    old_pem, before = s.public_key_pem, s.sign({"n": 1})
    keys.append(Ed25519PrivateKey.generate())
    after = s.sign({"n": 2})
    assert after["key_id"] == s.key_id != before["key_id"]
    assert not verify(after, old_pem)
    # Audit segments sealed before the rotation still verify, also after a restart.
    restarted = VaultTransitSigner("vault-transit://vault.example/transit/k", "t", http)
    assert verify(before, restarted.public_key_pem) and verify(after, restarted.public_key_pem)


def test_verify_accepts_any_pinned_key_for_rotation() -> None:
    old, new = PolicySigner(), PolicySigner()
    pinned = old.public_key_pem + new.public_key_pem
    assert verify(new.sign({"v": 1}), pinned) and verify(old.sign({"v": 1}), pinned)
    assert not verify(PolicySigner().sign({"v": 1}), pinned)


def test_edge_bundle_signed_with_tenant_key(opa_url: str) -> None:
    pem = _pem()
    tenant_pub = PolicySigner(pem).public_key_pem
    app = create_app(_settings(opa_url, tenant_signing_keys={T: pem}), vault=InMemoryAuditVault())
    c = TestClient(app)
    key = c.get("/v1/policies/signing-key", headers=ADMIN).json()
    assert key["customer_held"] and key["public_key_pem"] == tenant_pub
    edge = bearer(["edge"], email=None, tenant=T)
    r = c.get("/v1/edge/bundle", headers=edge)
    if r.status_code == 404:
        pytest.skip("no policy set for this tenant in the fixtures")
    from uecp.edge.bundle import PolicyBundle

    b = PolicyBundle.model_validate(r.json())
    verify_bundle(b, tenant_pub, T)
    with pytest.raises(BundleError):
        verify_bundle(b, PolicySigner().public_key_pem, T)


def test_production_control_plane_needs_customer_keys(opa_url: str) -> None:
    base = dict(
        database_url="postgresql://x@db/uecp",
        cors_origins=("https://console.example.com",),
        environment="production",
        role="control",
    )
    s = Settings(opa_url=opa_url, policy_dir=ROOT / "policies", token_signing_keys="pem", **base)  # type: ignore[arg-type]
    assert any("UECP_TENANT_SIGNING_KEYS" in p for p in production_problems(s))
    ok = Settings(
        opa_url=opa_url,
        policy_dir=ROOT / "policies",
        token_signing_keys="pem",
        tenant_signing_keys={T: _pem()},
        **base,  # type: ignore[arg-type]
    )
    assert production_problems(ok) == []


# ------------------------------------------------- Shopify and Stripe wiring
def _stripe_handler(sample_payout: dict[str, Any]) -> Any:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET" and req.url.host == "api.stripe.com"
        if req.url.path == "/v1/payouts":
            payout = {"id": sample_payout["payout_id"], "currency": "usd", "amount": 38840}
            return httpx.Response(200, json={"data": [payout], "has_more": False})
        data = [
            {
                **t,
                **{k: int(round(float(t[k]) * 100)) for k in ("amount", "fee", "net")},
                "currency": "usd",
                "created": 1764424800 + i,
                "payout": sample_payout["payout_id"],
            }
            for i, t in enumerate(sample_payout["transactions"])
        ]
        return httpx.Response(200, json={"data": data, "has_more": False})

    return handler


def test_settlement_reconcile_pulls_live_from_stripe(opa_url: str) -> None:
    sample = json.loads((ROOT / "fixtures" / "retail" / "settlement_sample.json").read_text())
    app = create_app(_settings(opa_url), vault=InMemoryAuditVault())
    app.state.connector_http = httpx.Client(
        transport=httpx.MockTransport(_stripe_handler(sample["payouts"][0]))
    )
    c = TestClient(app)
    body = {
        "stripe": {"api_key": "rk_test_x", "payout_ids": ["po_1001"]},
        "gl_lines": [x for x in sample["gl_lines"] if x["payout_ref"] == "po_1001"],
        "cutoff": sample["cutoff"],
    }
    r = c.post("/v1/retail/settlements/reconcile", json=body, headers=AGENT)
    assert r.status_code == 200, r.text
    assert r.json()["summary"]["payouts"] == 1
    bad = {**body, "stripe": {"api_key": "sk_live_x", "payout_ids": ["po_1001"]}}
    r = c.post("/v1/retail/settlements/reconcile", json=bad, headers=AGENT)
    assert r.status_code == 422 and "restricted" in r.text


def test_discovery_accepts_shopify_and_stripe_sources(opa_url: str) -> None:
    c = TestClient(create_app(_settings(opa_url), vault=InMemoryAuditVault()))
    shop = {"kind": "shopify", "shop_domain": "acme.myshopify.com", "access_token": "shpat_x"}
    r = c.post(
        "/v1/connectors/suggest-mapping",
        json={"source": shop, "source_object": "Order"},
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    assert "lineItems.sku" in {f["name"] for f in r.json()["fields"]}
    evil = {**shop, "shop_domain": "evil.example.com"}
    r = c.post(
        "/v1/connectors/suggest-mapping",
        json={"source": evil, "source_object": "Order"},
        headers=ADMIN,
    )
    assert r.status_code == 422
    stripe = {"kind": "stripe", "api_key": "rk_test_x"}
    r = c.post(
        "/v1/connectors/suggest-mapping",
        json={"source": stripe, "source_object": "BalanceTransaction"},
        headers=ADMIN,
    )
    assert r.status_code == 200, r.text
    assert "fee" in {f["name"] for f in r.json()["fields"]}
