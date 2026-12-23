from __future__ import annotations

import base64
import copy
import json
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from conftest import TEST_SECRET, bearer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.auth import AuthError, Principal, TokenIssuer
from uecp.auth.oidc import JwksCache, OidcIssuer, OidcVerifier
from uecp.auth.tokens import KeyTokenIssuer
from uecp.config import Settings

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"


def make_client(opa_url: str, **kw: Any) -> TestClient:
    settings = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        **kw,
    )
    return TestClient(create_app(settings, vault=InMemoryAuditVault()))


@pytest.fixture
def client(opa_url: str) -> TestClient:
    return make_client(opa_url)


AGENT = bearer(["agent"], email=None)


# ------------------------------------------------------------ authentication
def test_missing_and_bad_tokens(client: TestClient, spec_quote: dict[str, Any]) -> None:
    r = client.post("/v1/firewall/evaluate", json=spec_quote)
    assert r.status_code == 401 and "Bearer" in r.headers["www-authenticate"]
    bad = {"Authorization": "Bearer not.a.jwt"}
    assert client.post("/v1/firewall/evaluate", json=spec_quote, headers=bad).status_code == 401
    forged = TokenIssuer("another-secret-that-is-at-least-32-bytes").issue(
        Principal("x", TENANT, frozenset({"agent"}))
    )
    r = client.post(
        "/v1/firewall/evaluate", json=spec_quote, headers={"Authorization": f"Bearer {forged}"}
    )
    assert r.status_code == 401


def test_expired_token(client: TestClient) -> None:
    claims = {
        "iss": "urn:uecp:edge",
        "aud": "urn:uecp:api",
        "sub": "x",
        "iat": int(time.time()) - 7200,
        "exp": int(time.time()) - 3600,
        "tenant_id": TENANT,
        "roles": ["viewer"],
    }
    token = jwt.encode(claims, TEST_SECRET, algorithm="HS256")
    r = client.get("/v1/evaluations", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_me(client: TestClient) -> None:
    body = client.get("/v1/me", headers=bearer(["approver"], "vp@example.com")).json()
    assert body["tenant_id"] == TENANT
    assert body["roles"] == ["approver"]
    assert body["permissions"] == ["decide", "read"]


# ------------------------------------------------------------------- roles
def test_role_boundaries(client: TestClient, spec_quote: dict[str, Any]) -> None:
    viewer = bearer(["viewer"])
    assert client.get("/v1/evaluations", headers=viewer).status_code == 200
    assert client.post("/v1/firewall/evaluate", json=spec_quote, headers=viewer).status_code == 403
    assert client.get("/v1/evaluations", headers=AGENT).status_code == 403
    assert client.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).status_code == 200
    policy = client.get("/v1/policies", headers=viewer).json()
    r = client.post("/v1/policies", json={"policy_set": policy}, headers=viewer)
    assert r.status_code == 403
    assert client.get("/v1/clients", headers=bearer(["policy_admin"])).status_code == 403


def test_approver_can_only_decide_tickets_routed_to_them(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    url = f"/v1/approvals/{ticket}/decision"

    stranger = bearer(["approver"], "someone@example.com")
    assert client.post(url, json={"approve": True}, headers=stranger).status_code == 403

    vp = bearer(["approver"], "regional_vp_finance@example.com")
    r = client.post(url, json={"approve": True, "reason": "strategic"}, headers=vp)
    assert r.status_code == 200
    assert r.json()["decided_by"] == "regional_vp_finance@example.com"


def test_approval_admin_can_decide_any(client: TestClient, spec_quote: dict[str, Any]) -> None:
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]
    admin = bearer(["approval_admin"], "controller@example.com")
    r = client.post(f"/v1/approvals/{ticket}/decision", json={"approve": False}, headers=admin)
    assert r.json()["decided_by"] == "controller@example.com"


def test_tenant_comes_from_token(client: TestClient, spec_quote: dict[str, Any]) -> None:
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT)
    other = bearer(["viewer"], tenant="tnt_other")
    assert client.get("/v1/evaluations", headers=other).json() == []
    other_agent = bearer(["agent"], email=None, tenant="tnt_other")
    r = client.post("/v1/firewall/evaluate", json=spec_quote, headers=other_agent)
    assert r.status_code == 403


def test_policy_publish_records_identity(client: TestClient) -> None:
    admin = bearer(["policy_admin"], "cfo@example.com")
    current = client.get("/v1/policies", headers=admin).json()
    r = client.post("/v1/policies", json={"policy_set": current, "note": "no-op"}, headers=admin)
    assert r.status_code == 200 and r.json()["published_by"] == "cfo@example.com"
    r = client.post("/v1/policies/versions/2/activate", headers=admin)
    assert r.status_code == 200 and r.json()["active"] is True


# ------------------------------------------------------- client credentials
def test_client_credentials_flow(client: TestClient, spec_quote: dict[str, Any]) -> None:
    admin = bearer(["admin"], "it@example.com")
    r = client.post(
        "/v1/clients", json={"name": "Salesforce quote agent", "roles": ["agent"]}, headers=admin
    )
    assert r.status_code == 200
    cid, secret = r.json()["client_id"], r.json()["client_secret"]
    assert cid.startswith("cli_") and secret.startswith("uecs_")
    assert "client_secret" not in client.get("/v1/clients", headers=admin).json()[0]

    form = {"grant_type": "client_credentials", "client_id": cid, "client_secret": secret}
    tok = client.post("/oauth/token", data=form).json()
    assert tok["token_type"] == "Bearer" and tok["expires_in"] == 3600
    h = {"Authorization": f"Bearer {tok['access_token']}"}
    assert client.post("/v1/firewall/evaluate", json=spec_quote, headers=h).status_code == 200
    assert client.get("/v1/me", headers=h).json()["kind"] == "client"

    basic = base64.b64encode(f"{cid}:{secret}".encode()).decode()
    r = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": f"Basic {basic}"},
    )
    assert r.status_code == 200

    assert client.post("/oauth/token", data={**form, "client_secret": "nope"}).status_code == 401
    assert client.post("/oauth/token", data={**form, "grant_type": "password"}).status_code == 400

    client.post(f"/v1/clients/{cid}/disable", headers=admin)
    assert client.post("/oauth/token", data=form).status_code == 401


def test_client_roles_validated(client: TestClient) -> None:
    admin = bearer(["admin"])
    r = client.post("/v1/clients", json={"name": "x", "roles": ["god"]}, headers=admin)
    assert r.status_code == 422


# ---------------------------------------------------------------- dev login
def test_dev_login_off_by_default(client: TestClient) -> None:
    body = {"email": "a@example.com", "tenant_id": TENANT, "roles": ["admin"]}
    assert client.post("/v1/dev/login", json=body).status_code == 404


def test_dev_login_when_enabled(opa_url: str) -> None:
    c = make_client(opa_url, dev_login=True)
    body = {"email": "a@example.com", "tenant_id": TENANT, "roles": ["viewer"]}
    tok = c.post("/v1/dev/login", json=body).json()["access_token"]
    me = c.get("/v1/me", headers={"Authorization": f"Bearer {tok}"}).json()
    assert me["email"] == "a@example.com" and me["roles"] == ["viewer"]


# --------------------------------------------------------------------- OIDC
ISS = "https://login.example.com/"


@pytest.fixture(scope="module")
def idp() -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="k1", use="sig", alg="RS256")
    return {"key": key, "jwks": {"keys": [jwk]}}


def idp_token(idp: dict[str, Any], **over: Any) -> str:
    claims = {
        "iss": ISS,
        "aud": "api://uecp",
        "sub": "00u1",
        "email": "vp@example.com",
        "groups": ["uecp-approvers", "everyone"],
        "exp": int(time.time()) + 600,
        **over,
    }
    return jwt.encode(claims, idp["key"], algorithm="RS256", headers={"kid": "k1"})


def verifier(idp: dict[str, Any]) -> OidcVerifier:
    jwks_client = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=idp["jwks"]))
    )
    issuer = OidcIssuer(
        issuer=ISS,
        audience="api://uecp",
        tenant_id=TENANT,
        jwks_uri="https://login.example.com/keys",
        roles_claim="groups",
        role_map={"uecp-approvers": "approver"},
    )
    return OidcVerifier([issuer], JwksCache(jwks_client))


def test_oidc_skips_the_providers_encryption_key(idp: dict[str, Any]) -> None:
    (sig,) = idp["jwks"]["keys"]
    enc = {**sig, "kid": "e1", "use": "enc", "alg": "RSA-OAEP"}  # Keycloak lists one first
    claims = jwt.decode(idp_token(idp), options={"verify_signature": False})
    no_kid = jwt.encode(claims, idp["key"], algorithm="RS256")
    p = verifier({**idp, "jwks": {"keys": [enc, sig]}}).verify(no_kid)
    assert p.roles == frozenset({"approver"})


def test_oidc_maps_groups_to_roles_and_fixes_tenant(idp: dict[str, Any]) -> None:
    p = verifier(idp).verify(idp_token(idp, tenant_id="tnt_someone_else"))
    assert p.tenant_id == TENANT  # from issuer config, never from the token
    assert p.roles == frozenset({"approver"})
    assert p.email == "vp@example.com"


def test_oidc_rejects_wrong_audience_and_alg_confusion(idp: dict[str, Any]) -> None:
    from uecp.auth import AuthError

    v = verifier(idp)
    with pytest.raises(AuthError):
        v.verify(idp_token(idp, aud="api://other"))
    # An HS256 token claiming the IdP issuer must not be accepted.
    forged = jwt.encode(
        {"iss": ISS, "aud": "api://uecp", "sub": "x", "exp": int(time.time()) + 60},
        "whatever-secret-whatever-secret-123",
        algorithm="HS256",
    )
    with pytest.raises(AuthError):
        v.verify(forged)


def test_oidc_token_accepted_by_api(opa_url: str, idp: dict[str, Any]) -> None:
    c = make_client(opa_url)
    c.app.state.auth.oidc = verifier(idp)  # type: ignore[attr-defined]
    h = {"Authorization": f"Bearer {idp_token(idp)}"}
    me = c.get("/v1/me", headers=h).json()
    assert me["roles"] == ["approver"] and me["tenant_id"] == TENANT


# ------------------------------------------------------------ policy preview
def test_preview_shows_changed_decisions_and_conflicts(
    client: TestClient, spec_quote: dict[str, Any]
) -> None:
    client.post("/v1/firewall/evaluate", json=spec_quote, headers=AGENT)
    viewer = bearer(["viewer"])
    draft = copy.deepcopy(client.get("/v1/policies", headers=viewer).json())
    for p in draft["policies"]:
        if p["policy_id"] == "POL-FIN-BRAND-APEX-04":
            p["params"]["min_margin_pct"] = 12
    # A narrower discount rule that is looser than the broad one never applies.
    draft["policies"].append(
        {
            "policy_id": "POL-FIN-DISC-APEX-EXC",
            "type": "max_discount",
            "object": "CommercialQuote",
            "rule_name": "APEX exception",
            "severity": "BLOCK_WITH_OVERRIDE",
            "scope": {"channel": "B2B_DIRECT", "brand_code": "APEX_PRO"},
            "params": {"max_discount_pct": 40},
        }
    )
    r = client.post("/v1/policies/preview", json={"policy_set": draft}, headers=viewer)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["replayed"] == 1 and body["changed"] == 1
    assert body["changes"][0]["before"] == "QUARANTINE_APPROVAL_REQUIRED"
    assert body["changes"][0]["after"] == "ALLOW_COMMIT"
    assert [c["kind"] for c in body["conflicts"]] == ["shadowed_child"]
    assert "POL-FIN-DISC-APEX-EXC" in body["conflicts"][0]["message"]


def test_preview_rejects_invalid_draft(client: TestClient) -> None:
    viewer = bearer(["viewer"])
    draft = copy.deepcopy(client.get("/v1/policies", headers=viewer).json())
    draft["policies"][0]["type"] = "nonsense"
    r = client.post("/v1/policies/preview", json={"policy_set": draft}, headers=viewer)
    assert r.status_code == 422


# ------------------------------------------------- signing keys and revocation
def _pem(key: ed25519.Ed25519PrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def _public_pem(key: ed25519.Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


ALICE = Principal("u1", TENANT, frozenset({"viewer"}), email="a@example.com")


def test_token_keys_rotate_without_downtime() -> None:
    old, new = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    before = KeyTokenIssuer(_pem(old)).issue(ALICE)
    rotated = KeyTokenIssuer(_pem(new) + _public_pem(old))
    assert rotated.verify(before) == ALICE
    after = rotated.issue(ALICE)
    assert rotated.verify(after) == ALICE
    finished = KeyTokenIssuer(_pem(new))
    assert finished.verify(after) == ALICE
    with pytest.raises(AuthError):
        finished.verify(before)


def test_token_keys_must_be_ed25519_and_start_with_a_private_key() -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="first key"):
        KeyTokenIssuer(_public_pem(key))
    with pytest.raises(ValueError, match="PEM"):
        KeyTokenIssuer("a-shared-secret-that-is-long-enough-for-hs256")
    rsa_pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="Ed25519"):
        KeyTokenIssuer(rsa_pem.decode())


def test_with_signing_keys_the_shared_secret_signs_nothing(opa_url: str) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    c = make_client(opa_url, token_signing_keys=_pem(key))
    # make_client also sets auth_secret, as an operator who forgot to remove it would.
    assert c.get("/v1/me", headers=bearer(["admin"])).status_code == 401
    # Signing with the public key as an HMAC secret must not work either.
    (jwk,) = c.get("/.well-known/jwks.json").json()["keys"]
    assert "d" not in jwk
    raw = key.public_key().public_bytes_raw()
    claims = {"iss": "urn:uecp:edge", "aud": "urn:uecp:api", "sub": "x", "tenant_id": TENANT}
    claims |= {"iat": int(time.time()), "exp": int(time.time()) + 60, "roles": ["admin"]}
    forged = jwt.encode(claims, raw, algorithm="HS256", headers={"kid": jwk["kid"]})
    assert c.get("/v1/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    good = KeyTokenIssuer(_pem(key)).issue(ALICE)
    assert c.get("/v1/me", headers={"Authorization": f"Bearer {good}"}).status_code == 200


def _client_token(c: TestClient, created: dict[str, Any]) -> dict[str, str]:
    form = {
        "grant_type": "client_credentials",
        "client_id": created["client_id"],
        "client_secret": created["client_secret"],
    }
    r = c.post("/oauth/token", data=form)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_revoked_and_disabled_clients_lose_their_tokens_at_once(client: TestClient) -> None:
    admin = bearer(["admin"])
    made = client.post("/v1/clients", json={"name": "a", "roles": ["viewer"]}, headers=admin)
    url = f"/v1/clients/{made.json()['client_id']}"
    first = _client_token(client, made.json())
    assert client.get("/v1/me", headers=first).status_code == 200

    other_tenant = bearer(["admin"], tenant="tnt_other")
    assert client.post(f"{url}/revoke-tokens", headers=other_tenant).status_code == 404
    assert client.get("/v1/me", headers=first).status_code == 200

    assert client.post(f"{url}/revoke-tokens", headers=admin).status_code == 200
    assert client.get("/v1/me", headers=first).status_code == 401
    second = _client_token(client, made.json())
    assert client.get("/v1/me", headers=second).status_code == 200

    client.post(f"{url}/disable", headers=admin)
    assert client.get("/v1/me", headers=second).status_code == 401


def test_a_token_for_an_unknown_client_is_refused(client: TestClient) -> None:
    ghost = Principal("cli_gone", TENANT, frozenset({"agent"}), kind="client")
    token = TokenIssuer(TEST_SECRET).issue(ghost)
    r = client.get("/v1/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
