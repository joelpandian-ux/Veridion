"""Console sign-in against a real identity provider (Keycloak).

Walks the browser's authorization-code + PKCE flow over HTTP, then calls the
API with the access token.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest

from uecp.auth import AuthError
from uecp.auth.oidc import OidcIssuer, OidcVerifier

from .conftest import KEYCLOAK, wait_for

ISSUER = f"{KEYCLOAK}/realms/uecp"
REDIRECT = "http://localhost:3000/auth/callback"


def _issuer(**kw: Any) -> OidcIssuer:
    base: dict[str, Any] = {
        "issuer": ISSUER,
        "audience": "api://uecp",
        "tenant_id": "tnt_global_mfg_retail_01",
        "roles_claim": "groups",
        "role_map": {"uecp-approvers": "approver"},
    }
    return OidcIssuer(**{**base, **kw})


def _login() -> str:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    with httpx.Client(timeout=20) as browser:
        page = browser.get(
            f"{ISSUER}/protocol/openid-connect/auth",
            params={
                "client_id": "uecp-console",
                "redirect_uri": REDIRECT,
                "response_type": "code",
                "scope": "openid email profile",
                "state": "s",
                "code_challenge": challenge.decode(),
                "code_challenge_method": "S256",
            },
        )
        action = re.search(r'<form[^>]*action="([^"]+)"', page.text)
        assert action, page.text[:500]
        # Keycloak marks its cookies Secure; browsers still send them to http://localhost.
        cookies = "; ".join(f"{c.name}={c.value}" for c in browser.cookies.jar)
        done = browser.post(
            html.unescape(action[1]),
            data={"username": "cfo", "password": "test-only-password"},
            headers={"Cookie": cookies},
        )
        assert done.status_code == 302, done.text[:500]
        code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
        tokens = browser.post(
            f"{ISSUER}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "uecp-console",
                "redirect_uri": REDIRECT,
                "code": code,
                "code_verifier": verifier,
            },
        )
        access: str = tokens.raise_for_status().json()["access_token"]
        return access


@pytest.fixture(scope="module")
def token() -> str:
    wait_for(
        lambda: httpx.get(f"{ISSUER}/.well-known/openid-configuration").status_code == 200,
        "Keycloak",
    )
    return _login()


def test_login_maps_groups_to_roles_and_tenant(token: str) -> None:
    p = OidcVerifier([_issuer()]).verify(token)
    assert p.email == "cfo@example.com"
    assert p.tenant_id == "tnt_global_mfg_retail_01"
    # The unmapped group "finance-everyone" grants nothing.
    assert p.roles == {"approver"}


def test_token_for_another_audience_is_refused(token: str) -> None:
    with pytest.raises(AuthError):
        OidcVerifier([_issuer(audience="api://other")]).verify(token)


def test_key_rotation_at_the_provider_needs_no_restart(token: str) -> None:
    verifier = OidcVerifier([_issuer()])
    verifier.verify(token)
    with httpx.Client(base_url=KEYCLOAK, timeout=20) as kc:
        admin = kc.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": "test-only-admin",
            },
        ).raise_for_status()
        auth = {"Authorization": f"Bearer {admin.json()['access_token']}"}
        realm = kc.get("/admin/realms/uecp", headers=auth).raise_for_status().json()
        kc.post(
            "/admin/realms/uecp/components",
            headers=auth,
            json={
                "name": f"rsa-{secrets.token_hex(3)}",
                "providerId": "rsa-generated",
                "providerType": "org.keycloak.keys.KeyProvider",
                "parentId": realm["id"],
                # The highest priority signs; the clock beats keys from earlier runs.
                "config": {"priority": [str(int(time.time()))]},
            },
        ).raise_for_status()
    fresh = _login()
    kids = [jwt.get_unverified_header(t)["kid"] for t in (token, fresh)]
    assert kids[0] != kids[1]
    assert verifier.verify(fresh).roles == {"approver"}
    assert verifier.verify(token).roles == {"approver"}
