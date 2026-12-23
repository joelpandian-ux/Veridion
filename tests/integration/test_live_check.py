"""``uecp-live-check`` against the integration servers, configured as a customer would."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from uecp.livecheck import main

from .conftest import KEYCLOAK, ODOO, S3, wait_for
from .test_odoo import orders  # noqa: F401 - fixture: waits for Odoo and adds orders
from .test_vault import HOST, _key


def test_reports_each_configured_integration(
    s3: Any,
    vault: httpx.Client,
    orders: list[int],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wait_for(lambda: httpx.get(f"{KEYCLOAK}/realms/uecp").status_code == 200, "Keycloak")
    bucket = f"uecp-{uuid.uuid4().hex[:10]}"
    s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    issuer = {
        "issuer": f"{KEYCLOAK}/realms/uecp",
        "audience": "api://uecp",
        "tenant_id": "tnt_global_mfg_retail_01",
    }
    env = {
        "AWS_ENDPOINT_URL_S3": S3.replace("localhost", "127.0.0.1"),
        "AWS_ACCESS_KEY_ID": "integration",
        "AWS_SECRET_ACCESS_KEY": "integration-secret",
        "AWS_DEFAULT_REGION": "us-east-1",
        "UECP_ARCHIVE_URI": f"s3://{bucket}/audit",
        "UECP_LIVE_ODOO_URL": ODOO,
        "UECP_LIVE_ODOO_DB": "uecp",
        "UECP_LIVE_ODOO_USER": "admin",
        "UECP_LIVE_ODOO_PASSWORD": "admin",
        "UECP_OIDC_ISSUERS": json.dumps([issuer]),
        "UECP_TENANT_SIGNING_KEYS": json.dumps(
            {"tnt_a": f"vault-transit://{HOST}/transit/{_key(vault, 'ed25519')}"}
        ),
        "VAULT_TOKEN": "root",
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    out = tmp_path / "report.json"

    code = main(
        ["--only", "odoo,oidc,signing-keys,archive,stripe", "--archive-probe"]
        + ["--json-out", str(out)]
    )

    results = {r["name"]: r for r in json.loads(out.read_text())["results"]}
    assert {n: r["status"] for n, r in results.items()} == {
        "odoo": "pass",
        "oidc": "pass",
        "signing-keys": "pass",
        "archive": "pass",
        "stripe": "skipped",
    }, results
    assert "COMPLIANCE" in results["archive"]["detail"]
    assert code == 0
