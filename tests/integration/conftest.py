"""Real servers for the integration tests (see docker-compose.yml here).

Skipped unless UECP_INTEGRATION=1, so the normal test run needs no Docker.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

HERE = Path(__file__).parent
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]

VAULT = "https://localhost:18200"
S3 = "http://localhost:17070"
KEYCLOAK = "http://localhost:18080"
ODOO = "http://localhost:18069"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("UECP_INTEGRATION") == "1":
        return
    skip = pytest.mark.skip(reason="set UECP_INTEGRATION=1 with the integration servers running")
    for item in items:
        if HERE in Path(item.fspath).parents:
            item.add_marker(skip)


def wait_for(check: Callable[[], bool], what: str, timeout_s: float = 240) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    pytest.fail(f"{what} did not become ready in {timeout_s:.0f}s")


@pytest.fixture(scope="session")
def vault_ca(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The dev Vault's own CA, as a customer with a private CA would hand it over."""
    pem = subprocess.run(
        [*COMPOSE, "exec", "-T", "vault", "cat", "/certs/vault-ca.pem"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    path = tmp_path_factory.mktemp("vault") / "ca.pem"
    path.write_text(pem)
    return path


@pytest.fixture
def vault(vault_ca: Path, monkeypatch: pytest.MonkeyPatch) -> httpx.Client:
    """Root client for set-up. The code under test gets no client: it must trust the CA itself."""
    monkeypatch.setenv("SSL_CERT_FILE", str(vault_ca))
    c = httpx.Client(base_url=f"{VAULT}/v1", headers={"X-Vault-Token": "root"}, timeout=10)
    wait_for(lambda: c.get("/sys/health").status_code == 200, "Vault")
    if "transit/" not in c.get("/sys/mounts").json()["data"]:
        c.post("/sys/mounts/transit", json={"type": "transit"}).raise_for_status()
    return c


@pytest.fixture(scope="session")
def s3() -> Any:
    import boto3
    from botocore.config import Config

    client = boto3.client(
        "s3",
        endpoint_url=S3,
        region_name="us-east-1",
        aws_access_key_id="integration",
        aws_secret_access_key="integration-secret",
        config=Config(s3={"addressing_style": "path"}),
    )

    def up() -> bool:
        try:
            client.list_buckets()
        except Exception:
            return False
        return True

    wait_for(up, "S3 server")
    return client
