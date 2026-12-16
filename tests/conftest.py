from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def spec_quote() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((ROOT / "fixtures" / "quote_spec_example.json").read_text())
    return data


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    """Start a real OPA server with the repo's Rego, or skip if OPA is not installed."""
    if url := os.environ.get("UECP_TEST_OPA_URL"):
        yield url
        return
    binary = os.environ.get("UECP_OPA_BIN") or shutil.which("opa")
    if not binary:
        pytest.skip("opa binary not found (set UECP_OPA_BIN or put opa on PATH)")
    port = _free_port()
    proc = subprocess.Popen(
        [binary, "run", "--server", "--addr", f"127.0.0.1:{port}", str(ROOT / "policies" / "uecp")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", timeout=0.2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
        else:
            pytest.fail("OPA did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=5)
