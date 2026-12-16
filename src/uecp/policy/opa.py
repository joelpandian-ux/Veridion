"""Thin client for an OPA server running as a local sidecar."""

from __future__ import annotations

from typing import Any

import httpx


class OpaError(RuntimeError):
    pass


class OpaClient:
    def __init__(self, base_url: str, timeout_s: float = 0.15) -> None:
        # Timeout is deliberately tight: the whole firewall budget is 250 ms p95.
        self._client = httpx.Client(base_url=base_url, timeout=timeout_s)

    def evaluate(self, package_path: str, input_doc: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = self._client.post(f"/v1/data/{package_path}", json={"input": input_doc})
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise OpaError(f"OPA evaluation failed: {exc}") from exc
        body = resp.json()
        if "result" not in body:
            raise OpaError(f"OPA returned no result for {package_path}")
        result: dict[str, Any] = body["result"]
        return result

    def healthy(self) -> bool:
        try:
            return self._client.get("/health").status_code == 200
        except httpx.HTTPError:
            return False

    def close(self) -> None:
        self._client.close()
