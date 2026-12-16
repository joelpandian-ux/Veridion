"""Small HTTP client for the UECP edge API, authenticated as an agent API client."""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx


class UecpError(RuntimeError):
    pass


class UecpClient:
    """OAuth2 client-credentials client; refreshes its token a minute before expiry."""

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        http: httpx.Client | None = None,
    ) -> None:
        self._http = http or httpx.Client(base_url=base_url, timeout=10)
        self._client_id = client_id
        self._client_secret = client_secret
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def _bearer(self) -> str:
        with self._lock:
            if self._token is None or time.time() > self._expires_at - 60:
                r = self._http.post(
                    "/oauth/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                    },
                )
                if r.status_code != 200:
                    raise UecpError(f"UECP token request failed ({r.status_code}): {r.text}")
                body = r.json()
                self._token = str(body["access_token"])
                self._expires_at = time.time() + float(body.get("expires_in", 900))
            return self._token

    def _call(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        r = self._http.request(
            method, path, headers={"Authorization": f"Bearer {self._bearer()}"}, **kw
        )
        if r.status_code >= 400:
            raise UecpError(f"UECP {method} {path} failed ({r.status_code}): {r.text}")
        data: dict[str, Any] = r.json()
        return data

    def intercept(
        self,
        target_tool: str,
        tool_arguments: dict[str, Any],
        *,
        session_id: str,
        agent_identity: str,
        execution_mode: str,
    ) -> dict[str, Any]:
        return self._call(
            "POST",
            "/v1/mcp/tool-intercept",
            json={
                "mcp_session_id": session_id,
                "agent_identity": agent_identity,
                "target_tool": target_tool,
                "tool_arguments": tool_arguments,
                "execution_mode": execution_mode,
            },
        )

    def ticket(self, ticket_id: str) -> dict[str, Any]:
        return self._call("GET", f"/v1/mcp/tickets/{ticket_id}")

    def report_execution(self, evaluation_id: str, outcome: dict[str, Any]) -> dict[str, Any]:
        return self._call("POST", f"/v1/mcp/executions/{evaluation_id}", json=outcome)

    def pending_rollbacks(self) -> list[dict[str, Any]]:
        rollbacks: list[dict[str, Any]] = self._call("GET", "/v1/mcp/rollbacks")["rollbacks"]
        return rollbacks

    def report_rollback(self, token: str, outcome: dict[str, Any]) -> dict[str, Any]:
        return self._call("POST", f"/v1/mcp/rollbacks/{token}/result", json=outcome)
