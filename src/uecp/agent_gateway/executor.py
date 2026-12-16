"""Where an allowed write actually goes.

Real ERP/CRM write-back connectors arrive with the connector SDK (Phase 3/4).
Until then ``SandboxExecutor`` stands in for the target system: it records each
write, honours idempotency keys the way a real system should (a retried call
returns the first result instead of writing twice), and can append to a JSONL
file so a demo leaves a trail you can inspect.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from uecp.ids import prefixed


class Executor(Protocol):
    def execute(self, tool: str, arguments: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        """Perform the write in the target system and return its receipt."""
        ...


class SandboxExecutor:
    def __init__(self, log_path: Path | None = None) -> None:
        self._log_path = log_path
        self._by_key: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.writes: list[dict[str, Any]] = []

    def execute(self, tool: str, arguments: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        with self._lock:
            if idempotency_key in self._by_key:
                return {**self._by_key[idempotency_key], "deduplicated": True}
            receipt = {
                "system": "sandbox",
                "tool": tool,
                "native_id": prefixed("doc"),
                "idempotency_key": idempotency_key,
                "written_at": datetime.now(UTC).isoformat(),
                "deduplicated": False,
            }
            self._by_key[idempotency_key] = receipt
            self.writes.append({**receipt, "arguments": arguments})
            if self._log_path is not None:
                with self._log_path.open("a") as f:
                    f.write(json.dumps({**receipt, "arguments": arguments}, default=str) + "\n")
            return receipt
