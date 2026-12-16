"""CSV / spreadsheet export adapter (batch). Useful before any API access exists."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from typing import Any

from uecp.connectors.base import SourceField


def _kind(values: list[str]) -> str:
    vals = [v for v in values if v not in ("", None)]
    if not vals:
        return "string"
    try:
        [float(v.replace(",", "")) for v in vals]
        return "number"
    except ValueError:
        pass
    if all(len(v) >= 10 and v[4] == "-" and v[7] == "-" for v in vals):
        return "date"
    if all(v.lower() in ("true", "false", "yes", "no", "0", "1") for v in vals):
        return "boolean"
    return "string"


class CsvConnector:
    adapter = "csv_file"

    def __init__(self, text: str) -> None:
        self._rows = list(csv.DictReader(io.StringIO(text)))

    def describe(self, source_object: str = "") -> list[SourceField]:
        if not self._rows:
            return []
        sample = self._rows[:50]
        return [SourceField(k, _kind([r.get(k) or "" for r in sample])) for k in self._rows[0]]

    def sample(self, n: int = 5) -> list[dict[str, Any]]:
        return [dict(r) for r in self._rows[:n]]

    def read(
        self,
        source_object: str = "",
        fields: list[str] | None = None,
        cursor_field: str | None = None,
        since: str | None = None,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        rows = self._rows
        if cursor_field:
            rows = sorted(rows, key=lambda r: r.get(cursor_field) or "")
            if since:
                rows = [r for r in rows if (r.get(cursor_field) or "") > since]
        for i, r in enumerate(rows):
            if limit is not None and i >= limit:
                return
            yield dict(r)
