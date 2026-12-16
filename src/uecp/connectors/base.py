"""Source connector interface. Read-only by construction: there is no write method."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import asdict, dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class SourceField:
    name: str
    type: str  # string | number | date | boolean | id | reference
    label: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


class ConnectorError(RuntimeError):
    pass


class SourceConnector(Protocol):
    adapter: str

    def describe(self, source_object: str) -> list[SourceField]:
        """Fields available on a source object, flattened with dots for children."""
        ...

    def read(
        self,
        source_object: str,
        fields: list[str],
        cursor_field: str | None = None,
        since: str | None = None,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Flat rows (one per child line where there are lines), oldest first.

        ``since`` is the cursor value from the previous sync; only rows changed
        after it are returned. Implementations must never take write locks.
        """
        ...


def flatten(prefix: str, record: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
    for k, v in record.items():
        if k == "attributes":  # Salesforce metadata
            continue
        key = f"{prefix}{k}"
        if isinstance(v, dict) and "records" not in v:
            flatten(f"{key}.", v, out)
        elif not isinstance(v, dict | list):
            out[key] = v
    return out
