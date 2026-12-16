"""Named value transforms and lookup tables used by mapping specs."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any


class TransformError(ValueError):
    pass


def _decimal(v: Any) -> Decimal:
    if isinstance(v, Decimal):
        return v
    try:
        return Decimal(str(v).replace(",", "").strip())
    except InvalidOperation as exc:
        raise TransformError(f"{v!r} is not a number") from exc


def _iso_date(v: Any) -> str:
    if isinstance(v, datetime):
        return v.astimezone(UTC).date().isoformat()
    if isinstance(v, date):
        return v.isoformat()
    s = str(v).strip()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date().isoformat()
    except ValueError as exc:
        raise TransformError(f"{v!r} is not a date") from exc


TRANSFORMS: dict[str, Callable[[Any], Any]] = {
    "TRIM": lambda v: str(v).strip(),
    "TRIM_LEADING_ZEROS": lambda v: str(v).strip().lstrip("0") or "0",
    "UPPER": lambda v: str(v).upper(),
    "LOWER": lambda v: str(v).lower(),
    "SLUG": lambda v: re.sub(r"[^A-Z0-9]+", "_", str(v).upper()).strip("_"),
    "TO_DECIMAL": _decimal,
    "TO_INT": lambda v: int(_decimal(v)),
    "TO_STRING": lambda v: str(v),
    "ISO_DATE": _iso_date,
    "FRACTION_TO_PCT": lambda v: _decimal(v) * 100,
    "PCT_TO_FRACTION": lambda v: _decimal(v) / 100,
    "BOOL_TO_ACTOR_TYPE": lambda v: (
        "AI_AGENT" if str(v).strip().lower() in ("true", "1", "yes", "y") else "HUMAN"
    ),
}


def apply_transforms(value: Any, names: list[str]) -> Any:
    for name in names:
        fn = TRANSFORMS.get(name)
        if fn is None:
            raise TransformError(f"unknown transform {name}")
        value = fn(value)
    return value


class LookupTables:
    """Key -> value tables, from ``<dir>/<NAME>.json`` files or registered in code.

    Lookup tables are also how one system's data enriches another's: a table
    exported from the ERP (standard cost by SKU, credit limit by account)
    fills in fields the CRM does not have.
    """

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory
        self._tables: dict[str, dict[str, Any]] = {}

    def register(self, name: str, table: dict[str, Any]) -> None:
        self._tables[name] = {str(k): v for k, v in table.items()}

    def table(self, name: str) -> dict[str, Any]:
        if name not in self._tables:
            if not re.fullmatch(r"[A-Za-z0-9_]+", name):
                raise TransformError(f"bad lookup table name {name!r}")
            path = self.directory / f"{name}.json" if self.directory else None
            if path is None or not path.is_file():
                raise TransformError(f"unknown lookup table {name}")
            self.register(name, json.loads(path.read_text()))
        return self._tables[name]

    def lookup(self, name: str, key: Any) -> Any:
        t = self.table(name)
        k = str(key)
        if k not in t:
            raise TransformError(f"{k!r} not found in lookup table {name}")
        return t[k]
