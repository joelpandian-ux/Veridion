"""Apply a ConnectorSpec to flat source rows and produce canonical objects."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from uecp.cdm import CommercialQuote
from uecp.connectors.spec import ConnectorSpec, FieldMapping
from uecp.connectors.tokenize import Tokenizer
from uecp.connectors.transforms import LookupTables, TransformError, apply_transforms

EVENT_NS = uuid.UUID("2b0e7a4c-3f7e-4d55-9a61-6c2f0b9d1e44")
LINE_PREFIX = "line_items[]."


@dataclass
class MapResult:
    objects: list[CommercialQuote] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    rows: int = 0


def _set(obj: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = obj
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def _value(
    m: FieldMapping,
    row: dict[str, Any],
    tenant_id: str,
    spec: ConnectorSpec,
    lookups: LookupTables,
    tokenizer: Tokenizer,
) -> Any:
    v = row.get(m.source)
    if v is None or v == "":
        return m.default
    if m.source in spec.privacy_guardrails.tokenize_fields:
        return tokenizer.token(tenant_id, m.source, v)
    v = apply_transforms(v, m.transforms())
    if m.lookup_table:
        v = lookups.lookup(m.lookup_table, v)
    return v


def map_rows(
    spec: ConnectorSpec,
    rows: list[dict[str, Any]],
    tenant_id: str,
    lookups: LookupTables,
    tokenizer: Tokenizer | None = None,
) -> MapResult:
    tok = tokenizer or Tokenizer()
    out = MapResult(rows=len(rows))
    groups: dict[str, list[dict[str, Any]]] = {}
    for i, row in enumerate(rows):
        key = str(row.get(spec.group_by)) if spec.group_by else str(i)
        groups.setdefault(key, []).append(row)

    header = [m for m in spec.field_mappings if not m.target.startswith(LINE_PREFIX)]
    lines = [m for m in spec.field_mappings if m.target.startswith(LINE_PREFIX)]
    for key, group in groups.items():
        obj: dict[str, Any] = {}
        problems: list[str] = []
        for path, value in spec.constants.items():
            _set(obj, path, value)
        for m in header:
            try:
                v = _value(m, group[0], tenant_id, spec, lookups, tok)
            except TransformError as exc:
                problems.append(f"{m.source} -> {m.target}: {exc}")
                continue
            if v is None:
                if m.required:
                    problems.append(f"{m.source} is empty")
                continue
            _set(obj, m.target, v)
        items = []
        for n, row in enumerate(group, start=1):
            item: dict[str, Any] = {"line_no": n * 10}
            for m in lines:
                try:
                    v = _value(m, row, tenant_id, spec, lookups, tok)
                except TransformError as exc:
                    problems.append(f"line {n}: {m.source} -> {m.target}: {exc}")
                    continue
                if v is None:
                    if m.required:
                        problems.append(f"line {n}: {m.source} is empty")
                    continue
                _set(item, m.target.removeprefix(LINE_PREFIX), v)
            items.append(item)
        if lines:
            obj["line_items"] = items
        native = str(obj.get("source_system", {}).get("native_id", key))
        cursor = str(group[0].get(spec.cursor_field, "")) if spec.cursor_field else ""
        obj.setdefault("source_system", {}).setdefault("vendor", spec.adapter_id)
        obj["source_system"].setdefault("native_id", native)
        obj["tenant_id"] = tenant_id
        obj["uecp_event_id"] = str(
            uuid.uuid5(EVENT_NS, f"{tenant_id}|{spec.adapter_id}|{native}|{cursor}")
        )
        if problems:
            out.errors.append({"record": native, "errors": problems})
            continue
        try:
            out.objects.append(CommercialQuote.model_validate(obj))
        except ValidationError as exc:
            out.errors.append(
                {
                    "record": native,
                    "errors": [
                        f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
                    ],
                }
            )
    return out
