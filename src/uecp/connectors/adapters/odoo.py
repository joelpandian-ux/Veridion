"""Odoo read-only adapter (JSON-RPC ``search_read``, polling on ``write_date``).

Reads ``sale.order`` and its ``order_line`` records and returns one flat row
per line. Many-to-one values ``[id, name]`` become ``field`` (id) and
``field.display_name``. Only read methods are called.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from typing import Any

import httpx

from uecp.connectors.base import ConnectorError, SourceField

TYPE_MAP = {
    "float": "number",
    "monetary": "number",
    "integer": "number",
    "date": "date",
    "datetime": "date",
    "boolean": "boolean",
    "many2one": "reference",
}
READ_METHODS = {"search_read", "fields_get", "read", "search_count"}


class OdooConnector:
    adapter = "odoo_jsonrpc"

    def __init__(
        self,
        url: str,
        db: str,
        username: str,
        password: str,
        children: dict[str, str] | None = None,
        http: httpx.Client | None = None,
    ) -> None:
        self.url = url.rstrip("/") + "/jsonrpc"
        self.db, self.username, self.password = db, username, password
        # one2many field -> (child model); the child's link back is "<parent>_id"
        self.children = children or {"order_line": "sale.order.line"}
        self.http = http or httpx.Client(timeout=30)
        self._uid: int | None = None
        self._ids = itertools.count(1)

    def _rpc(self, service: str, method: str, args: list[Any]) -> Any:
        body = {
            "jsonrpc": "2.0",
            "method": "call",
            "id": next(self._ids),
            "params": {"service": service, "method": method, "args": args},
        }
        r = self.http.post(self.url, json=body)
        data = r.json()
        if data.get("error"):
            raise ConnectorError(f"Odoo: {data['error'].get('message', data['error'])}")
        return data.get("result")

    def _uid_or_login(self) -> int:
        if self._uid is None:
            uid = self._rpc("common", "login", [self.db, self.username, self.password])
            if not uid:
                raise ConnectorError("Odoo login failed")
            self._uid = int(uid)
        return self._uid

    def _call(self, model: str, method: str, args: list[Any], kwargs: dict[str, Any]) -> Any:
        if method not in READ_METHODS:
            raise ConnectorError(f"refusing non-read Odoo method {method}")
        return self._rpc(
            "object",
            "execute_kw",
            [self.db, self._uid_or_login(), self.password, model, method, args, kwargs],
        )

    def describe(self, source_object: str) -> list[SourceField]:
        out = []
        meta = self._call(source_object, "fields_get", [], {"attributes": ["string", "type"]})
        for name, f in sorted(meta.items()):
            out.append(SourceField(name, TYPE_MAP.get(f["type"], "string"), f.get("string", "")))
        for rel, child in self.children.items():
            cm = self._call(child, "fields_get", [], {"attributes": ["string", "type"]})
            for name, f in sorted(cm.items()):
                out.append(
                    SourceField(
                        f"{rel}.{name}", TYPE_MAP.get(f["type"], "string"), f.get("string", "")
                    )
                )
        return out

    @staticmethod
    def _flat(prefix: str, rec: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in rec.items():
            # [id, name] is a many-to-one; [id, id] is a list with two records.
            if isinstance(v, list) and len(v) == 2 and isinstance(v[1], str):
                out[f"{prefix}{k}"] = v[0]
                out[f"{prefix}{k}.display_name"] = v[1]
            elif isinstance(v, list):
                continue
            elif v is not False:  # Odoo uses False for empty
                out[f"{prefix}{k}"] = v
        return out

    def read(
        self,
        source_object: str,
        fields: list[str],
        cursor_field: str | None = "write_date",
        since: str | None = None,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        def base(f: str) -> str:
            return f.split(".")[0]

        parent = sorted({base(f) for f in fields if base(f) not in self.children} | {"id"})
        if cursor_field and cursor_field not in parent:
            parent.append(cursor_field)
        domain = [[cursor_field, ">", since]] if cursor_field and since else []
        kwargs: dict[str, Any] = {"fields": parent + list(self.children)}
        if cursor_field:
            kwargs["order"] = f"{cursor_field} asc"
        if limit:
            kwargs["limit"] = int(limit)
        orders = self._call(source_object, "search_read", [domain], kwargs)
        for rel, child in self.children.items():
            cf = sorted({f.split(".")[1] for f in fields if base(f) == rel and "." in f} | {"id"})
            ids = [i for o in orders for i in o.get(rel, [])]
            lines = self._call(child, "read", [ids], {"fields": cf}) if ids else []
            by_id = {ln["id"]: ln for ln in lines}
            for o in orders:
                head = self._flat("", {k: v for k, v in o.items() if k != rel})
                line_ids = o.get(rel, [])
                if not line_ids:
                    yield head
                for lid in line_ids:
                    if lid in by_id:
                        yield {**head, **self._flat(f"{rel}.", by_id[lid])}
