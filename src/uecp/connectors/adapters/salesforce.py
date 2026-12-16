"""Salesforce read-only adapter (REST API + SOQL, polling on LastModifiedDate).

Reads a parent object (e.g. ``Quote``) with one child relationship (e.g.
``QuoteLineItems``) and returns one flat row per child record, with parent
fields first and child fields prefixed by the relationship name. Uses only
``GET`` requests, so it can run under a read-only integration user.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import httpx

from uecp.connectors.base import ConnectorError, SourceField, flatten

TYPE_MAP = {
    "double": "number",
    "currency": "number",
    "percent": "number",
    "int": "number",
    "date": "date",
    "datetime": "date",
    "boolean": "boolean",
    "id": "id",
    "reference": "reference",
}


FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*")
SINCE_RE = re.compile(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2}))?")


class SalesforceConnector:
    adapter = "salesforce_rest"

    def __init__(
        self,
        instance_url: str,
        access_token: str,
        api_version: str = "v62.0",
        children: dict[str, str] | None = None,
        http: httpx.Client | None = None,
    ) -> None:
        self.base = instance_url.rstrip("/")
        self.api = f"/services/data/{api_version}"
        # relationship name -> child sObject, e.g. {"QuoteLineItems": "QuoteLineItem"}
        self.children = children or {"QuoteLineItems": "QuoteLineItem"}
        self.http = http or httpx.Client(timeout=30)
        self.headers = {"Authorization": f"Bearer {access_token}"}

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = path if path.startswith("http") else f"{self.base}{path}"
        r = self.http.get(url, params=params, headers=self.headers)
        if r.status_code != 200:
            raise ConnectorError(f"Salesforce {r.status_code}: {r.text[:300]}")
        data: dict[str, Any] = r.json()
        return data

    def describe(self, source_object: str) -> list[SourceField]:
        fields = [
            SourceField(f["name"], TYPE_MAP.get(f["type"], "string"), f.get("label", ""))
            for f in self._get(f"{self.api}/sobjects/{source_object}/describe")["fields"]
        ]
        for rel, child in self.children.items():
            for f in self._get(f"{self.api}/sobjects/{child}/describe")["fields"]:
                fields.append(
                    SourceField(
                        f"{rel}.{f['name']}",
                        TYPE_MAP.get(f["type"], "string"),
                        f.get("label", ""),
                    )
                )
        return fields

    def soql(
        self, source_object: str, fields: list[str], cursor_field: str | None, since: str | None
    ) -> str:
        # Everything below is spliced into SOQL, so accept only plain identifiers
        # and ISO date/datetime literals (no quoting games, no injection).
        for name in [source_object, *fields, *([cursor_field] if cursor_field else [])]:
            if not FIELD_RE.fullmatch(name):
                raise ConnectorError(f"bad Salesforce field name {name!r}")
        if since and not SINCE_RE.fullmatch(since):
            raise ConnectorError(f"bad cursor value {since!r}")
        parent = sorted({f for f in fields if f.split(".")[0] not in self.children})
        if cursor_field and cursor_field not in parent:
            parent.append(cursor_field)
        if "Id" not in parent:
            parent.insert(0, "Id")
        subqueries = []
        for rel in self.children:
            cf = sorted({f.split(".", 1)[1] for f in fields if f.split(".")[0] == rel})
            if cf:
                subqueries.append(f"(SELECT {', '.join(cf)} FROM {rel})")
        q = f"SELECT {', '.join(parent + subqueries)} FROM {source_object}"
        if cursor_field and since:
            q += f" WHERE {cursor_field} > {since}"
        if cursor_field:
            q += f" ORDER BY {cursor_field} ASC"
        return q

    def read(
        self,
        source_object: str,
        fields: list[str],
        cursor_field: str | None = "LastModifiedDate",
        since: str | None = None,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        q = self.soql(source_object, fields, cursor_field, since)
        if limit:
            q += f" LIMIT {int(limit)}"
        page = self._get(f"{self.api}/query", {"q": q})
        while True:
            for rec in page.get("records", []):
                head = flatten("", rec, {})
                children = [
                    (rel, rec[rel]["records"])
                    for rel in self.children
                    if isinstance(rec.get(rel), dict)
                ]
                if not children:
                    yield head
                    continue
                for rel, recs in children:
                    for child in recs:
                        yield {**head, **flatten(f"{rel}.", child, {})}
            nxt = page.get("nextRecordsUrl")
            if not nxt:
                return
            page = self._get(nxt)
