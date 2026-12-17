"""Shopify read-only adapter (Admin GraphQL API, polling on ``updated_at``).

Builds every query itself from a fixed set of source objects, so it can only
ever send ``query`` operations; there is no code path that sends a mutation.
Use an Admin API access token with read scopes only (``read_orders``,
``read_discounts``, ``read_products``).

Rows are flat: one per child line (order line items), with parent fields
first and child fields prefixed by the connection name.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import httpx

from uecp.connectors.base import ConnectorError, SourceField, flatten

# source object -> (root connection, child connection or None, default fields)
OBJECTS: dict[str, tuple[str, str | None, list[SourceField]]] = {
    "Order": (
        "orders",
        "lineItems",
        [
            SourceField("id", "id", "Order ID"),
            SourceField("name", "string", "Order number"),
            SourceField("updatedAt", "date", "Updated at"),
            SourceField("currencyCode", "string", "Currency"),
            SourceField("totalPriceSet.shopMoney.amount", "number", "Total price"),
            SourceField("totalDiscountsSet.shopMoney.amount", "number", "Total discounts"),
            SourceField("lineItems.sku", "string", "SKU"),
            SourceField("lineItems.quantity", "number", "Quantity"),
            SourceField(
                "lineItems.originalUnitPriceSet.shopMoney.amount", "number", "List unit price"
            ),
            SourceField(
                "lineItems.discountedUnitPriceSet.shopMoney.amount", "number", "Sold unit price"
            ),
        ],
    ),
    "DiscountNode": (
        "discountNodes",
        None,
        [
            SourceField("id", "id", "Discount ID"),
            SourceField("discount.title", "string", "Title"),
            SourceField("discount.status", "string", "Status"),
            SourceField("discount.startsAt", "date", "Starts at"),
            SourceField("discount.endsAt", "date", "Ends at"),
            SourceField("discount.customerGets.value.percentage", "number", "Percent off"),
        ],
    ),
}
FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*")
SINCE_RE = re.compile(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2}))?")
# Union types need an inline fragment; percent-off discounts are DiscountAutomaticBasic etc.
FRAGMENTS = {"discount": "DiscountAutomaticBasic"}


def _selection(paths: list[str]) -> str:
    """Turn dotted paths into a GraphQL selection set."""
    tree: dict[str, Any] = {}
    for p in paths:
        node = tree
        for part in p.split("."):
            node = node.setdefault(part, {})

    def render(node: dict[str, Any], parent: str | None = None) -> str:
        parts = []
        for k, v in node.items():
            if not v:
                parts.append(k)
            elif k in FRAGMENTS:
                parts.append(f"{k} {{ ... on {FRAGMENTS[k]} {{ {render(v, k)} }} }}")
            elif k == "value":
                parts.append(f"{k} {{ ... on DiscountPercentage {{ {render(v, k)} }} }}")
            else:
                parts.append(f"{k} {{ {render(v, k)} }}")
        return " ".join(parts)

    return render(tree)


class ShopifyConnector:
    adapter = "shopify_graphql"

    def __init__(
        self,
        shop_domain: str,
        access_token: str,
        api_version: str = "2025-10",
        http: httpx.Client | None = None,
        page_size: int = 100,
    ) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*\.myshopify\.com", shop_domain):
            raise ConnectorError("shop_domain must look like your-store.myshopify.com")
        self.url = f"https://{shop_domain}/admin/api/{api_version}/graphql.json"
        self.http = http or httpx.Client(timeout=30)
        self.headers = {"X-Shopify-Access-Token": access_token}
        self.page_size = page_size

    def describe(self, source_object: str) -> list[SourceField]:
        try:
            return list(OBJECTS[source_object][2])
        except KeyError as exc:
            raise ConnectorError(f"unknown Shopify object {source_object!r}") from exc

    def query(
        self, source_object: str, fields: list[str], cursor_field: str | None, since: str | None
    ) -> str:
        if source_object not in OBJECTS:
            raise ConnectorError(f"unknown Shopify object {source_object!r}")
        for name in fields:
            if not FIELD_RE.fullmatch(name):
                raise ConnectorError(f"bad Shopify field name {name!r}")
        if since and not SINCE_RE.fullmatch(since):
            raise ConnectorError(f"bad cursor value {since!r}")
        root, child, _ = OBJECTS[source_object]
        parent = [f for f in fields if not (child and f.split(".")[0] == child)]
        if "id" not in parent:
            parent.insert(0, "id")
        if cursor_field and cursor_field not in parent and source_object == "Order":
            parent.append("updatedAt")
        sel = _selection(parent)
        if child:
            cf = [f.split(".", 1)[1] for f in fields if f.split(".")[0] == child]
            if cf:
                sel += f" {child}(first: 250) {{ nodes {{ {_selection(cf)} }} }}"
        args = [f"first: {int(self.page_size)}", "after: $after"]
        if source_object == "Order":
            args.append("sortKey: UPDATED_AT")
            if since:
                args.append(f"query: \"updated_at:>'{since}'\"")
        return (
            f"query Read($after: String) {{ {root}({', '.join(args)}) "
            f"{{ pageInfo {{ hasNextPage endCursor }} nodes {{ {sel} }} }} }}"
        )

    def _post(self, query: str, after: str | None) -> dict[str, Any]:
        if not query.lstrip().startswith("query "):
            raise ConnectorError("only GraphQL queries are allowed")  # belt and braces
        r = self.http.post(
            self.url, json={"query": query, "variables": {"after": after}}, headers=self.headers
        )
        if r.status_code != 200:
            raise ConnectorError(f"Shopify {r.status_code}: {r.text[:300]}")
        body: dict[str, Any] = r.json()
        if body.get("errors"):
            raise ConnectorError(f"Shopify GraphQL error: {str(body['errors'])[:300]}")
        return body

    def read(
        self,
        source_object: str,
        fields: list[str],
        cursor_field: str | None = "updatedAt",
        since: str | None = None,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        q = self.query(source_object, fields, cursor_field, since)
        root, child, _ = OBJECTS[source_object]
        after: str | None = None
        n = 0
        while True:
            conn = self._post(q, after)["data"][root]
            for node in conn["nodes"]:
                head = {k: v for k, v in node.items() if k != child}
                head = flatten("", head, {})
                lines = (node.get(child) or {}).get("nodes", []) if child else []
                rows = [{**head, **flatten(f"{child}.", li, {})} for li in lines] or [head]
                for row in rows:
                    yield row
                    n += 1
                    if limit and n >= limit:
                        return
            if not conn["pageInfo"]["hasNextPage"]:
                return
            after = conn["pageInfo"]["endCursor"]
