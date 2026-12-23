"""Odoo discovery source against a real Odoo 18 with the Sales app."""

from __future__ import annotations

import itertools
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from uecp.connectors import ConnectorError
from uecp.connectors.adapters.odoo import OdooConnector

from .conftest import ODOO, wait_for

FIELDS = [
    "name",
    "partner_id.display_name",
    "currency_id.display_name",
    "tag_ids",
    "order_line.product_id",
    "order_line.product_uom_qty",
    "order_line.price_unit",
    "order_line.discount",
]
_ids = itertools.count(1)


def _rpc(service: str, method: str, *args: Any) -> Any:
    r = httpx.post(
        f"{ODOO}/jsonrpc",
        json={
            "jsonrpc": "2.0",
            "id": next(_ids),
            "method": "call",
            "params": {"service": service, "method": method, "args": list(args)},
        },
        timeout=60,
    )
    data = r.raise_for_status().json()
    assert "error" not in data, data["error"]
    return data["result"]


def _create(model: str, values: dict[str, Any]) -> int:
    new: int = _rpc("object", "execute_kw", "uecp", 2, "admin", model, "create", [values])
    return new


@pytest.fixture(scope="module")
def orders() -> Iterator[list[int]]:
    """Two sales orders, written as the test's set-up; the connector itself can only read."""

    def ready() -> bool:
        r = httpx.post(
            f"{ODOO}/jsonrpc",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "call",
                "params": {
                    "service": "common",
                    "method": "login",
                    "args": ["uecp", "admin", "admin"],
                },
            },
            timeout=10,
        )
        return r.status_code == 200 and bool(r.json().get("result"))

    wait_for(ready, "Odoo")
    partner = _create("res.partner", {"name": "Acme Industrial"})
    valve = _create("product.product", {"name": "Valve", "list_price": 420})
    tags = [_create("crm.tag", {"name": f"tag-{uuid.uuid4().hex[:8]}"}) for _ in range(2)]
    line = {"product_id": valve, "product_uom_qty": 100, "price_unit": 420, "discount": 35}
    yield [
        _create(
            "sale.order",
            {
                "partner_id": partner,
                "tag_ids": [[6, 0, tags]],
                "order_line": [[0, 0, line], [0, 0, {**line, "discount": 10}]],
            },
        ),
        _create("sale.order", {"partner_id": partner, "order_line": [[0, 0, line]]}),
    ]


def _connector(password: str = "admin") -> OdooConnector:
    return OdooConnector(ODOO, "uecp", "admin", password)


def test_describe_lists_order_and_line_fields(orders: list[int]) -> None:
    fields = {f.name: f.type for f in _connector().describe("sale.order")}
    assert fields["partner_id"] == "reference"
    assert fields["order_line.discount"] == "number"


def test_reads_one_row_per_order_line(orders: list[int]) -> None:
    rows = [r for r in _connector().read("sale.order", FIELDS) if r["id"] in orders]
    assert [r["order_line.discount"] for r in rows if r["id"] == orders[0]] == [35.0, 10.0]
    assert len(rows) == 3
    assert rows[0]["partner_id.display_name"] == "Acme Industrial"
    # Two tags are a list of ids, not an [id, name] pair.
    assert "tag_ids.display_name" not in rows[0]


def test_cursor_returns_only_later_changes(orders: list[int]) -> None:
    rows = list(_connector().read("sale.order", FIELDS))
    assert rows[-1]["write_date"] >= rows[0]["write_date"]
    assert not list(_connector().read("sale.order", FIELDS, since="2999-01-01 00:00:00"))


def test_wrong_password_and_unknown_object_are_clear_errors(orders: list[int]) -> None:
    with pytest.raises(ConnectorError, match="login failed"):
        list(_connector("wrong").read("sale.order", FIELDS))
    with pytest.raises(ConnectorError, match="Odoo"):
        list(_connector().read("no.such.model", FIELDS))
