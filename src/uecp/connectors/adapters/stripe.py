"""Stripe read-only adapter (REST, GET only).

Source objects:

* ``BalanceTransaction`` - charges, refunds, Stripe fees, disputes, adjustments;
  each carries the ``payout`` it settled in (``?payout=`` filter supported).
* ``Payout`` - bank payouts with arrival dates.

Use a restricted key with read access to Balance and Payouts only
(``rk_live_...``). Amounts are converted from minor units to decimals.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import httpx

from uecp.connectors.base import ConnectorError, SourceField, flatten

ZERO_DECIMAL = {
    "jpy",
    "krw",
    "vnd",
    "clp",
    "pyg",
    "ugx",
    "xof",
    "xaf",
    "bif",
    "djf",
    "gnf",
    "kmf",
    "mga",
    "rwf",
    "vuv",
    "xpf",
}
OBJECTS: dict[str, tuple[str, list[SourceField]]] = {
    "BalanceTransaction": (
        "/v1/balance_transactions",
        [
            SourceField("id", "id", "Balance transaction ID"),
            SourceField("type", "string", "Type (charge, refund, stripe_fee, adjustment...)"),
            SourceField("reporting_category", "string", "Reporting category"),
            SourceField("amount", "number", "Gross amount"),
            SourceField("fee", "number", "Stripe fee"),
            SourceField("net", "number", "Net amount"),
            SourceField("currency", "string", "Currency"),
            SourceField("exchange_rate", "number", "FX rate applied"),
            SourceField("created", "date", "Created"),
            SourceField("available_on", "date", "Available on"),
            SourceField("source", "string", "Source object ID"),
            SourceField("payout", "string", "Payout ID"),
        ],
    ),
    "Payout": (
        "/v1/payouts",
        [
            SourceField("id", "id", "Payout ID"),
            SourceField("amount", "number", "Amount"),
            SourceField("currency", "string", "Currency"),
            SourceField("arrival_date", "date", "Arrival date"),
            SourceField("status", "string", "Status"),
            SourceField("created", "date", "Created"),
        ],
    ),
}
MONEY = {"amount", "fee", "net"}


def _decimal(amount: int, currency: str) -> Decimal:
    return Decimal(amount) if currency.lower() in ZERO_DECIMAL else Decimal(amount) / 100


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat()


class StripeConnector:
    adapter = "stripe_rest"

    def __init__(
        self,
        api_key: str,
        http: httpx.Client | None = None,
        base_url: str = "https://api.stripe.com",
        stripe_account: str | None = None,
    ) -> None:
        if api_key.startswith("sk_"):
            # Secret keys can move money; insist on a restricted, read-only key.
            raise ConnectorError("use a restricted read-only key (rk_...), not a secret key")
        self.base = base_url.rstrip("/")
        self.http = http or httpx.Client(timeout=30)
        self.headers = {"Authorization": f"Bearer {api_key}", "Stripe-Version": "2025-09-30.clover"}
        if stripe_account:
            self.headers["Stripe-Account"] = stripe_account

    def describe(self, source_object: str) -> list[SourceField]:
        try:
            return list(OBJECTS[source_object][1])
        except KeyError as exc:
            raise ConnectorError(f"unknown Stripe object {source_object!r}") from exc

    def _row(self, obj: dict[str, Any], fields: list[str] | None) -> dict[str, Any]:
        cur = str(obj.get("currency", "usd"))
        row = flatten("", obj, {})
        for k in MONEY & row.keys():
            if isinstance(row[k], int):
                row[k] = _decimal(row[k], cur)
        for k in ("created", "available_on", "arrival_date"):
            if isinstance(row.get(k), int):
                row[k] = _iso(row[k])
        if fields:
            row = {k: row.get(k) for k in dict.fromkeys(["id", *fields])}
        return row

    def read(
        self,
        source_object: str,
        fields: list[str],
        cursor_field: str | None = "created",
        since: str | None = None,
        limit: int | None = None,
        payout: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        if source_object not in OBJECTS:
            raise ConnectorError(f"unknown Stripe object {source_object!r}")
        path = OBJECTS[source_object][0]
        params: dict[str, str] = {"limit": "100"}
        if since:
            try:
                ts = int(datetime.fromisoformat(since.replace("Z", "+00:00")).timestamp())
            except ValueError as exc:
                raise ConnectorError(f"bad cursor value {since!r}") from exc
            params["created[gt]"] = str(ts)
        if payout:
            if not payout.startswith("po_"):
                raise ConnectorError("payout must be a Stripe payout ID (po_...)")
            params["payout"] = payout
        rows: list[dict[str, Any]] = []
        while True:
            r = self.http.get(f"{self.base}{path}", params=params, headers=self.headers)
            if r.status_code != 200:
                raise ConnectorError(f"Stripe {r.status_code}: {r.text[:300]}")
            page = r.json()
            rows.extend(self._row(o, fields) for o in page.get("data", []))
            if limit and len(rows) >= limit:
                rows = rows[:limit]
                break
            if not page.get("has_more") or not page.get("data"):
                break
            params["starting_after"] = page["data"][-1]["id"]
        # Stripe lists newest first; the connector contract is oldest first.
        rows.sort(key=lambda x: str(x.get("created", "")))
        yield from rows
