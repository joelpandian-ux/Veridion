"""Omnichannel settlement reconciliation: Stripe payouts against GL postings.

For every payout, the Stripe balance transactions (charges, refunds, fees,
disputes) are compared component by component with what the ledger booked
for that payout (NetSuite/SAP summary lines on the Stripe clearing account).
Each difference is explained by the first cause that accounts for it exactly:

* ``timing_cutoff`` - charges created after the period cutoff that the payout
  swept in but the ledger books next period;
* ``fee_rate_shift`` - the gateway charged a different fee rate than the
  contract rate the ledger accrues at;
* ``fx_rounding`` - a sub-unit residual on a non-USD payout;
* ``chargeback`` - a dispute debited by the gateway (always escalated);
* ``refund_without_return`` - a refund with no warehouse return scan
  (possible missing shipment or refund fraud; always escalated);
* ``unexplained`` - anything else.

Benign causes get a balanced clearing journal; whether it may post without a
human is decided by the tenant's ``settlement_auto_clear`` policy in OPA.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from decimal import Decimal
from typing import Any

CENT = Decimal("0.01")
BENIGN = ("timing_cutoff", "fee_rate_shift", "fx_rounding")

# Clearing journal accounts per cause: (debit when variance > 0, credit when variance > 0).
# variance = what Stripe settled minus what the ledger booked, in the payout currency.
ACCOUNTS = {
    "timing_cutoff": ("1215 Stripe clearing", "2390 Unbilled sales in transit"),
    "fee_rate_shift": ("1215 Stripe clearing", "6120 Payment processing fees"),
    "fx_rounding": ("1215 Stripe clearing", "7810 FX rounding gain/loss"),
}


def D(x: Any) -> Decimal:  # noqa: N802 - short helper for money parsing
    return Decimal(str(x)) if x not in (None, "") else Decimal(0)


def _when(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _q(x: Decimal) -> Decimal:
    return x.quantize(CENT)


def journal(payout: dict[str, Any], cause: str, amount: Decimal, memo: str) -> dict[str, Any]:
    dr, cr = ACCOUNTS[cause]
    if amount < 0:
        dr, cr = cr, dr
    a = _q(abs(amount))
    return {
        "payout_id": payout["payout_id"],
        "currency": payout["currency"],
        "cause": cause,
        "lines": [
            {"account": dr, "debit": float(a), "credit": 0.0},
            {"account": cr, "debit": 0.0, "credit": float(a)},
        ],
        "memo": memo,
    }


def reconcile_payout(
    payout: dict[str, Any],
    gl: dict[str, Decimal],
    returned: set[str],
    contract_fee_pct: Decimal,
    cutoff: datetime,
    fx_to_usd: Decimal,
) -> list[dict[str, Any]]:
    """Variances for one payout (empty list when it ties out)."""
    txns = payout["transactions"]
    charges = [t for t in txns if t["type"] == "charge"]
    refunds = [t for t in txns if t["type"] == "refund"]
    disputes = [
        t
        for t in txns
        if t["type"] in ("dispute", "adjustment") or t.get("reporting_category") == "dispute"
    ]
    out: list[dict[str, Any]] = []

    def add(component: str, cause: str, amount: Decimal, detail: str, **extra: Any) -> None:
        if _q(amount) == 0:
            return
        out.append(
            {
                "payout_id": payout["payout_id"],
                "component": component,
                "cause": cause,
                "variance": float(_q(amount)),
                "variance_usd": float(_q(amount * fx_to_usd)),
                "currency": payout["currency"],
                "detail": detail,
                **extra,
            }
        )

    # Gross sales.
    gross = sum((D(t["amount"]) for t in charges), Decimal(0))
    diff = gross - gl.get("sales", Decimal(0))
    late = sum((D(t["amount"]) for t in charges if _when(t["created"]) > cutoff), Decimal(0))
    if diff and _q(diff) == _q(late):
        add(
            "sales",
            "timing_cutoff",
            diff,
            f"{_q(late)} of charges were created after the {cutoff.date()} cutoff",
        )
    elif diff and payout["currency"] != "USD" and abs(diff) < 1:
        add("sales", "fx_rounding", diff, "sub-unit residual on a non-USD payout")
    elif diff:
        add("sales", "unexplained", diff, "gross sales differ from the ledger")

    # Processing fees (positive in Stripe; the ledger books them as a positive expense).
    # Dispute fees travel with the dispute (escalated below), not with processing fees.
    fees = sum((D(t.get("fee", 0)) for t in txns if t not in disputes), Decimal(0))
    fdiff = gl.get("fees", Decimal(0)) - fees  # >0: ledger over-accrued, Stripe took less
    if fdiff:
        effective = (fees / gross * 100) if gross else Decimal(0)
        expected = _q(gross * contract_fee_pct / 100)
        if gl.get("fees", Decimal(0)) == expected and effective != contract_fee_pct:
            add(
                "fees",
                "fee_rate_shift",
                fdiff,
                f"gateway charged {_q(effective)}% vs contract {contract_fee_pct}%",
                effective_fee_pct=float(_q(effective)),
            )
        elif payout["currency"] != "USD" and abs(fdiff) < 1:
            add("fees", "fx_rounding", fdiff, "sub-unit fee residual on a non-USD payout")
        else:
            add("fees", "unexplained", fdiff, "fees differ from the ledger")

    # Refunds: each must match a warehouse return scan.
    for t in refunds:
        if t.get("source") not in returned:
            add(
                "refunds",
                "refund_without_return",
                D(t["amount"]),
                f"refund {t['id']} for {t.get('source')} has no warehouse return scan",
                transaction_id=t["id"],
            )
    rdiff = sum((D(t["amount"]) for t in refunds), Decimal(0)) - gl.get("refunds", Decimal(0))
    if rdiff:
        add("refunds", "unexplained", rdiff, "refund total differs from the ledger")

    # Disputes are never auto-cleared.
    for t in disputes:
        net = D(t.get("net", t["amount"]))
        if net - gl.get(f"dispute:{t['id']}", Decimal(0)):
            add(
                "disputes",
                "chargeback",
                net,
                f"dispute {t['id']} debited {-net} {payout['currency']} including fees",
                transaction_id=t["id"],
            )
    return out


def gl_by_payout(gl_lines: list[dict[str, Any]]) -> dict[str, dict[str, Decimal]]:
    """GL summary lines -> {payout_id: {sales, fees, refunds, dispute:<id>}}."""
    out: dict[str, dict[str, Decimal]] = defaultdict(lambda: defaultdict(Decimal))
    for g in gl_lines:
        key = g["component"] if g["component"] != "dispute" else f"dispute:{g.get('source')}"
        out[g["payout_ref"]][key] += D(g["amount"])
    return out


def reconcile_settlements(
    payouts: list[dict[str, Any]],
    gl_lines: list[dict[str, Any]],
    return_scans: list[dict[str, Any]],
    contract_fee_pct: Decimal,
    cutoff: datetime,
    fx_to_usd: dict[str, Decimal] | None = None,
) -> dict[str, Any]:
    fx = {"USD": Decimal(1), **(fx_to_usd or {})}
    gl = gl_by_payout(gl_lines)
    returned = {r["charge_or_order"] for r in return_scans}
    rows, variances = [], []
    for p in payouts:
        vs = reconcile_payout(
            p,
            gl.get(p["payout_id"], {}),
            returned,
            contract_fee_pct,
            cutoff,
            fx.get(p["currency"], Decimal(1)),
        )
        net = sum((D(t["net"]) for t in p["transactions"]), Decimal(0))
        rows.append(
            {
                "payout_id": p["payout_id"],
                "currency": p["currency"],
                "arrival_date": p.get("arrival_date"),
                "stripe_net": float(_q(net)),
                "transactions": len(p["transactions"]),
                "variances": len(vs),
                "status": "tied_out" if not vs else "variance",
            }
        )
        variances.extend(vs)
    return {"payouts": rows, "variances": variances}


def payouts_from_stripe(connector: Any, payout_ids: list[str]) -> list[dict[str, Any]]:
    """Build reconciliation input from the read-only Stripe connector."""
    fields = [
        "type",
        "reporting_category",
        "amount",
        "fee",
        "net",
        "currency",
        "created",
        "source",
        "payout",
    ]
    payouts = {p["id"]: p for p in connector.read("Payout", ["amount", "currency", "arrival_date"])}
    out = []
    for pid in payout_ids:
        txns = [
            t
            for t in connector.read("BalanceTransaction", fields, payout=pid)
            if t.get("type") != "payout"  # the payout itself is the bank transfer, not a component
        ]
        p = payouts.get(pid, {})
        out.append(
            {
                "payout_id": pid,
                "currency": str(
                    p.get("currency") or (txns[0]["currency"] if txns else "usd")
                ).upper(),
                "arrival_date": p.get("arrival_date"),
                "transactions": txns,
            }
        )
    return out
