"""Leakage and Exposure Report: what today's policies would have caught (FR-A04).

Historical quotes pulled read-only from a source system are run through the
same deterministic simulation and OPA policies as the live firewall, but
nothing is blocked, no ticket is opened and nothing is written to the audit
vault. Each violation is priced in dollars:

* margin floor: floor% x revenue - actual margin $ (money given away below floor)
* credit ceiling: projected AR - limit x max% (exposure above the approved line)
* max discount: sum over lines of qty x list x (discount% - max%) (discount above cap)

Discount overage and margin leakage often describe the same dollars, so the
report shows each category on its own and never adds them together.
"""

from __future__ import annotations

import csv
import io
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from uecp.cdm import CommercialQuote
from uecp.policy import OpaClient, OpaError, PolicySet
from uecp.simulation import simulate_quote
from uecp.simulation.margin import QuoteSimulation

OPA_PACKAGE = "uecp/firewall"
CENT = Decimal("0.01")
HUNDRED = Decimal(100)
CATEGORY = {
    "margin_floor": "margin_leakage_usd",
    "credit_ceiling": "credit_overexposure_usd",
    "max_discount": "discount_overage_usd",
}


def _money(x: Decimal) -> Decimal:
    return x.quantize(CENT, rounding=ROUND_HALF_UP)


@dataclass
class Impact:
    policy_id: str
    rule_name: str
    type: str
    severity: str
    message: str
    impact_usd: Decimal


@dataclass
class QuoteFinding:
    native_id: str
    uecp_event_id: str
    brand_code: str
    channel: str
    actor_type: str
    actor: str
    gross_revenue_usd: Decimal
    gross_margin_pct: Decimal
    decision: str
    impacts: list[Impact] = field(default_factory=list)

    def impact(self, category: str) -> Decimal:
        return sum(
            (i.impact_usd for i in self.impacts if CATEGORY.get(i.type) == category),
            Decimal(0),
        )


def impact_for(policy: dict[str, Any], quote: CommercialQuote, sim: QuoteSimulation) -> Decimal:
    params = policy.get("params", {})
    t = policy["type"]
    if t == "margin_floor":
        return sim.leakage_vs_floor(Decimal(str(params["min_margin_pct"])))
    if t == "credit_ceiling":
        cap = quote.counterparty.credit_limit_usd * Decimal(str(params["max_utilization_pct"]))
        return _money(max(Decimal(0), sim.projected_ar_exposure_usd - cap / HUNDRED))
    if t == "max_discount":
        cap_pct = Decimal(str(params["max_discount_pct"]))
        total = Decimal(0)
        for li in quote.line_items:
            if li.list_unit_price == 0:
                continue
            disc = (li.list_unit_price - li.proposed_unit_price) / li.list_unit_price * HUNDRED
            if disc > cap_pct:
                total += li.qty * li.list_unit_price * (disc - cap_pct) / HUNDRED
        return _money(total)
    return Decimal(0)


def _num(x: Decimal) -> float:
    return float(x)


@dataclass
class LeakageReport:
    tenant_id: str
    policy_set_version: int
    as_of: str
    generated_at: str
    source: dict[str, Any]
    records_read: int
    quotes_evaluated: int
    mapping_errors: list[dict[str, Any]]
    engine_errors: int
    findings: list[QuoteFinding]

    # ---------------------------------------------------------------- summary
    def totals(self) -> dict[str, Any]:
        flagged = [f for f in self.findings if f.impacts]
        out: dict[str, Any] = {
            "quotes_evaluated": self.quotes_evaluated,
            "quotes_flagged": len(flagged),
            "revenue_evaluated_usd": _num(
                sum((f.gross_revenue_usd for f in self.findings), Decimal(0))
            ),
            "revenue_flagged_usd": _num(sum((f.gross_revenue_usd for f in flagged), Decimal(0))),
        }
        for cat in CATEGORY.values():
            out[cat] = _num(sum((f.impact(cat) for f in self.findings), Decimal(0)))
        decisions: dict[str, int] = defaultdict(int)
        for f in self.findings:
            decisions[f.decision] += 1
        out["would_have_been"] = dict(sorted(decisions.items()))
        return out

    def by(self, key: str) -> list[dict[str, Any]]:
        """Group impacts by policy_id, brand_code, channel, actor_type or actor."""
        rows: dict[str, dict[str, Any]] = {}
        for f in self.findings:
            if key == "policy_id":
                for i in f.impacts:
                    r = rows.setdefault(
                        i.policy_id,
                        {
                            "key": i.policy_id,
                            "label": i.rule_name,
                            "quotes": 0,
                            "impact_usd": 0.0,
                            "category": CATEGORY.get(i.type, "other"),
                        },
                    )
                    r["quotes"] += 1
                    r["impact_usd"] = round(r["impact_usd"] + _num(i.impact_usd), 2)
                continue
            if not f.impacts:
                continue
            k = str(getattr(f, key))
            r = rows.setdefault(k, {"key": k, "quotes": 0, **{c: 0.0 for c in CATEGORY.values()}})
            r["quotes"] += 1
            for c in CATEGORY.values():
                r[c] = round(r[c] + _num(f.impact(c)), 2)
        sort_key = "impact_usd" if key == "policy_id" else "margin_leakage_usd"
        return sorted(rows.values(), key=lambda r: (-r[sort_key], r["key"]))

    def top_offenders(self, n: int = 10) -> list[dict[str, Any]]:
        flagged = [f for f in self.findings if f.impacts]
        flagged.sort(
            key=lambda f: (
                -(f.impact("margin_leakage_usd") + f.impact("credit_overexposure_usd")),
                f.native_id,
            )
        )
        return [self._finding_out(f) for f in flagged[:n]]

    @staticmethod
    def _finding_out(f: QuoteFinding) -> dict[str, Any]:
        return {
            "native_id": f.native_id,
            "brand_code": f.brand_code,
            "channel": f.channel,
            "actor_type": f.actor_type,
            "actor": f.actor,
            "gross_revenue_usd": _num(f.gross_revenue_usd),
            "gross_margin_pct": _num(f.gross_margin_pct),
            "would_have_been": f.decision,
            **{c: _num(f.impact(c)) for c in CATEGORY.values()},
            "violations": [{**asdict(i), "impact_usd": _num(i.impact_usd)} for i in f.impacts],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "policy_set_version": self.policy_set_version,
            "as_of": self.as_of,
            "generated_at": self.generated_at,
            "source": self.source,
            "records_read": self.records_read,
            "mapping_errors": self.mapping_errors[:50],
            "mapping_error_count": len(self.mapping_errors),
            "engine_errors": self.engine_errors,
            "totals": self.totals(),
            "by_policy": self.by("policy_id"),
            "by_brand": self.by("brand_code"),
            "by_channel": self.by("channel"),
            "by_actor_type": self.by("actor_type"),
            "by_actor": self.by("actor")[:20],
            "top_offenders": self.top_offenders(),
            "note": (
                "Replayed read-only against the policies in effect on as_of. Nothing was "
                "blocked or written back. Discount overage overlaps margin leakage; do not add "
                "the categories together."
            ),
        }

    def to_csv(self) -> str:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(
            [
                "native_id",
                "brand_code",
                "channel",
                "actor_type",
                "actor",
                "gross_revenue_usd",
                "gross_margin_pct",
                "would_have_been",
                "policy_id",
                "rule_name",
                "severity",
                "impact_usd",
                "message",
            ]
        )
        for f in self.findings:
            for i in f.impacts:
                w.writerow(
                    [
                        f.native_id,
                        f.brand_code,
                        f.channel,
                        f.actor_type,
                        f.actor,
                        f.gross_revenue_usd,
                        f.gross_margin_pct,
                        f.decision,
                        i.policy_id,
                        i.rule_name,
                        i.severity,
                        i.impact_usd,
                        i.message,
                    ]
                )
        return buf.getvalue()


def build_report(
    opa: OpaClient,
    policy_set: PolicySet,
    quotes: list[CommercialQuote],
    *,
    source: dict[str, Any] | None = None,
    records_read: int | None = None,
    mapping_errors: list[dict[str, Any]] | None = None,
    as_of: date | None = None,
) -> LeakageReport:
    day = as_of or datetime.now(UTC).date()
    policies = policy_set.opa_input(day)
    by_id = {p["policy_id"]: p for p in policies}
    findings: list[QuoteFinding] = []
    engine_errors = 0
    for q in quotes:
        sim = simulate_quote(q)
        context = {
            "brand_code": q.brand_context.brand_code,
            "channel": q.brand_context.channel,
            "uecp_entity_id": q.legal_entity.uecp_entity_id,
            "jurisdiction": q.legal_entity.jurisdiction,
            "actor_type": q.actor_context.actor_type.value,
        }
        actor = q.actor_context
        finding = QuoteFinding(
            native_id=q.source_system.native_id,
            uecp_event_id=q.uecp_event_id,
            brand_code=q.brand_context.brand_code,
            channel=q.brand_context.channel,
            actor_type=actor.actor_type.value,
            actor=actor.agent_id or actor.user_id or actor.actor_type.value,
            gross_revenue_usd=sim.gross_revenue_usd,
            gross_margin_pct=sim.projected_gross_margin_pct,
            decision="ALLOW_COMMIT",
        )
        try:
            result = opa.evaluate(
                OPA_PACKAGE,
                {
                    "object": "CommercialQuote",
                    "context": context,
                    "simulation": sim.as_opa_input(),
                    "policies": policies,
                },
            )
        except OpaError:
            engine_errors += 1
            finding.decision = "ENGINE_ERROR"
            findings.append(finding)
            continue
        finding.decision = result["decision"]
        for v in sorted(result.get("violations", []), key=lambda v: v["policy_id"]):
            p = by_id[v["policy_id"]]
            finding.impacts.append(
                Impact(
                    v["policy_id"],
                    v["rule_name"],
                    p["type"],
                    v["severity"],
                    v["message"],
                    impact_for(p, q, sim),
                )
            )
        findings.append(finding)
    return LeakageReport(
        tenant_id=policy_set.tenant_id,
        policy_set_version=policy_set.version,
        as_of=day.isoformat(),
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        source=source or {},
        records_read=records_read if records_read is not None else len(quotes),
        quotes_evaluated=len(quotes),
        mapping_errors=mapping_errors or [],
        engine_errors=engine_errors,
        findings=findings,
    )
