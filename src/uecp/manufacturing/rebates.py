"""Missed supplier volume rebates (Manufacturing playbook step 1).

Subsidiaries often buy from the same global supplier under separate vendor
records and contracts, so none of them reaches the volume tier. The supplier
records are resolved into golden records (shared DUNS or tax id, or close
names), spend is summed per golden supplier, and the rebate the combined
spend would earn is compared with what the separate contracts earn.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from uecp.entities.resolve import SourceRecord, resolve


def rebate_pct(spend: Decimal, tiers: list[dict[str, Any]]) -> Decimal:
    pct = Decimal(0)
    for t in sorted(tiers, key=lambda t: Decimal(str(t["min_spend_usd"]))):
        if spend >= Decimal(str(t["min_spend_usd"])):
            pct = Decimal(str(t["rebate_pct"]))
    return pct


def missed_rebates(vendors: list[dict[str, Any]], tiers: dict[str, Any]) -> dict[str, Any]:
    """``vendors``: one row per subsidiary vendor record with annual spend.

    ``tiers``: tier table per supplier family key (``duns`` of the global parent)
    or ``"default"``.
    """
    records = [
        SourceRecord(
            vendor=v["system"],
            instance=v["subsidiary"],
            native_id=v["vendor_id"],
            name=v["name"],
            keys={k: v[k] for k in ("tax_id", "duns") if v.get(k)},
            country=v.get("country"),
            attributes={"spend_usd": v["annual_spend_usd"]},
        )
        for v in vendors
    ]
    res = resolve("party", records)
    out: list[dict[str, Any]] = []
    for g in res.golden:
        spends = [Decimal(str(m.attributes["spend_usd"])) for m in g.members]
        table = tiers.get(g.keys.get("duns", ""), tiers.get("default", []))
        separate = sum((s * rebate_pct(s, table) / 100 for s in spends), Decimal(0))
        combined_spend = sum(spends, Decimal(0))
        combined = combined_spend * rebate_pct(combined_spend, table) / 100
        subs = sorted({m.instance for m in g.members})
        out.append(
            {
                "uecp_party_id": g.uecp_id,
                "supplier": g.name,
                "subsidiaries": subs,
                "vendor_records": len(g.members),
                "combined_spend_usd": float(combined_spend),
                "rebate_earned_separately_usd": float(separate.quantize(Decimal("0.01"))),
                "rebate_if_consolidated_usd": float(combined.quantize(Decimal("0.01"))),
                "consolidated_tier_pct": float(rebate_pct(combined_spend, table)),
                "missed_rebate_usd": float((combined - separate).quantize(Decimal("0.01"))),
                "match_evidence": [e.reasons[0] for e in g.evidence][:3],
            }
        )
    out.sort(key=lambda r: -r["missed_rebate_usd"])
    return {
        "suppliers": out,
        "total_missed_rebate_usd": round(sum(r["missed_rebate_usd"] for r in out), 2),
        "needs_review": [list(e.reasons) for e in res.review],
    }
