"""Entity resolution across systems (FR-A03): one customer, one product, many IDs.

Records from different systems (Salesforce account, SAP customer, Odoo
partner...) are grouped into golden records in three passes:

1. **Strong keys** - an identical tax-ID token, DUNS, LEI, GTIN or MPN joins
   records outright (confidence 1.0). Strong keys of the same type that
   *differ* veto a merge: two companies with different tax IDs are never the
   same party, however similar their names.
2. **Names** - normalised names (case, punctuation, legal suffixes such as
   Inc, GmbH, Pvt Ltd removed) are compared with a token-set similarity.
   Matching country adds a little; a different country takes a lot away.
3. **Decisions** - pairs at or above ``auto_merge`` are merged; pairs between
   ``review`` and ``auto_merge`` go to a review queue with the evidence. A
   person's confirm or reject is stored and wins over the scores next time.

Golden ids are stable: pass the previous crosswalk as ``existing`` and each
group keeps the id its members already had (the smallest one, if two golden
records merge). New groups get an id derived from their smallest source key.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from dataclasses import asdict, dataclass, field
from difflib import SequenceMatcher
from typing import Any, Literal

EntityKind = Literal["party", "sku"]

STRONG_KEYS: dict[EntityKind, tuple[str, ...]] = {
    "party": ("tax_id_hash", "duns", "lei"),
    "sku": ("gtin", "mpn", "cas_number"),
}
LEGAL_SUFFIXES = {
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "ag",
    "sa",
    "sas",
    "srl",
    "spa",
    "bv",
    "nv",
    "plc",
    "pvt",
    "pte",
    "kk",
    "oy",
    "ab",
    "the",
}
NS = uuid.UUID("6f1c9a3e-2d4b-4e8a-9c71-0b5d3e2f8a10")


@dataclass(frozen=True)
class SourceRecord:
    """One entity as one system knows it."""

    vendor: str
    instance: str
    native_id: str
    name: str
    keys: dict[str, str] = field(default_factory=dict)  # strong identifiers
    country: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> str:
        return f"{self.vendor}/{self.instance}/{self.native_id}"


@dataclass(frozen=True)
class MatchEvidence:
    a: str
    b: str
    score: float
    reasons: tuple[str, ...]


@dataclass
class GoldenRecord:
    uecp_id: str
    kind: EntityKind
    name: str
    members: list[SourceRecord]
    keys: dict[str, str]
    evidence: list[MatchEvidence]

    def to_dict(self) -> dict[str, Any]:
        return {
            "uecp_id": self.uecp_id,
            "kind": self.kind,
            "name": self.name,
            "keys": self.keys,
            "source_refs": [
                {
                    "vendor": m.vendor,
                    "instance": m.instance,
                    "native_id": m.native_id,
                    "name": m.name,
                }
                for m in self.members
            ],
            "evidence": [asdict(e) for e in self.evidence],
        }


@dataclass
class Resolution:
    golden: list[GoldenRecord]
    review: list[MatchEvidence]

    def crosswalk(self) -> dict[str, str]:
        """Source ref -> golden id, for lookups during mapping."""
        return {m.ref: g.uecp_id for g in self.golden for m in g.members}

    def native_crosswalk(self, vendor: str) -> dict[str, str]:
        """native_id -> golden id for one source system (a mapping lookup table)."""
        return {
            m.native_id: g.uecp_id for g in self.golden for m in g.members if m.vendor == vendor
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "golden": [g.to_dict() for g in self.golden],
            "review": [asdict(r) for r in self.review],
            "summary": {
                "source_records": sum(len(g.members) for g in self.golden),
                "golden_records": len(self.golden),
                "merged": sum(1 for g in self.golden if len(g.members) > 1),
                "needs_review": len(self.review),
            },
        }


def normalise_name(name: str) -> str:
    s = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    s = re.sub(r"[^a-z0-9 ]+", " ", s.lower().replace("&", " and "))
    tokens = [t for t in s.split() if t not in LEGAL_SUFFIXES]
    return " ".join(tokens)


def _stem(t: str) -> str:
    for suf in ("ing", "es", "s"):
        if len(t) > 4 and t.endswith(suf):
            return t[: -len(suf)]
    return t


def name_similarity(a: str, b: str) -> float:
    """Max of token overlap (Dice, typo-tolerant per token) and whole-string similarity.

    Shared tokens must cover *both* names: "Acme" alone is not "Acme Industrial
    Valves" (Dice 0.5), while a typo such as "Industial" still matches.
    """
    na, nb = normalise_name(a), normalise_name(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    ta = [_stem(t) for t in na.split()]
    tb = [_stem(t) for t in nb.split()]
    unmatched = list(tb)
    shared = 0
    for t in ta:
        hit = next(
            (u for u in unmatched if u == t or SequenceMatcher(None, t, u).ratio() >= 0.85), None
        )
        if hit is not None:
            unmatched.remove(hit)
            shared += 1
    dice = 2 * shared / (len(ta) + len(tb))
    whole = SequenceMatcher(None, " ".join(ta), " ".join(tb)).ratio()
    return round(max(dice, whole), 3)


def _norm_key(kind: str, v: str) -> str:
    v = v.strip()
    if kind == "gtin":
        return v.lstrip("0")  # GTIN-12/13/14 of the same item differ only by padding
    if kind == "duns":
        return re.sub(r"\D", "", v)
    return v.upper()


def compare(kind: EntityKind, a: SourceRecord, b: SourceRecord) -> MatchEvidence:
    reasons: list[str] = []
    for k in STRONG_KEYS[kind]:
        va, vb = a.keys.get(k), b.keys.get(k)
        if va and vb:
            if _norm_key(k, va) == _norm_key(k, vb):
                return MatchEvidence(a.ref, b.ref, 1.0, (f"same {k}",))
            return MatchEvidence(a.ref, b.ref, 0.0, (f"different {k}",))
    score = name_similarity(a.name, b.name)
    reasons.append(f"name similarity {score:.2f}")
    if a.country and b.country:
        if a.country.upper() == b.country.upper():
            score = min(1.0, score + 0.03)
            reasons.append("same country")
        else:
            score *= 0.6
            reasons.append("different country")
    return MatchEvidence(a.ref, b.ref, round(score, 3), tuple(reasons))


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))

    def find(self, i: int) -> int:
        while self.p[i] != i:
            self.p[i] = self.p[self.p[i]]
            i = self.p[i]
        return i

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def _blocks(kind: EntityKind, records: list[SourceRecord]) -> set[tuple[int, int]]:
    """Candidate pairs: share a strong key, or a normalised-name token of 3+ chars."""
    index: dict[str, list[int]] = {}
    for i, r in enumerate(records):
        for k in STRONG_KEYS[kind]:
            if v := r.keys.get(k):
                index.setdefault(f"{k}:{_norm_key(k, v)}", []).append(i)
        for tok in set(normalise_name(r.name).split()):
            if len(tok) >= 3:
                index.setdefault(f"n:{tok}", []).append(i)
    pairs: set[tuple[int, int]] = set()
    for members in index.values():
        if len(members) > 200:  # very common token: too broad to be useful
            continue
        for x in range(len(members)):
            for y in range(x + 1, len(members)):
                pairs.add((members[x], members[y]))
    return pairs


def resolve(
    kind: EntityKind,
    records: list[SourceRecord],
    *,
    auto_merge: float = 0.92,
    review: float = 0.75,
    decisions: dict[tuple[str, str], bool] | None = None,
    existing: dict[str, str] | None = None,
) -> Resolution:
    """Group records into golden records. ``decisions`` maps a (ref, ref) pair,
    sorted, to a person's confirm (True) or reject (False)."""
    decided = {tuple(sorted(k)): v for k, v in (decisions or {}).items()}
    uf = _UnionFind(len(records))
    evidence: dict[tuple[int, int], MatchEvidence] = {}
    vetoes: set[tuple[int, int]] = set()
    queue: list[MatchEvidence] = []
    for i, j in sorted(_blocks(kind, records)):
        a, b = records[i], records[j]
        if a.vendor == b.vendor and a.instance == b.instance and a.native_id == b.native_id:
            uf.union(i, j)
            continue
        ev = compare(kind, a, b)
        human = decided.get(tuple(sorted((a.ref, b.ref))))
        if human is True:
            ev = MatchEvidence(ev.a, ev.b, 1.0, (*ev.reasons, "confirmed by a reviewer"))
        elif human is False or (ev.score == 0.0 and ev.reasons[0].startswith("different")):
            vetoes.add((i, j))
            continue
        if ev.score >= auto_merge:
            evidence[(i, j)] = ev
        elif ev.score >= review:
            queue.append(ev)
    # Merge strongest first and refuse merges that would join a vetoed pair.
    for (i, j), _ev in sorted(evidence.items(), key=lambda kv: -kv[1].score):
        ri, rj = uf.find(i), uf.find(j)
        if ri == rj:
            continue
        group_i = {x for x in range(len(records)) if uf.find(x) == ri}
        group_j = {x for x in range(len(records)) if uf.find(x) == rj}
        if any((min(x, y), max(x, y)) in vetoes for x in group_i for y in group_j):
            continue
        uf.union(i, j)

    groups: dict[int, list[int]] = {}
    for i in range(len(records)):
        groups.setdefault(uf.find(i), []).append(i)
    prefix = "pty" if kind == "party" else "sku"
    golden: list[GoldenRecord] = []
    for members in groups.values():
        recs = [records[i] for i in members]
        anchor = min(r.ref for r in recs)
        keys: dict[str, str] = {}
        for r in recs:
            for k, v in r.keys.items():
                keys.setdefault(k, v)
        # Prefer a properly cased name ("Acme Industrial Valves, Inc.") over ALL CAPS ERP text.
        names = sorted(
            (r.name for r in recs), key=lambda n: (n.isupper(), -len(normalise_name(n)), n)
        )
        merged_ev = [e for (i, j), e in evidence.items() if i in members and j in members]
        previous = sorted({existing[r.ref] for r in recs if existing and r.ref in existing})
        gid = previous[0] if previous else f"{prefix}_{uuid.uuid5(NS, f'{kind}|{anchor}').hex[:16]}"
        golden.append(
            GoldenRecord(
                uecp_id=gid,
                kind=kind,
                name=names[0],
                members=sorted(recs, key=lambda r: r.ref),
                keys=keys,
                evidence=merged_ev,
            )
        )
    golden.sort(key=lambda g: g.uecp_id)
    # Pairs already in the same golden record need no review.
    member_of = {m.ref: g.uecp_id for g in golden for m in g.members}
    pending = [q for q in queue if member_of[q.a] != member_of[q.b]]
    pending.sort(key=lambda q: (-q.score, q.a, q.b))
    return Resolution(golden, pending)
