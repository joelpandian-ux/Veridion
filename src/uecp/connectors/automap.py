"""Suggested field mappings from a source schema to the canonical quote (FR-A02).

Two proposers:

* ``suggest_rules`` - deterministic: normalised name similarity against a
  synonym list for each canonical field, plus a type check against sample
  values. Always available, no data leaves the process.
* ``ClaudeMapper`` - asks Claude for a mapping with a confidence per field,
  using only field names, types and *tokenized or truncated* sample values.

Every suggestion carries a confidence and the reason. Nothing is applied until
a person confirms it (the console shows suggestions as an editable spec), so a
wrong guess costs a click, not a bad report.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
from typing import Any, Literal

from pydantic import BaseModel, Field

from uecp.connectors.base import SourceField
from uecp.connectors.spec import ConnectorSpec, FieldMapping

Kind = Literal["string", "number", "date", "boolean", "id", "reference"]


@dataclass(frozen=True)
class Target:
    path: str
    kind: str
    synonyms: tuple[str, ...]
    transform: str | None = None
    lookup_hint: str | None = None  # set when CRMs usually lack the value
    required: bool = True


# Canonical CommercialQuote fields a source can feed, with common source names.
TARGETS: tuple[Target, ...] = (
    Target("source_system.native_id", "id", ("id", "quote id", "quote number", "name", "ref")),
    Target("source_system.instance", "string", ("instance", "org", "org id"), required=False),
    Target("legal_entity.uecp_entity_id", "string", ("legal entity", "company", "entity")),
    Target("legal_entity.currency", "string", ("currency", "currency iso code", "currency id")),
    Target("legal_entity.jurisdiction", "string", ("jurisdiction", "country", "state")),
    Target("brand_context.brand_code", "string", ("brand", "brand code", "product family")),
    Target("brand_context.channel", "string", ("channel", "sales channel", "segment", "team")),
    Target(
        "counterparty.uecp_party_id", "id", ("account id", "customer id", "partner id", "account")
    ),
    Target(
        "counterparty.credit_limit_usd",
        "number",
        ("credit limit", "credit limit usd", "credit line"),
        "TO_DECIMAL",
        "CREDIT_LIMIT_USD",
    ),
    Target(
        "counterparty.current_ar_exposure_usd",
        "number",
        ("ar exposure", "open receivables", "ar balance", "outstanding", "credit used"),
        "TO_DECIMAL",
        "AR_EXPOSURE_USD",
    ),
    Target(
        "line_items[].uecp_sku_id",
        "string",
        ("product code", "sku", "product", "item", "material", "default code"),
        "TRIM",
    ),
    Target("line_items[].qty", "number", ("quantity", "qty", "product uom qty"), "TO_DECIMAL"),
    Target(
        "line_items[].list_unit_price",
        "number",
        ("list price", "list unit price", "unit list price", "msrp"),
        "TO_DECIMAL",
    ),
    Target(
        "line_items[].proposed_unit_price",
        "number",
        ("unit price", "sales price", "net price", "price unit", "price"),
        "TO_DECIMAL",
    ),
    Target(
        "line_items[].discount_pct",
        "number",
        ("discount", "discount pct", "discount percent"),
        "TO_DECIMAL",
        required=False,
    ),
    Target(
        "line_items[].erp_landed_cost_unit",
        "number",
        ("landed cost", "standard cost", "unit cost", "cost"),
        "TO_DECIMAL",
        "STANDARD_COST_USD",
    ),
    Target(
        "actor_context.actor_type",
        "boolean",
        ("created by agent", "is agent", "ai generated", "automated"),
        "BOOL_TO_ACTOR_TYPE",
    ),
    Target("actor_context.agent_id", "string", ("agent id", "agent", "bot"), required=False),
    Target(
        "actor_context.user_id",
        "string",
        ("owner", "owner id", "user id", "salesperson"),
        required=False,
    ),
)

TARGET_BY_PATH = {t.path: t for t in TARGETS}
COMPATIBLE: dict[str, set[str]] = {
    "id": {"id", "string", "reference", "number"},
    "string": {"string", "id", "reference"},
    "number": {"number"},
    "date": {"date", "string"},
    "boolean": {"boolean", "string"},
}


def _norm(name: str) -> str:
    s = re.sub(r"__c$", "", name)  # Salesforce custom field suffix
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s)
    s = re.sub(r"[^a-zA-Z0-9]+", " ", s).lower().strip()
    return s


def _leaf(name: str) -> str:
    """Last segment of a dotted path, plus the parent when the leaf is generic."""
    parts = name.split(".")
    leaf = parts[-1]
    if len(parts) > 1 and _norm(leaf) in {"id", "name", "code", "display name"}:
        return f"{parts[-2]} {leaf}"
    return leaf


@dataclass(frozen=True)
class Suggestion:
    target: str
    source: str | None
    confidence: float
    reason: str
    transform: str | None = None
    lookup_table: str | None = None
    proposer: str = "rules"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _score(field: SourceField, target: Target, is_line: bool) -> tuple[float, str]:
    name = _norm(_leaf(field.name))
    best, why = 0.0, ""
    for syn in target.synonyms:
        if name == syn:
            r = 1.0
        elif name.endswith(" " + syn) or name.startswith(syn + " "):
            r = 0.85
        else:
            r = SequenceMatcher(None, name, syn).ratio() * 0.8
        if r > best:
            best, why = r, f"name '{field.name}' ~ '{syn}'"
    if target.kind not in ("id",) and field.type not in COMPATIBLE.get(target.kind, {field.type}):
        best *= 0.4
        why += f"; type {field.type} != {target.kind}"
    # Line targets should come from child fields and header targets from the parent.
    target_is_line = target.path.startswith("line_items[]")
    if is_line != target_is_line:
        best *= 0.5
        why += "; header/line level differs"
    return round(best, 2), why


def suggest_rules(
    fields: list[SourceField],
    line_prefixes: tuple[str, ...] = (),
    threshold: float = 0.6,
) -> list[Suggestion]:
    """Best source field for each canonical target, by name and type.

    ``line_prefixes`` names child relations (``QuoteLineItems.``, ``order_line.``)
    so line-level targets prefer child fields.
    """
    taken: set[str] = set()
    pairs: list[tuple[float, Target, SourceField, str]] = []
    for t in TARGETS:
        for f in fields:
            is_line = any(f.name.startswith(p) for p in line_prefixes)
            s, why = _score(f, t, is_line)
            pairs.append((s, t, f, why))
    pairs.sort(key=lambda p: (-p[0], p[1].path, p[2].name))
    chosen: dict[str, Suggestion] = {}
    for s, t, f, why in pairs:
        if t.path in chosen or f.name in taken or s < threshold:
            continue
        chosen[t.path] = Suggestion(t.path, f.name, s, why, t.transform)
        taken.add(f.name)
    out: list[Suggestion] = []
    for t in TARGETS:
        if t.path in chosen:
            out.append(chosen[t.path])
        elif t.lookup_hint:
            out.append(
                Suggestion(
                    t.path,
                    None,
                    0.0,
                    f"no source field found; supply it from the ERP with lookup table "
                    f"{t.lookup_hint} keyed by a source field",
                    t.transform,
                    t.lookup_hint,
                )
            )
        else:
            out.append(Suggestion(t.path, None, 0.0, "no source field found"))
    return out


def draft_spec(
    adapter_id: str,
    source_object: str,
    suggestions: list[Suggestion],
    group_by: str | None = None,
    cursor_field: str | None = None,
    min_confidence: float = 0.6,
) -> ConnectorSpec:
    """A spec from confident suggestions; the rest are left for a person to fill."""
    mappings = [
        FieldMapping(
            source=s.source,
            target=s.target,
            transform=s.transform,
            lookup_table=s.lookup_table,
            required=TARGET_BY_PATH[s.target].required if s.target in TARGET_BY_PATH else True,
        )
        for s in suggestions
        if s.source and s.confidence >= min_confidence
    ]
    return ConnectorSpec(
        adapter_id=adapter_id,
        canonical_target="CommercialQuote",
        source_object=source_object,
        group_by=group_by,
        cursor_field=cursor_field,
        field_mappings=mappings,
    )


# --------------------------------------------------------------------- Claude
class _ProposedMapping(BaseModel):
    target: str
    source: str | None = Field(description="Exact source field name, or null if none fits")
    transform: str | None = None
    confidence: float = Field(ge=0, le=1)
    reason: str


class _Proposal(BaseModel):
    mappings: list[_ProposedMapping]


MAPPER_PROMPT = """You map fields from an enterprise system (CRM or ERP) to a canonical \
commercial quote schema. For each canonical target, choose the one source field whose \
meaning matches, or null when none does. Do not guess from position or invent fields: \
the source must be one of the listed names exactly. Choose a transform only from the \
allowed list. Give a confidence from 0 to 1 and a one-line reason. Lower the confidence \
when the name matches but the sample values do not look right."""


def _sample_preview(values: list[Any]) -> list[str]:
    # Never send full values: truncate so names/emails/IDs are not disclosed.
    return [str(v)[:12] for v in values[:3] if v not in (None, "")]


class ClaudeMapper:
    """Mapping proposals from Claude. Needs ANTHROPIC_API_KEY at runtime."""

    def __init__(self, model: str = "claude-opus-5-5", client: Any = None) -> None:
        self.model = model
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic()
        return self._client

    def propose(
        self,
        fields: list[SourceField],
        samples: list[dict[str, Any]],
        tokenized: set[str] | None = None,
    ) -> list[Suggestion]:
        from uecp.connectors.transforms import TRANSFORMS

        hidden = tokenized or set()
        schema = [
            {
                "name": f.name,
                "type": f.type,
                "samples": []
                if f.name in hidden
                else _sample_preview([r.get(f.name) for r in samples]),
            }
            for f in fields
        ]
        targets = [{"path": t.path, "type": t.kind} for t in TARGETS]
        user = (
            f"Allowed transforms: {sorted(TRANSFORMS)}\n\n"
            f"Canonical targets:\n{json.dumps(targets)}\n\n"
            f"Source fields:\n{json.dumps(schema)}"
        )
        resp = self._get_client().messages.parse(
            model=self.model,
            max_tokens=8000,
            system=MAPPER_PROMPT,
            messages=[{"role": "user", "content": user}],
            output_format=_Proposal,
        )
        if resp.stop_reason in ("refusal", "max_tokens") or resp.parsed_output is None:
            raise RuntimeError(f"mapping proposal failed: stop_reason={resp.stop_reason}")
        names = {f.name for f in fields}
        out: list[Suggestion] = []
        for m in resp.parsed_output.mappings:
            if m.target not in TARGET_BY_PATH:
                continue
            src = m.source if m.source in names else None
            transform = m.transform if m.transform in TRANSFORMS else None
            out.append(
                Suggestion(
                    m.target,
                    src,
                    m.confidence if src else 0.0,
                    m.reason,
                    transform,
                    proposer="claude",
                )
            )
        return out


def merge(rules: list[Suggestion], model: list[Suggestion]) -> list[Suggestion]:
    """Keep agreement at max confidence; on disagreement keep the higher, flagged."""
    by_target = {s.target: s for s in model}
    out: list[Suggestion] = []
    for r in rules:
        m = by_target.get(r.target)
        if m is None or m.source is None:
            out.append(r)
        elif r.source == m.source:
            out.append(
                Suggestion(
                    r.target,
                    r.source,
                    max(r.confidence, m.confidence),
                    f"rules and Claude agree: {m.reason}",
                    r.transform or m.transform,
                    r.lookup_table,
                    "rules+claude",
                )
            )
        else:
            pick = m if m.confidence > r.confidence else r
            other = r if pick is m else m
            out.append(
                Suggestion(
                    pick.target,
                    pick.source,
                    round(min(pick.confidence, 0.59), 2),
                    f"{pick.reason} (disagrees with {other.proposer}: {other.source}); "
                    "needs confirmation",
                    pick.transform,
                    pick.lookup_table,
                    pick.proposer,
                )
            )
    return out
