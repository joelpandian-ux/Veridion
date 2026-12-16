"""Deterministic compiler: IR -> policy entries, checks, tests and explanations (FR-B02).

Nothing here calls a model. Every rule the LLM proposed is checked against
the source document before it can become a policy:

* its quote must appear in the document (grounding);
* its threshold must appear in that quote (no invented numbers);
* its type, severity, dates and scope must make sense.

A rule that fails a check is reported with the reason and left out. Rules
that pass become policy entries in the tenant's existing rule types, with a
plain-English explanation and generated boundary tests that are run through
OPA before anyone is asked to sign off.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from uecp.compiler.ir import ExtractedRule, Extraction
from uecp.policy import OpaClient, Policy, PolicySet

# rule type -> (canonical object, parameter name, allowed threshold range)
RULE_TYPES: dict[str, tuple[str, str | None, tuple[float, float]]] = {
    "margin_floor": ("CommercialQuote", "min_margin_pct", (0, 100)),
    "credit_ceiling": ("CommercialQuote", "max_utilization_pct", (0, 1000)),
    "max_discount": ("CommercialQuote", "max_discount_pct", (0, 100)),
    "transfer_price_markup": ("StockTransfer", "min_markup_pct", (0, 100)),
    "safety_stock_floor": ("StockTransfer", None, (0, 0)),
}
SCOPE_KEYS = ("brand_code", "channel", "uecp_entity_id", "jurisdiction", "actor_type")
TYPE_CODES = {
    "margin_floor": "MARGIN",
    "credit_ceiling": "CREDIT",
    "max_discount": "DISC",
    "transfer_price_markup": "TP",
    "safety_stock_floor": "STOCK",
}


@dataclass
class Issue:
    level: str  # "error" leaves the rule out; "warning" needs a reviewer's eye
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"level": self.level, "code": self.code, "message": self.message}


@dataclass
class CompiledRule:
    index: int
    ir: ExtractedRule
    issues: list[Issue] = field(default_factory=list)
    policy: Policy | None = None
    replaces: str | None = None
    tests: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.policy is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "extracted": self.ir.model_dump(),
            "issues": [i.to_dict() for i in self.issues],
            "policy": self.policy.model_dump(mode="json") if self.policy else None,
            "replaces": self.replaces,
            "tests": self.tests,
        }


def _norm(s: str) -> str:
    s = s.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    s = s.replace("–", "-").replace("—", "-").replace(" ", " ")
    return re.sub(r"\s+", " ", s).strip().lower()


def _number_in(text: str, value: float) -> bool:
    """True if ``value`` is written in ``text`` (22, 22.0, 22.5, "22 percent" all count)."""
    numbers = re.finditer(r"(?<![\d.])(\d+(?:\.\d+)?)", text)
    return any(float(m.group(1)) == value for m in numbers)


def _parse_date(s: str | None, what: str, issues: list[Issue]) -> date | None:
    if not s:
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        issues.append(Issue("error", "bad_date", f"{what} {s!r} is not a YYYY-MM-DD date"))
        return None


def _explain(ir: ExtractedRule, obj: str) -> str:
    where = ", ".join(f"{k} {getattr(ir, k)}" for k in SCOPE_KEYS if getattr(ir, k)) or "all"
    subject = "quotes" if obj == "CommercialQuote" else "intercompany stock transfers"
    t = f"{ir.threshold_pct:g}" if ir.threshold_pct is not None else ""
    what = {
        "margin_floor": f"must keep at least {t}% gross margin",
        "credit_ceiling": f"may not push a customer above {t}% of their credit limit",
        "max_discount": f"may not discount any line more than {t}% off list",
        "transfer_price_markup": f"must be priced at least {t}% above standard cost",
        "safety_stock_floor": "may not leave the supplying plant below safety stock",
    }[ir.rule_type]
    then = {
        "HARD_BLOCK": "Otherwise the write is refused.",
        "BLOCK_WITH_OVERRIDE": (
            f"Otherwise it needs approval from {', '.join(ir.approvers)}."
            if ir.approvers
            else "Otherwise it needs approval."
        ),
        "AUTO_ADJUST": "Otherwise the price is raised automatically.",
        "ALERT_ONLY": "Otherwise it is reported but allowed.",
    }[ir.severity]
    when = ""
    if ir.effective_from or ir.effective_to:
        when = f" In effect {ir.effective_from or 'now'} to {ir.effective_to or 'further notice'}."
    scope_text = "All" if where == "all" else f"For {where}:"
    return f"{scope_text} {subject} {what}. {then}{when}"


def _policy_id(rule_type: str, scope: dict[str, str]) -> str:
    key = rule_type + "|" + "|".join(f"{k}={scope[k]}" for k in sorted(scope))
    return f"POL-CMP-{TYPE_CODES[rule_type]}-{hashlib.sha256(key.encode()).hexdigest()[:6].upper()}"


def compile_rule(
    index: int,
    ir: ExtractedRule,
    text: str,
    current: PolicySet,
    vocabulary: dict[str, list[str]],
    source: dict[str, str],
) -> CompiledRule:
    out = CompiledRule(index, ir)
    issues = out.issues
    norm_text = _norm(text)
    quote = _norm(ir.source_quote)

    if not quote or quote not in norm_text:
        issues.append(
            Issue("error", "not_grounded", "the quoted text does not appear in the document")
        )
    if ir.rule_type == "unsupported":
        issues.append(
            Issue("error", "unsupported_rule", "no enforceable rule type fits this statement yet")
        )
        return out

    obj, param, (lo, hi) = RULE_TYPES[ir.rule_type]
    params: dict[str, float] = {}
    if param:
        if ir.threshold_pct is None:
            issues.append(Issue("error", "missing_threshold", "this rule type needs a percentage"))
        elif not lo <= ir.threshold_pct <= hi:
            issues.append(
                Issue("error", "threshold_out_of_range", f"{ir.threshold_pct}% is not plausible")
            )
        elif not _number_in(ir.source_quote, ir.threshold_pct):
            issues.append(
                Issue(
                    "error",
                    "threshold_not_in_source",
                    f"{ir.threshold_pct} does not appear in the quoted text",
                )
            )
        else:
            params[param] = ir.threshold_pct
    if ir.severity == "AUTO_ADJUST" and ir.rule_type != "transfer_price_markup":
        issues.append(
            Issue("error", "bad_severity", "only transfer pricing can be adjusted automatically")
        )
    start = _parse_date(ir.effective_from, "effective_from", issues)
    end = _parse_date(ir.effective_to, "effective_to", issues)
    if start and end and end < start:
        issues.append(Issue("error", "bad_dates", "effective_to is before effective_from"))

    scope = {k: str(getattr(ir, k)) for k in SCOPE_KEYS if getattr(ir, k)}
    if obj == "StockTransfer" and scope:
        # Stock transfers carry plant context, not brand/channel/entity; such a
        # scope would silently never match.
        issues.append(
            Issue(
                "error",
                "scope_not_supported",
                f"{ir.rule_type} rules cannot be limited by {', '.join(scope)} yet",
            )
        )
    for k, v in scope.items():
        known = vocabulary.get(k)
        if known and v not in known:
            issues.append(
                Issue("warning", "unknown_code", f"{k} {v!r} is not a code this tenant uses yet")
            )
    if ir.severity == "BLOCK_WITH_OVERRIDE" and not ir.approvers:
        issues.append(
            Issue(
                "warning",
                "no_approvers",
                "needs approval but names no approver; tickets go to the tool's fallback approvers",
            )
        )
    for e in ir.exceptions:
        issues.append(
            Issue("warning", "exception_not_enforced", f"not enforced, review by hand: {e}")
        )
    if ir.confidence != "high":
        issues.append(
            Issue("warning", "low_confidence", f"extraction confidence is {ir.confidence}")
        )

    if any(i.level == "error" for i in issues):
        return out

    existing = next(
        (
            p
            for p in current.policies
            if p.type == ir.rule_type and p.object == obj and p.scope == scope
        ),
        None,
    )
    policy_id = existing.policy_id if existing else _policy_id(ir.rule_type, scope)
    out.replaces = existing.policy_id if existing else None
    out.policy = Policy(
        policy_id=policy_id,
        type=ir.rule_type,
        object=obj,
        rule_name=ir.title,
        severity=ir.severity,
        scope=scope,
        params=params,
        approvers=list(ir.approvers),
        explanation=_explain(ir, obj),
        effective_from=start,
        effective_to=end,
        source={**source, "quote": ir.source_quote},
    )
    return out


# ------------------------------------------------------------ generated tests
def _boundary_cases(p: Policy) -> list[tuple[str, dict[str, Any], bool]]:
    """(name, simulation, should_violate) pairs either side of the threshold."""
    if p.type == "safety_stock_floor":
        return [
            (
                "stays above safety stock",
                {"supplying_qty_after": 600, "supplying_safety_stock": 500},
                False,
            ),
            (
                "drops below safety stock",
                {"supplying_qty_after": 400, "supplying_safety_stock": 500},
                True,
            ),
        ]
    field_name, param = {
        "margin_floor": ("projected_gross_margin_pct", "min_margin_pct"),
        "credit_ceiling": ("credit_utilization_pct", "max_utilization_pct"),
        "max_discount": ("max_line_discount_pct", "max_discount_pct"),
        "transfer_price_markup": ("transfer_markup_pct", "min_markup_pct"),
    }[p.type]
    t = p.params[param]
    lower_violates = p.type in ("margin_floor", "transfer_price_markup")
    return [
        (f"{field_name} = {t} (at the limit)", {field_name: t}, False),
        (f"{field_name} = {round(t - 0.01, 2)}", {field_name: round(t - 0.01, 2)}, lower_violates),
        (
            f"{field_name} = {round(t + 0.01, 2)}",
            {field_name: round(t + 0.01, 2)},
            not lower_violates,
        ),
    ]


def run_generated_tests(opa: OpaClient, p: Policy) -> list[dict[str, Any]]:
    """Evaluate the compiled policy alone on boundary inputs through the real Rego."""
    from uecp.firewall.service import OPA_PACKAGE

    results = []
    single = [
        p.model_dump(
            include={"policy_id", "type", "object", "rule_name", "severity", "scope", "params"}
        )
    ]
    for name, sim, should_violate in _boundary_cases(p):
        opa_input = {
            "object": p.object,
            "context": dict(p.scope),
            "simulation": sim,
            "policies": single,
        }
        try:
            res = opa.evaluate(OPA_PACKAGE, opa_input)
            violated = any(v["policy_id"] == p.policy_id for v in res.get("violations", []))
            passed = violated == should_violate
            err = None
        except Exception as exc:  # noqa: BLE001 - reported as a failed test
            violated, passed, err = False, False, str(exc)
        results.append(
            {
                "case": name,
                "expect_violation": should_violate,
                "violated": violated,
                "passed": passed,
                **({"error": err} if err else {}),
            }
        )
    return results


# ------------------------------------------------------------------ top level
@dataclass
class CompileResult:
    rules: list[CompiledRule]
    unsupported_statements: list[str]
    draft: PolicySet

    @property
    def compiled(self) -> list[CompiledRule]:
        return [r for r in self.rules if r.ok]

    def summary(self) -> dict[str, int]:
        return {
            "extracted": len(self.rules),
            "compiled": len(self.compiled),
            "rejected": len(self.rules) - len(self.compiled),
            "warnings": sum(1 for r in self.compiled for i in r.issues if i.level == "warning"),
            "tests_failed": sum(1 for r in self.compiled for t in r.tests if not t["passed"]),
        }


def vocabulary_for(
    current: PolicySet, extra: dict[str, list[str]] | None = None
) -> dict[str, list[str]]:
    vocab: dict[str, set[str]] = {k: set() for k in SCOPE_KEYS}
    vocab["actor_type"] |= {"HUMAN", "AI_AGENT"}
    for p in current.policies:
        for k, v in p.scope.items():
            vocab.setdefault(k, set()).add(v)
    for k, vs in (extra or {}).items():
        vocab.setdefault(k, set()).update(vs)
    return {k: sorted(v) for k, v in vocab.items()}


def compile_extraction(
    extraction: Extraction,
    text: str,
    current: PolicySet,
    source: dict[str, str],
    opa: OpaClient | None = None,
    vocabulary: dict[str, list[str]] | None = None,
    today: date | None = None,
) -> CompileResult:
    vocab = vocabulary or vocabulary_for(current)
    rules = [
        compile_rule(i, ir, text, current, vocab, source) for i, ir in enumerate(extraction.rules)
    ]
    # Two extracted rules for the same type and scope: keep the first, flag the rest.
    seen: dict[str, int] = {}
    for r in rules:
        if r.policy is None:
            continue
        if r.policy.policy_id in seen:
            r.issues.append(
                Issue(
                    "error",
                    "duplicate_in_document",
                    f"rule {seen[r.policy.policy_id]} already covers this type and scope",
                )
            )
            r.policy = None
            r.replaces = None
        else:
            seen[r.policy.policy_id] = r.index
    if opa is not None:
        for r in rules:
            if r.policy is not None:
                r.tests = run_generated_tests(opa, r.policy)
    # A replacement that only starts in the future must not switch the current
    # rule off before then: the current rule is kept until the day before, and
    # the new one is added beside it under a dated id.
    today = today or datetime.now(UTC).date()
    kept: dict[str, Policy] = {}
    for r in rules:
        p = r.policy
        if p is None or r.replaces is None or not (p.effective_from and p.effective_from > today):
            continue
        old = current.by_id(r.replaces)
        until = p.effective_from - timedelta(days=1)
        if old.effective_to is None or old.effective_to > until:
            kept[old.policy_id] = old.model_copy(update={"effective_to": until})
        r.policy = p.model_copy(update={"policy_id": f"{p.policy_id}-{p.effective_from}"})
        r.issues.append(
            Issue(
                "warning",
                "supersedes_later",
                f"{old.policy_id} stays in force until {until}; this rule takes over on "
                f"{p.effective_from}",
            )
        )
    compiled = {r.policy.policy_id: r.policy for r in rules if r.policy is not None}
    merged = [compiled.pop(p.policy_id, kept.get(p.policy_id, p)) for p in current.policies] + list(
        compiled.values()
    )
    draft = current.model_copy(update={"policies": merged})
    return CompileResult(rules, list(extraction.unsupported_statements), draft)
