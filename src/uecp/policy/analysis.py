"""Policy set analysis: parent/child conflicts (FR-B03) and impact preview."""

from __future__ import annotations

from datetime import date
from typing import Any

from uecp.policy.store import Policy, PolicySet

# For each rule type: the parameter, and whether a higher value is stricter.
STRICTNESS: dict[str, tuple[str, bool]] = {
    "margin_floor": ("min_margin_pct", True),
    "credit_ceiling": ("max_utilization_pct", False),
    "max_discount": ("max_discount_pct", False),
    "transfer_price_markup": ("min_markup_pct", True),
    "promo_margin_floor": ("min_net_margin_pct", True),
    "settlement_auto_clear": ("max_auto_clear_usd", False),
}


def _broader(a: Policy, b: Policy) -> bool:
    """True if ``a`` applies everywhere ``b`` does (a's scope is a subset of b's)."""
    return all(b.scope.get(k) == v for k, v in a.scope.items())


def _overlap(a: Policy, b: Policy) -> bool:
    """True if the two policies' effective date windows share at least one day."""
    a_from, a_to = a.effective_from or date.min, a.effective_to or date.max
    b_from, b_to = b.effective_from or date.min, b.effective_to or date.max
    return a_from <= b_to and b_from <= a_to


def find_conflicts(ps: PolicySet) -> list[dict[str, Any]]:
    """Warnings a policy owner should see before publishing.

    All applicable policies are evaluated together, so the strictest one wins.
    A narrower (child) policy that is looser than a broader (parent) policy of
    the same type therefore never takes effect: usually a mistake.
    """
    out: list[dict[str, Any]] = []
    for i, a in enumerate(ps.policies):
        for b in ps.policies[i + 1 :]:
            if a.object != b.object or a.type != b.type or not _overlap(a, b):
                continue
            if a.scope == b.scope:
                out.append(
                    {
                        "kind": "duplicate_scope",
                        "policies": [a.policy_id, b.policy_id],
                        "message": (
                            f"{a.policy_id} and {b.policy_id} are both {a.type} rules with the "
                            "same scope; only the stricter one has any effect."
                        ),
                    }
                )
                continue
            if a.type not in STRICTNESS:
                continue
            param, higher_is_stricter = STRICTNESS[a.type]
            for parent, child in ((a, b), (b, a)):
                if not _broader(parent, child):
                    continue
                if param not in parent.params or param not in child.params:
                    continue
                pv, cv = parent.num(param), child.num(param)
                looser = cv < pv if higher_is_stricter else cv > pv
                if looser:
                    out.append(
                        {
                            "kind": "shadowed_child",
                            "policies": [parent.policy_id, child.policy_id],
                            "message": (
                                f"{child.policy_id} ({param} {cv}) is looser than the broader "
                                f"{parent.policy_id} ({param} {pv}), so it never takes effect. "
                                "To grant an exception, narrow the parent's scope instead."
                            ),
                        }
                    )
    return out
