"""Tenant policy sets.

Phase 1 reads versioned JSON files from ``policies/tenants``. Phase 2 moves
this to Postgres with signed, versioned bundles produced by the compiler.
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# ALERT_ONLY: log only. AUTO_ADJUST: the firewall corrects the write.
# BLOCK_WITH_OVERRIDE: quarantine for approval. HARD_BLOCK: refuse.
Severity = Literal["ALERT_ONLY", "AUTO_ADJUST", "BLOCK_WITH_OVERRIDE", "HARD_BLOCK"]
PolicyType = Literal[
    "margin_floor",
    "credit_ceiling",
    "max_discount",
    "transfer_price_markup",
    "safety_stock_floor",
]
ObjectType = Literal["CommercialQuote", "StockTransfer"]
AutonomyLevel = Literal["L1", "L2", "L3"]


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str
    type: PolicyType
    object: ObjectType
    rule_name: str
    severity: Severity
    scope: dict[str, str] = Field(default_factory=dict)
    params: dict[str, float]
    approvers: list[str] = Field(default_factory=list)
    explanation: str = ""


class ToolAutonomy(BaseModel):
    """FR-D03: the most autonomy a tenant allows for one agent tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_level: AutonomyLevel = "L2"
    # Writes worth more than this drop from L3 to L2 (human approval).
    l3_max_value_usd: Decimal | None = None
    # Who approves an L2 draft that broke no policy.
    l2_approvers: list[str] = Field(default_factory=list)


class PolicySet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str
    version: int
    price_increment: Decimal = Decimal("0.05")
    # NFR-02: what to do if the policy engine is unreachable.
    fail_mode: Literal["closed", "open"] = "closed"
    policies: list[Policy]
    # Agent tools the MCP gateway knows, keyed by tool name. Unknown tools are refused.
    tools: dict[str, ToolAutonomy] = Field(default_factory=dict)

    def by_id(self, policy_id: str) -> Policy:
        for p in self.policies:
            if p.policy_id == policy_id:
                return p
        raise KeyError(policy_id)

    def opa_input(self) -> list[dict[str, Any]]:
        return [
            p.model_dump(
                include={"policy_id", "type", "object", "rule_name", "severity", "scope", "params"}
            )
            for p in self.policies
        ]


def sha256_ref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FilePolicyStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._rego_ref = self._hash_rego(root / "uecp")

    @staticmethod
    def _hash_rego(rego_dir: Path) -> str:
        h = hashlib.sha256()
        for f in sorted(rego_dir.rglob("*.rego")):
            if f.name.endswith("_test.rego"):
                continue
            h.update(f.relative_to(rego_dir).as_posix().encode())
            h.update(b"\0")
            h.update(f.read_bytes())
        return "sha256:" + h.hexdigest()

    @property
    def rego_ref(self) -> str:
        """Content hash of the deployed Rego rule bundle."""
        return self._rego_ref

    def load(self, tenant_id: str) -> PolicySet:
        path = self.root / "tenants" / f"{tenant_id}.json"
        if not path.is_file() or path.parent.resolve() != (self.root / "tenants").resolve():
            raise KeyError(tenant_id)
        return PolicySet.model_validate(json.loads(path.read_text()))
