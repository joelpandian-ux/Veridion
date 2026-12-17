"""Tenant policy sets.

Phase 1 reads versioned JSON files from ``policies/tenants``. Phase 2 moves
this to Postgres with signed, versioned bundles produced by the compiler.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from uecp import db

# ALERT_ONLY: log only. AUTO_ADJUST: the firewall corrects the write.
# BLOCK_WITH_OVERRIDE: quarantine for approval. HARD_BLOCK: refuse.
Severity = Literal["ALERT_ONLY", "AUTO_ADJUST", "BLOCK_WITH_OVERRIDE", "HARD_BLOCK"]
PolicyType = Literal[
    "margin_floor",
    "credit_ceiling",
    "max_discount",
    "transfer_price_markup",
    "safety_stock_floor",
    # Retail pack
    "promo_margin_floor",
    "map_floor",
    "settlement_auto_clear",
    # Manufacturing pack
    "eco_stock_burn",
    # Healthcare pack
    "recalled_lot_block",
    "vendor_credential_valid",
    "phi_egress_redaction",
]
ObjectType = Literal[
    "CommercialQuote",
    "StockTransfer",
    "PromotionPublish",
    "SettlementVariance",
    "EngineeringChange",
    "SupplyOrder",
    "PatientDataEgress",
]
AutonomyLevel = Literal["L1", "L2", "L3"]


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str
    type: PolicyType
    object: ObjectType
    rule_name: str
    severity: Severity
    scope: dict[str, str] = Field(default_factory=dict)
    # Thresholds are numbers; a few rule types also take a list of codes
    # (e.g. settlement_auto_clear.auto_clear_causes).
    params: dict[str, float | list[str]]
    approvers: list[str] = Field(default_factory=list)
    explanation: str = ""
    # Inclusive dates (UTC). Outside them the policy is kept but not enforced.
    effective_from: date | None = None
    effective_to: date | None = None
    # Where the rule came from when the policy compiler produced it.
    source: dict[str, str] | None = None

    def num(self, key: str) -> float:
        """A numeric parameter (raises if the parameter is a list)."""
        v = self.params[key]
        if isinstance(v, list):
            raise TypeError(f"{self.policy_id}.params.{key} is not a number")
        return float(v)

    def in_effect(self, on: date) -> bool:
        if self.effective_from and on < self.effective_from:
            return False
        return not (self.effective_to and on > self.effective_to)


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
    # People who may decide any ticket from Slack (the console uses the
    # approval_admin role instead, which Slack clicks cannot carry).
    approval_admins: list[str] = Field(default_factory=list)
    # Data residency: the region this tenant's data must stay in (e.g. "us",
    # "eu"). A node started with UECP_REGION refuses tenants of other regions.
    region: str | None = None

    def by_id(self, policy_id: str) -> Policy:
        for p in self.policies:
            if p.policy_id == policy_id:
                return p
        raise KeyError(policy_id)

    def opa_input(self, on: date | None = None) -> list[dict[str, Any]]:
        """Policies in effect on ``on`` (default: today, UTC), shaped for OPA."""
        day = on or datetime.now(UTC).date()
        return [
            p.model_dump(
                include={"policy_id", "type", "object", "rule_name", "severity", "scope", "params"}
            )
            for p in self.policies
            if p.in_effect(day)
        ]


def hash_rego(rego_dir: Path) -> str:
    """Content hash of the deployed Rego rule bundle (test files excluded)."""
    h = hashlib.sha256()
    for f in sorted(rego_dir.rglob("*.rego")):
        if f.name.endswith("_test.rego"):
            continue
        h.update(f.relative_to(rego_dir).as_posix().encode())
        h.update(b"\0")
        h.update(f.read_bytes())
    return "sha256:" + h.hexdigest()


def content_hash(content: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


class PolicyVersion(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: str
    version: int
    content_hash: str
    published_by: str
    published_at: str
    note: str | None = None
    active: bool


class PolicyConflictError(ValueError):
    pass


def _validate_draft(tenant_id: str, draft: dict[str, Any]) -> dict[str, Any]:
    """Validate a draft policy set and return its canonical content (without version)."""
    body = {k: v for k, v in draft.items() if k not in ("version", "tenant_id", "rego_ref")}
    ps = PolicySet.model_validate({**body, "tenant_id": tenant_id, "version": 0})
    ids = [p.policy_id for p in ps.policies]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise PolicyConflictError(f"duplicate policy_id: {', '.join(dupes)}")
    content: dict[str, Any] = ps.model_dump(mode="json", exclude={"tenant_id", "version"})
    if content.get("region") is None:
        content.pop("region", None)  # keeps content hashes of pre-residency sets unchanged
    return content


class PolicyRepository(Protocol):
    @property
    def rego_ref(self) -> str: ...

    def load(self, tenant_id: str) -> PolicySet:
        """Active policy set; raise KeyError if the tenant has none."""
        ...

    def publish(
        self, tenant_id: str, draft: dict[str, Any], published_by: str, note: str | None = None
    ) -> PolicyVersion:
        """Validate, store as the next version and make it active."""
        ...

    def versions(self, tenant_id: str) -> list[PolicyVersion]: ...

    def activate(self, tenant_id: str, version: int) -> PolicyVersion: ...


class FilePolicyStore:
    """Seeds from ``policies/tenants/*.json``; published versions live in memory.

    For tests and local demos. Use ``PostgresPolicyStore`` for anything durable.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self._rego_ref = hash_rego(root / "uecp")
        self._versions: dict[str, list[tuple[PolicyVersion, dict[str, Any]]]] = {}
        self._lock = threading.Lock()

    @property
    def rego_ref(self) -> str:
        return self._rego_ref

    def _seed(self, tenant_id: str) -> list[tuple[PolicyVersion, dict[str, Any]]]:
        if tenant_id not in self._versions:
            data = read_seed(self.root, tenant_id)
            if data is None:
                raise KeyError(tenant_id)
            content = _validate_draft(tenant_id, data)
            v = PolicyVersion(
                tenant_id=tenant_id,
                version=int(data.get("version", 1)),
                content_hash=content_hash(content),
                published_by="seed:file",
                published_at=_now(),
                active=True,
            )
            self._versions[tenant_id] = [(v, content)]
        return self._versions[tenant_id]

    def load(self, tenant_id: str) -> PolicySet:
        with self._lock:
            for v, content in self._seed(tenant_id):
                if v.active:
                    return PolicySet.model_validate(
                        {**content, "tenant_id": tenant_id, "version": v.version}
                    )
        raise KeyError(tenant_id)

    def publish(
        self, tenant_id: str, draft: dict[str, Any], published_by: str, note: str | None = None
    ) -> PolicyVersion:
        content = _validate_draft(tenant_id, draft)
        with self._lock:
            try:
                rows = self._seed(tenant_id)
            except KeyError:
                rows = self._versions.setdefault(tenant_id, [])
            nxt = max((v.version for v, _ in rows), default=0) + 1
            rows[:] = [(v.model_copy(update={"active": False}), c) for v, c in rows]
            v = PolicyVersion(
                tenant_id=tenant_id,
                version=nxt,
                content_hash=content_hash(content),
                published_by=published_by,
                published_at=_now(),
                note=note,
                active=True,
            )
            rows.append((v, content))
            return v

    def versions(self, tenant_id: str) -> list[PolicyVersion]:
        with self._lock:
            try:
                return sorted((v for v, _ in self._seed(tenant_id)), key=lambda v: -v.version)
            except KeyError:
                return []

    def activate(self, tenant_id: str, version: int) -> PolicyVersion:
        with self._lock:
            rows = self._seed(tenant_id)
            if version not in {v.version for v, _ in rows}:
                raise KeyError(version)
            rows[:] = [(v.model_copy(update={"active": v.version == version}), c) for v, c in rows]
            return next(v for v, _ in rows if v.version == version)


def read_seed(root: Path, tenant_id: str) -> dict[str, Any] | None:
    tenants = (root / "tenants").resolve()
    path = (tenants / f"{tenant_id}.json").resolve()
    if path.parent != tenants or not path.is_file():
        return None
    data: dict[str, Any] = json.loads(path.read_text())
    return data


class PostgresPolicyStore:
    """Durable, versioned policy sets. Seeds a tenant from its JSON file on first use."""

    def __init__(self, dsn: str, root: Path, seed_from_files: bool = True) -> None:
        self.dsn = dsn
        self.root = root
        self.seed_from_files = seed_from_files
        self._rego_ref = hash_rego(root / "uecp")

    @property
    def rego_ref(self) -> str:
        return self._rego_ref

    def load(self, tenant_id: str) -> PolicySet:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                "SELECT version, content FROM policy_sets WHERE tenant_id = %s AND active",
                (tenant_id,),
            ).fetchone()
        if row is None:
            seed = read_seed(self.root, tenant_id) if self.seed_from_files else None
            if seed is None:
                raise KeyError(tenant_id)
            # Several workers can see an empty tenant at once; only the first seeds it.
            self._publish(
                tenant_id, seed, "seed:file", "imported from policies/tenants", only_if_empty=True
            )
            return self.load(tenant_id)
        return PolicySet.model_validate(
            {**row["content"], "tenant_id": tenant_id, "version": row["version"]}
        )

    def publish(
        self, tenant_id: str, draft: dict[str, Any], published_by: str, note: str | None = None
    ) -> PolicyVersion:
        v = self._publish(tenant_id, draft, published_by, note)
        assert v is not None
        return v

    def _publish(
        self,
        tenant_id: str,
        draft: dict[str, Any],
        published_by: str,
        note: str | None = None,
        only_if_empty: bool = False,
    ) -> PolicyVersion | None:
        content = _validate_draft(tenant_id, draft)
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            # Serialise publishers for this tenant.
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tenant_id,))
            if (
                only_if_empty
                and conn.execute(
                    "SELECT 1 FROM policy_sets WHERE tenant_id = %s LIMIT 1", (tenant_id,)
                ).fetchone()
            ):
                return None
            nxt = conn.execute(
                "SELECT coalesce(max(version), 0) + 1 AS v FROM policy_sets WHERE tenant_id = %s",
                (tenant_id,),
            ).fetchone()
            assert nxt is not None
            conn.execute(
                "UPDATE policy_sets SET active = false WHERE tenant_id = %s AND active",
                (tenant_id,),
            )
            row = conn.execute(
                """INSERT INTO policy_sets (tenant_id, version, content, content_hash,
                       published_by, published_at, note, active)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, true) RETURNING *""",
                (
                    tenant_id,
                    nxt["v"],
                    json.dumps(content),
                    content_hash(content),
                    published_by,
                    _now(),
                    note,
                ),
            ).fetchone()
        assert row is not None
        return _row_to_version(row)

    def versions(self, tenant_id: str) -> list[PolicyVersion]:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            rows = conn.execute(
                "SELECT * FROM policy_sets WHERE tenant_id = %s ORDER BY version DESC",
                (tenant_id,),
            ).fetchall()
        return [_row_to_version(r) for r in rows]

    def activate(self, tenant_id: str, version: int) -> PolicyVersion:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tenant_id,))
            exists = conn.execute(
                "SELECT 1 FROM policy_sets WHERE tenant_id = %s AND version = %s",
                (tenant_id, version),
            ).fetchone()
            if exists is None:
                raise KeyError(version)
            conn.execute(
                "UPDATE policy_sets SET active = false WHERE tenant_id = %s AND active",
                (tenant_id,),
            )
            row = conn.execute(
                "UPDATE policy_sets SET active = true WHERE tenant_id = %s AND version = %s "
                "RETURNING *",
                (tenant_id, version),
            ).fetchone()
        assert row is not None
        return _row_to_version(row)


def _row_to_version(r: dict[str, Any]) -> PolicyVersion:
    return PolicyVersion(
        tenant_id=r["tenant_id"],
        version=r["version"],
        content_hash=r["content_hash"],
        published_by=r["published_by"],
        published_at=r["published_at"],
        note=r["note"],
        active=r["active"],
    )


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ResidencyError(PermissionError):
    """The tenant's data belongs to another region than this node serves."""


class ResidencyGuard:
    """Wraps a policy repository so a regional node serves only its own tenants.

    Every tenant-scoped write and read starts by loading the tenant's policy
    set, so this is the one place residency is enforced. A tenant without a
    region is allowed (single-region deployments).
    """

    def __init__(self, inner: PolicyRepository, region: str) -> None:
        self.inner = inner
        self.region = region

    def _check(self, tenant_id: str, region: str | None) -> None:
        if region is not None and region != self.region:
            raise ResidencyError(
                f"tenant {tenant_id} is resident in region {region!r}; "
                f"this node serves {self.region!r}"
            )

    @property
    def rego_ref(self) -> str:
        return self.inner.rego_ref

    def load(self, tenant_id: str) -> PolicySet:
        ps = self.inner.load(tenant_id)
        self._check(tenant_id, ps.region)
        return ps

    def publish(
        self, tenant_id: str, draft: dict[str, Any], published_by: str, note: str | None = None
    ) -> PolicyVersion:
        self._check(tenant_id, draft.get("region"))
        try:
            current = self.inner.load(tenant_id).region
        except KeyError:
            current = None
        self._check(tenant_id, current)
        return self.inner.publish(tenant_id, draft, published_by, note)

    def versions(self, tenant_id: str) -> list[PolicyVersion]:
        self.load(tenant_id)
        return self.inner.versions(tenant_id)

    def activate(self, tenant_id: str, version: int) -> PolicyVersion:
        self.load(tenant_id)
        return self.inner.activate(tenant_id, version)
