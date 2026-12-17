"""Who is calling, and what they may do."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Permission(StrEnum):
    READ = "read"  # evaluations, approvals, policies, audit packets
    EVALUATE = "evaluate"  # firewall evaluate + MCP tool intercept
    DECIDE = "decide"  # approve / reject tickets routed to you
    DECIDE_ANY = "decide_any"  # approve / reject any ticket
    POLICY_WRITE = "policy_write"  # publish / activate policy sets
    ROLLBACK = "rollback"  # request compensation for an allowed write
    MANAGE_CLIENTS = "manage_clients"  # create / disable API clients
    EDGE_SYNC = "edge_sync"  # edge node: pull signed policy bundles, report chain heads
    ARCHIVE = "archive"  # seal the audit chain into WORM storage
    RECONCILE = "reconcile"  # run settlement reconciliation (posts L3 clearing journals)


ROLES: dict[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.READ}),
    "auditor": frozenset({Permission.READ}),
    "approver": frozenset({Permission.READ, Permission.DECIDE}),
    "approval_admin": frozenset({Permission.READ, Permission.DECIDE, Permission.DECIDE_ANY}),
    "policy_admin": frozenset({Permission.READ, Permission.POLICY_WRITE}),
    # AI agents, CRM webhooks, ERP user-exits, RPA bots.
    "agent": frozenset({Permission.EVALUATE, Permission.RECONCILE}),
    # Edge nodes running inside a customer network (outbound-only channel).
    "edge": frozenset({Permission.EDGE_SYNC}),
    "admin": frozenset(set(Permission) - {Permission.EVALUATE, Permission.EDGE_SYNC}),
}


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    kind: str = "user"  # "user" (person) or "client" (machine)
    email: str | None = None

    @property
    def permissions(self) -> frozenset[Permission]:
        perms: set[Permission] = set()
        for r in self.roles:
            perms |= ROLES.get(r, frozenset())
        return frozenset(perms)

    @property
    def display(self) -> str:
        return self.email or self.subject

    def can(self, perm: Permission) -> bool:
        return perm in self.permissions


def has_permission(p: Principal, perm: Permission) -> bool:
    return p.can(perm)
