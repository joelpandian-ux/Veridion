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


ROLES: dict[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.READ}),
    "auditor": frozenset({Permission.READ}),
    "approver": frozenset({Permission.READ, Permission.DECIDE}),
    "approval_admin": frozenset({Permission.READ, Permission.DECIDE, Permission.DECIDE_ANY}),
    "policy_admin": frozenset({Permission.READ, Permission.POLICY_WRITE}),
    # AI agents, CRM webhooks, ERP user-exits, RPA bots.
    "agent": frozenset({Permission.EVALUATE}),
    "admin": frozenset(set(Permission) - {Permission.EVALUATE}),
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
