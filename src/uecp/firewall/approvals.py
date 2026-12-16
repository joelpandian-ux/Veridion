"""Approval tickets for quarantined transactions (FR-C03 b).

In-memory for now; persistence and Slack/Teams routing are the next Phase 1
increment.
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class ApprovalTicket:
    approval_ticket_id: str
    tenant_id: str
    evaluation_id: str
    routed_to: list[str]
    policy_ids: list[str]
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    decided_by: str | None = None
    decided_at: str | None = None
    reason: str | None = None


class ApprovalStore:
    def __init__(self) -> None:
        self._tickets: dict[str, ApprovalTicket] = {}
        self._counter = itertools.count(1)
        self._lock = threading.Lock()

    def create(
        self, tenant_id: str, evaluation_id: str, routed_to: list[str], policy_ids: list[str]
    ) -> ApprovalTicket:
        with self._lock:
            ticket_id = f"apr_{next(self._counter):05d}"
            t = ApprovalTicket(ticket_id, tenant_id, evaluation_id, routed_to, policy_ids)
            self._tickets[ticket_id] = t
            return t

    def get(self, tenant_id: str, ticket_id: str) -> ApprovalTicket:
        t = self._tickets.get(ticket_id)
        if t is None or t.tenant_id != tenant_id:
            raise KeyError(ticket_id)
        return t

    def list(self, tenant_id: str, status: ApprovalStatus | None = None) -> list[ApprovalTicket]:
        return [
            t
            for t in self._tickets.values()
            if t.tenant_id == tenant_id and (status is None or t.status == status)
        ]

    def decide(
        self, tenant_id: str, ticket_id: str, approve: bool, approver: str, reason: str | None
    ) -> ApprovalTicket:
        with self._lock:
            t = self.get(tenant_id, ticket_id)
            if t.status != ApprovalStatus.PENDING:
                raise ValueError(f"{ticket_id} is already {t.status}")
            t = replace(
                t,
                status=ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED,
                decided_by=approver,
                decided_at=datetime.now(UTC).isoformat(),
                reason=reason,
            )
            self._tickets[ticket_id] = t
            return t
