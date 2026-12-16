"""Approval tickets for quarantined transactions (FR-C03 b)."""

from __future__ import annotations

import itertools
import json
import threading
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from uecp import db


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class ApprovalTicket:
    approval_ticket_id: str
    tenant_id: str
    evaluation_id: str
    routed_to: list[str]
    policy_ids: list[str]
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: str = field(default_factory=_now)
    decided_by: str | None = None
    decided_at: str | None = None
    reason: str | None = None


class ApprovalRepository(Protocol):
    def create(
        self, tenant_id: str, evaluation_id: str, routed_to: list[str], policy_ids: list[str]
    ) -> ApprovalTicket: ...

    def get(self, tenant_id: str, ticket_id: str) -> ApprovalTicket:
        """Raise KeyError if the ticket does not exist for this tenant."""
        ...

    def list(
        self, tenant_id: str, status: ApprovalStatus | None = None, limit: int = 200
    ) -> list[ApprovalTicket]: ...

    def decide(
        self, tenant_id: str, ticket_id: str, approve: bool, approver: str, reason: str | None
    ) -> ApprovalTicket:
        """Raise KeyError if unknown, ValueError if already decided."""
        ...


class ApprovalStore:
    """In-memory repository for tests and local demos."""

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

    def list(
        self, tenant_id: str, status: ApprovalStatus | None = None, limit: int = 200
    ) -> list[ApprovalTicket]:
        rows = [
            t
            for t in self._tickets.values()
            if t.tenant_id == tenant_id and (status is None or t.status == status)
        ]
        return sorted(rows, key=lambda t: t.created_at, reverse=True)[:limit]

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
                decided_at=_now(),
                reason=reason,
            )
            self._tickets[ticket_id] = t
            return t


def _row_to_ticket(r: dict[str, Any]) -> ApprovalTicket:
    return ApprovalTicket(
        approval_ticket_id=r["approval_ticket_id"],
        tenant_id=r["tenant_id"],
        evaluation_id=r["evaluation_id"],
        routed_to=list(r["routed_to"]),
        policy_ids=list(r["policy_ids"]),
        status=ApprovalStatus(r["status"]),
        created_at=r["created_at"],
        decided_by=r["decided_by"],
        decided_at=r["decided_at"],
        reason=r["reason"],
    )


class PostgresApprovalStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def create(
        self, tenant_id: str, evaluation_id: str, routed_to: list[str], policy_ids: list[str]
    ) -> ApprovalTicket:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                """INSERT INTO approval_tickets (approval_ticket_id, tenant_id, evaluation_id,
                       routed_to, policy_ids, status, created_at)
                   VALUES ('apr_' || lpad(nextval('approval_ticket_seq')::text, 5, '0'),
                       %s, %s, %s, %s, 'PENDING', %s)
                   RETURNING *""",
                (tenant_id, evaluation_id, json.dumps(routed_to), json.dumps(policy_ids), _now()),
            ).fetchone()
        assert row is not None
        return _row_to_ticket(row)

    def get(self, tenant_id: str, ticket_id: str) -> ApprovalTicket:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                "SELECT * FROM approval_tickets WHERE tenant_id = %s AND approval_ticket_id = %s",
                (tenant_id, ticket_id),
            ).fetchone()
        if row is None:
            raise KeyError(ticket_id)
        return _row_to_ticket(row)

    def list(
        self, tenant_id: str, status: ApprovalStatus | None = None, limit: int = 200
    ) -> list[ApprovalTicket]:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            rows = conn.execute(
                """SELECT * FROM approval_tickets
                   WHERE tenant_id = %s AND (%s::text IS NULL OR status = %s)
                   ORDER BY created_at DESC LIMIT %s""",
                (tenant_id, status, status, limit),
            ).fetchall()
        return [_row_to_ticket(r) for r in rows]

    def decide(
        self, tenant_id: str, ticket_id: str, approve: bool, approver: str, reason: str | None
    ) -> ApprovalTicket:
        new_status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                """UPDATE approval_tickets
                   SET status = %s, decided_by = %s, decided_at = %s, reason = %s
                   WHERE tenant_id = %s AND approval_ticket_id = %s AND status = 'PENDING'
                   RETURNING *""",
                (new_status, approver, _now(), reason, tenant_id, ticket_id),
            ).fetchone()
        if row is not None:
            return _row_to_ticket(row)
        current = self.get(tenant_id, ticket_id)  # raises KeyError if unknown
        raise ValueError(f"{ticket_id} is already {current.status}")
