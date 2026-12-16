"""Storage for policy compiler drafts awaiting review."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel

from uecp import db

DraftStatus = Literal["DRAFT", "APPROVED", "REJECTED"]


def _now() -> str:
    return datetime.now(UTC).isoformat()


class PolicyDraft(BaseModel):
    draft_id: str
    tenant_id: str
    status: DraftStatus = "DRAFT"
    created_at: str
    created_by: str
    created_by_subject: str
    filename: str
    document_sha256: str
    document_text: str
    extractor: str
    base_version: int
    result: dict[str, Any]
    policy_set: dict[str, Any]
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    review_note: str | None = None
    published_version: int | None = None
    signature: dict[str, Any] | None = None

    def listing(self) -> dict[str, Any]:
        """Without the document text and full results, for list views."""
        return {
            **self.model_dump(exclude={"document_text", "result", "policy_set"}),
            "summary": self.result.get("summary", {}),
        }


class DraftRepository(Protocol):
    def save(self, draft: PolicyDraft) -> None: ...

    def get(self, tenant_id: str, draft_id: str) -> PolicyDraft:
        """Raise KeyError if unknown."""
        ...

    def list(self, tenant_id: str, limit: int = 50) -> list[PolicyDraft]: ...

    def review(
        self, tenant_id: str, draft_id: str, status: DraftStatus, update: dict[str, Any]
    ) -> PolicyDraft:
        """Move a DRAFT to APPROVED/REJECTED; ValueError if it was already reviewed."""
        ...

    def attach(self, tenant_id: str, draft_id: str, update: dict[str, Any]) -> PolicyDraft:
        """Record what an approval published (version, signature)."""
        ...


class InMemoryDraftStore:
    def __init__(self) -> None:
        self._drafts: dict[str, PolicyDraft] = {}
        self._lock = threading.Lock()

    def save(self, draft: PolicyDraft) -> None:
        with self._lock:
            self._drafts[draft.draft_id] = draft

    def get(self, tenant_id: str, draft_id: str) -> PolicyDraft:
        d = self._drafts.get(draft_id)
        if d is None or d.tenant_id != tenant_id:
            raise KeyError(draft_id)
        return d

    def list(self, tenant_id: str, limit: int = 50) -> list[PolicyDraft]:
        ds = [d for d in self._drafts.values() if d.tenant_id == tenant_id]
        return sorted(ds, key=lambda d: d.created_at, reverse=True)[:limit]

    def review(
        self, tenant_id: str, draft_id: str, status: DraftStatus, update: dict[str, Any]
    ) -> PolicyDraft:
        with self._lock:
            d = self.get(tenant_id, draft_id)
            if d.status != "DRAFT":
                raise ValueError(f"draft is already {d.status}")
            d = d.model_copy(update={**update, "status": status, "reviewed_at": _now()})
            self._drafts[draft_id] = d
            return d

    def attach(self, tenant_id: str, draft_id: str, update: dict[str, Any]) -> PolicyDraft:
        with self._lock:
            d = self.get(tenant_id, draft_id).model_copy(update=update)
            self._drafts[draft_id] = d
            return d


class PostgresDraftStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def save(self, draft: PolicyDraft) -> None:
        with db.tenant_tx(self.dsn, draft.tenant_id) as conn:
            conn.execute(
                """INSERT INTO policy_drafts (draft_id, tenant_id, status, created_at,
                       created_by, body) VALUES (%s, %s, %s, %s, %s, %s)""",
                (
                    draft.draft_id,
                    draft.tenant_id,
                    draft.status,
                    draft.created_at,
                    draft.created_by,
                    json.dumps(draft.model_dump(mode="json")),
                ),
            )

    def get(self, tenant_id: str, draft_id: str) -> PolicyDraft:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                "SELECT body FROM policy_drafts WHERE tenant_id = %s AND draft_id = %s",
                (tenant_id, draft_id),
            ).fetchone()
        if row is None:
            raise KeyError(draft_id)
        return PolicyDraft.model_validate(row["body"])

    def list(self, tenant_id: str, limit: int = 50) -> list[PolicyDraft]:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            rows = conn.execute(
                """SELECT body FROM policy_drafts WHERE tenant_id = %s
                   ORDER BY created_at DESC LIMIT %s""",
                (tenant_id, limit),
            ).fetchall()
        return [PolicyDraft.model_validate(r["body"]) for r in rows]

    def review(
        self, tenant_id: str, draft_id: str, status: DraftStatus, update: dict[str, Any]
    ) -> PolicyDraft:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                """SELECT body FROM policy_drafts WHERE tenant_id = %s AND draft_id = %s
                   FOR UPDATE""",
                (tenant_id, draft_id),
            ).fetchone()
            if row is None:
                raise KeyError(draft_id)
            d = PolicyDraft.model_validate(row["body"])
            if d.status != "DRAFT":
                raise ValueError(f"draft is already {d.status}")
            d = d.model_copy(update={**update, "status": status, "reviewed_at": _now()})
            conn.execute(
                "UPDATE policy_drafts SET status = %s, body = %s WHERE draft_id = %s",
                (status, json.dumps(d.model_dump(mode="json")), draft_id),
            )
        return d

    def attach(self, tenant_id: str, draft_id: str, update: dict[str, Any]) -> PolicyDraft:
        with db.tenant_tx(self.dsn, tenant_id) as conn:
            row = conn.execute(
                """SELECT body FROM policy_drafts WHERE tenant_id = %s AND draft_id = %s
                   FOR UPDATE""",
                (tenant_id, draft_id),
            ).fetchone()
            if row is None:
                raise KeyError(draft_id)
            d = PolicyDraft.model_validate(row["body"]).model_copy(update=update)
            conn.execute(
                "UPDATE policy_drafts SET body = %s WHERE draft_id = %s",
                (json.dumps(d.model_dump(mode="json")), draft_id),
            )
        return d
