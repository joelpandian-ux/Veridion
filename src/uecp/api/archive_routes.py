"""Sealed audit archive endpoints (see ``uecp.audit.archive``).

* ``POST /v1/audit/archive/seal`` - seal every unarchived entry now
* ``GET /v1/audit/archive`` - list sealed segments and re-verify them
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from uecp.api.auth import Archiver, Reader
from uecp.audit.archive import ArchiveError, AuditArchiver, sink_from_uri, verify_archive
from uecp.audit.vault import AuditVault
from uecp.compiler.signing import TenantSigners
from uecp.config import Settings

router = APIRouter()
log = logging.getLogger(__name__)


def build_archiver(
    settings: Settings, vault: AuditVault, signer: TenantSigners, client: Any = None
) -> AuditArchiver | None:
    if not settings.archive_uri:
        return None
    return AuditArchiver(
        vault,
        signer,
        sink_from_uri(settings.archive_uri, client=client),
        retention=timedelta(days=settings.archive_retention_days),
    )


def start_sealing(archiver: AuditArchiver, tenants: tuple[str, ...], every: float) -> None:
    def loop() -> None:
        while True:
            for t in tenants:
                try:
                    archiver.seal(t)
                except Exception:  # noqa: BLE001 - keep sealing other tenants; logged
                    log.exception("sealing audit archive for %s failed", t)
            time.sleep(every)

    threading.Thread(target=loop, daemon=True, name="uecp-archive").start()


def _archiver(request: Request) -> AuditArchiver:
    a: AuditArchiver | None = getattr(request.app.state, "archiver", None)
    if a is None:
        raise HTTPException(404, "no audit archive configured (set UECP_ARCHIVE_URI)")
    return a


@router.post("/v1/audit/archive/seal")
def seal_archive(p: Archiver, request: Request) -> dict[str, Any]:
    a = _archiver(request)
    try:
        sealed = a.seal(p.tenant_id)
    except ArchiveError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"sealed": sealed, "sink": a.sink.describe()}


@router.get("/v1/audit/archive")
def list_archive(p: Reader, request: Request) -> dict[str, Any]:
    a = _archiver(request)
    report = verify_archive(a.sink, p.tenant_id, a.signer.for_tenant(p.tenant_id).public_key_pem)
    chain = a.vault.entries(p.tenant_id)
    report["chain_head_seq"] = chain[-1].seq if chain else 0
    report["unsealed"] = report["chain_head_seq"] - report["sealed_through_seq"]
    report["sink"] = a.sink.describe()
    return report
