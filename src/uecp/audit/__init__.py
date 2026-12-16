"""Tamper-evident audit vault (FR-E01)."""

from uecp.audit.vault import (
    GENESIS_HASH,
    AuditEntry,
    AuditVault,
    InMemoryAuditVault,
    canonical_json,
    merkle_root,
)

__all__ = [
    "GENESIS_HASH",
    "AuditEntry",
    "AuditVault",
    "InMemoryAuditVault",
    "canonical_json",
    "merkle_root",
]
