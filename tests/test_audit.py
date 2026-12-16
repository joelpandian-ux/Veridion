from dataclasses import replace

from uecp.audit import GENESIS_HASH, InMemoryAuditVault, merkle_root
from uecp.audit.vault import verify_chain


def _vault() -> InMemoryAuditVault:
    v = InMemoryAuditVault()
    for i in range(5):
        v.append("t1", "test", f"ref{i}", {"i": i, "amount": "10.50"})
    v.append("t2", "test", "other", {"x": 1})
    return v


def test_chain_links_and_verifies() -> None:
    v = _vault()
    entries = v.entries("t1")
    assert entries[0].prev_hash == GENESIS_HASH
    assert all(b.prev_hash == a.entry_hash for a, b in zip(entries, entries[1:], strict=False))
    assert verify_chain(entries) is None


def test_tenants_have_separate_chains() -> None:
    v = _vault()
    assert [e.seq for e in v.entries("t2")] == [1]


def test_tampered_payload_detected() -> None:
    entries = _vault().entries("t1")
    entries[2] = replace(entries[2], payload={"i": 2, "amount": "99.00"})
    assert verify_chain(entries) == 3


def test_deleted_entry_detected() -> None:
    entries = _vault().entries("t1")
    del entries[1]
    assert verify_chain(entries) == 3


def test_merkle_root_changes_with_any_leaf() -> None:
    hashes = [e.entry_hash for e in _vault().entries("t1")]
    root = merkle_root(hashes)
    assert len(root) == 64
    assert merkle_root(hashes[:-1] + ["0" * 64]) != root
    assert merkle_root([]) == GENESIS_HASH
