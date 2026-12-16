# ADR 003: Tamper-evident audit vault

Status: accepted (2026-12-16)

## Decision
- One append-only hash chain per tenant. Each entry stores
  `payload_hash = sha256(canonical_json(payload))` and
  `entry_hash = sha256(canonical_json({tenant_id, seq, kind, ref_id,
  recorded_at, payload_hash, prev_hash}))`. The first entry's `prev_hash` is 64 zeros.
- Canonical JSON: sorted keys, no whitespace, UTF-8, Decimals as strings. The
  exact hashed bytes are stored (`payload_raw`) so verification never depends
  on JSONB re-serialisation.
- In Postgres, a trigger rejects UPDATE and DELETE on `audit_entries`, and
  row-level security isolates tenants (the app connects as a non-superuser).
- `GET /v1/audit/verify` recomputes the chain and returns a Merkle root over
  all entry hashes.
- The firewall response field `audit_vault_merkle_hash` currently carries the
  entry hash of the evaluation record (which commits to the whole chain before
  it). Phase 5 anchors periodic Merkle roots in S3 Object Lock (WORM).
