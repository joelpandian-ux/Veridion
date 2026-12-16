-- Hash-chained append-only audit vault (ADR 003).
CREATE TABLE IF NOT EXISTS audit_heads (
    tenant_id   text PRIMARY KEY,
    seq         bigint NOT NULL DEFAULT 0,
    entry_hash  char(64) NOT NULL DEFAULT repeat('0', 64)
);

CREATE TABLE IF NOT EXISTS audit_entries (
    entry_id      text PRIMARY KEY,
    tenant_id     text NOT NULL,
    seq           bigint NOT NULL,
    kind          text NOT NULL,
    ref_id        text NOT NULL,
    recorded_at   text NOT NULL,
    payload       jsonb NOT NULL,
    payload_raw   text NOT NULL,  -- exact canonical bytes that were hashed
    payload_hash  char(64) NOT NULL,
    prev_hash     char(64) NOT NULL,
    entry_hash    char(64) NOT NULL,
    UNIQUE (tenant_id, seq)
);
CREATE INDEX IF NOT EXISTS audit_entries_ref_idx ON audit_entries (tenant_id, ref_id);

-- Append-only: refuse UPDATE and DELETE outright.
CREATE OR REPLACE FUNCTION audit_entries_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_entries is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_entries_no_update ON audit_entries;
CREATE TRIGGER audit_entries_no_update BEFORE UPDATE OR DELETE ON audit_entries
    FOR EACH ROW EXECUTE FUNCTION audit_entries_immutable();

-- Tenant isolation: the app sets uecp.tenant_id per transaction.
ALTER TABLE audit_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_entries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_entries_tenant ON audit_entries;
CREATE POLICY audit_entries_tenant ON audit_entries
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));

ALTER TABLE audit_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_heads FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_heads_tenant ON audit_heads;
CREATE POLICY audit_heads_tenant ON audit_heads
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));
