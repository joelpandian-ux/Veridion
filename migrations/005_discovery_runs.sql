-- Shadow-mode discovery runs (FR-A04): a read-only pull from a source system,
-- the mapping spec used, and the Leakage and Exposure Report it produced.
-- Source credentials are never stored here.
CREATE TABLE IF NOT EXISTS discovery_runs (
    run_id       text PRIMARY KEY,
    tenant_id    text NOT NULL,
    created_at   text NOT NULL,
    created_by   text NOT NULL,
    body         jsonb NOT NULL,
    findings_csv text NOT NULL
);
CREATE INDEX IF NOT EXISTS discovery_runs_tenant_created
    ON discovery_runs (tenant_id, created_at DESC);

ALTER TABLE discovery_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE discovery_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS discovery_runs_tenant ON discovery_runs;
CREATE POLICY discovery_runs_tenant ON discovery_runs
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));
