-- Entity resolution results (FR-A03): golden records, the crosswalk from each
-- system's ids to them, and reviewers' match decisions. Newest row per
-- (tenant, kind) is current; older rows are the history.
CREATE TABLE IF NOT EXISTS entity_resolutions (
    resolution_id text PRIMARY KEY,
    tenant_id     text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('party', 'sku')),
    created_at    text NOT NULL,
    created_by    text NOT NULL,
    body          jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS entity_resolutions_tenant_kind_created
    ON entity_resolutions (tenant_id, kind, created_at DESC);

ALTER TABLE entity_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE entity_resolutions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS entity_resolutions_tenant ON entity_resolutions;
CREATE POLICY entity_resolutions_tenant ON entity_resolutions
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));
