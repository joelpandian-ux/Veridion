-- Policy compiler drafts (FR-B01..B03): an uploaded SOP, what was extracted
-- and compiled from it, and the review decision that published it.
CREATE TABLE IF NOT EXISTS policy_drafts (
    draft_id     text PRIMARY KEY,
    tenant_id    text NOT NULL,
    status       text NOT NULL CHECK (status IN ('DRAFT', 'APPROVED', 'REJECTED')),
    created_at   text NOT NULL,
    created_by   text NOT NULL,
    body         jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS policy_drafts_tenant_created
    ON policy_drafts (tenant_id, created_at DESC);

ALTER TABLE policy_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_drafts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_drafts_tenant ON policy_drafts;
CREATE POLICY policy_drafts_tenant ON policy_drafts
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));
