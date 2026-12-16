-- Approval tickets (FR-C03 b) and versioned tenant policy sets.
CREATE SEQUENCE IF NOT EXISTS approval_ticket_seq;

CREATE TABLE IF NOT EXISTS approval_tickets (
    approval_ticket_id  text PRIMARY KEY,
    tenant_id           text NOT NULL,
    evaluation_id       text NOT NULL,
    routed_to           jsonb NOT NULL,
    policy_ids          jsonb NOT NULL,
    status              text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    created_at          text NOT NULL,
    decided_by          text,
    decided_at          text,
    reason              text
);
CREATE INDEX IF NOT EXISTS approval_tickets_tenant_status_idx
    ON approval_tickets (tenant_id, status, created_at);

ALTER TABLE approval_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_tickets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS approval_tickets_tenant ON approval_tickets;
CREATE POLICY approval_tickets_tenant ON approval_tickets
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));

-- Every published policy set is kept; exactly one version per tenant is active.
CREATE TABLE IF NOT EXISTS policy_sets (
    tenant_id     text NOT NULL,
    version       integer NOT NULL,
    content       jsonb NOT NULL,
    content_hash  char(64) NOT NULL,
    published_by  text NOT NULL,
    published_at  text NOT NULL,
    note          text,
    active        boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS policy_sets_one_active
    ON policy_sets (tenant_id) WHERE active;

ALTER TABLE policy_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_sets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_sets_tenant ON policy_sets;
CREATE POLICY policy_sets_tenant ON policy_sets
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));
