-- OAuth2 client-credentials clients for agents and systems.
CREATE TABLE IF NOT EXISTS api_clients (
    client_id    text PRIMARY KEY,
    tenant_id    text NOT NULL,
    name         text NOT NULL,
    roles        jsonb NOT NULL,
    secret_hash  text NOT NULL,
    created_at   text NOT NULL,
    created_by   text NOT NULL,
    disabled     boolean NOT NULL DEFAULT false
);

ALTER TABLE api_clients ENABLE ROW LEVEL SECURITY;
-- Not FORCE: the owner-run lookup function below must see every row.
-- The app connects as a non-owner role, so RLS still applies to it.
DROP POLICY IF EXISTS api_clients_tenant ON api_clients;
CREATE POLICY api_clients_tenant ON api_clients
    USING (tenant_id = current_setting('uecp.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('uecp.tenant_id', true));

-- Token endpoint lookup by client_id, before the tenant is known. Runs as the
-- table owner so it bypasses RLS, and returns exactly one row (or none).
CREATE OR REPLACE FUNCTION api_client_lookup(p_client_id text)
RETURNS SETOF api_clients
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT * FROM api_clients WHERE client_id = p_client_id;
$$;
