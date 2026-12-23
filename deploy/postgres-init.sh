#!/bin/sh
# Runs once when the dev database is first created.
set -e
for f in /docker-entrypoint-initdb.d/migrations/*.sql; do
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f "$f"
done
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
CREATE ROLE uecp_app LOGIN PASSWORD 'uecp-app-dev-only';
GRANT SELECT, INSERT ON audit_entries TO uecp_app;
GRANT SELECT, INSERT, UPDATE ON audit_heads TO uecp_app;
GRANT SELECT, INSERT, UPDATE ON approval_tickets TO uecp_app;
GRANT USAGE ON SEQUENCE approval_ticket_seq TO uecp_app;
GRANT SELECT, INSERT, UPDATE ON policy_sets TO uecp_app;
GRANT SELECT, INSERT, UPDATE ON api_clients TO uecp_app;
GRANT EXECUTE ON FUNCTION api_client_lookup(text) TO uecp_app;
GRANT EXECUTE ON FUNCTION rate_limit_take(text, double precision, double precision, integer) TO uecp_app;
GRANT SELECT, INSERT, UPDATE ON policy_drafts TO uecp_app;
GRANT SELECT, INSERT ON discovery_runs TO uecp_app;
GRANT SELECT, INSERT ON entity_resolutions TO uecp_app;
SQL
