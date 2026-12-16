# Veridion

A cross-system policy and variance autopilot: an AI governance layer above ERP,
CRM and finance tools that catches drift between what a company says its rules
are, what its data shows, and what its people and AI agents actually execute.

The product spec is the **Unified Enterprise Control Plane (UECP)**. This repo
is being built in phases (see the roadmap); the current focus is the first
end-to-end slice, the **Quote-to-Margin Firewall**.

## What works today

- **Canonical Data Model v1.2**: Pydantic models and JSON Schemas for the 8
  canonical objects (`src/uecp/cdm`, `schemas/cdm`).
- **Deterministic simulation**: revenue, landed cost, gross margin, margin
  leakage, AR exposure, credit utilisation and a compliant suggested price, all
  in `Decimal` (`src/uecp/simulation`).
- **Policy evaluation in OPA/Rego**: margin floor, credit ceiling and maximum
  discount rule types, scoped by brand, channel, entity, jurisdiction or actor,
  with tiered severities (`policies/`).
- **`POST /v1/firewall/evaluate`**: the synchronous pre-write firewall, returning
  `ALLOW_COMMIT`, `QUARANTINE_APPROVAL_REQUIRED` or `HARD_BLOCK`, with
  fail-closed behaviour if the policy engine is down.
- **`POST /v1/mcp/tool-intercept`**: gateway for AI agents' write tools.
  Unknown tools are refused. Registered today: `crm.commit_quote` (through the
  margin firewall) and `sap_s4hana.create_intercompany_sto` (arm's-length
  transfer price auto-correction, safety-stock check). Applies graduated
  autonomy (L1 shadow, L2 draft + approval, L3 autonomous) capped per tool and
  by write value, returns a retry-stable idempotency key and a rollback token.
- **`POST /v1/writes/rollback/{token}`**: records the compensating action for a
  write UECP let through (execution arrives with write-back connectors).
- **Approvals**: tickets routed to the approvers of the violated policies,
  stored in Postgres, with an approve/reject API.
- **Slack approval cards**: a quarantined transaction posts a card with
  Approve / Reject buttons to each `slack://<channel>` approver. Clicks are
  verified with Slack's request signature, recorded in the audit log, and the
  card is replaced with the outcome.
- **Versioned policy sets** in Postgres: publish a new version, see history,
  roll back to any earlier version. Every change is in the audit log.
- **Web console** (`console/`, Next.js): sign-in, overview, evaluations,
  approvals inbox, a policy editor that previews which past decisions would
  change before you publish, version history, and API client management.
- **Sign-in and roles**: OIDC for people, OAuth2 client credentials for agents,
  role-based permissions; approvals record who decided.
- **Audit vault**: per-tenant SHA-256 hash chain, append-only in Postgres,
  tenant row-level security, chain verification and Merkle root.

## Sign-in and roles

Every call needs a bearer token (see ADR 004).

- **People** use the console, which signs in with your identity provider
  (OIDC). Configure the API with `UECP_OIDC_ISSUERS` and the console with
  `NEXT_PUBLIC_OIDC_AUTHORITY` / `NEXT_PUBLIC_OIDC_CLIENT_ID`.
- **AI agents and systems** use OAuth2 client credentials: an admin creates a
  client in the console (*API clients*), and the agent exchanges its id and
  secret at `POST /oauth/token`.
- **Local development**: run the API with `UECP_DEV_LOGIN=true` and the console
  with `NEXT_PUBLIC_UECP_DEV_LOGIN=true` to pick an email and roles on the
  sign-in page. Never enable this in production.

| Role | Can |
|---|---|
| `viewer`, `auditor` | Read evaluations, approvals, policies, audit packets |
| `approver` | Read, and decide tickets routed to their email |
| `approval_admin` | Read, and decide any ticket |
| `policy_admin` | Read, preview and publish policy sets, roll back versions |
| `agent` | Submit quotes and tool calls for evaluation (nothing else) |
| `admin` | Everything except acting as an agent; manage API clients |

## Quick start

Requirements: [uv](https://docs.astral.sh/uv/) and the
[OPA binary](https://www.openpolicyagent.org/docs/latest/#running-opa) on `PATH`.

```sh
uv sync
opa test policies/ -v
uv run pytest -q            # API tests start OPA automatically

# Run the edge API locally (in-memory stores, dev sign-in on)
opa run --server policies/uecp &
UECP_DEV_LOGIN=true UECP_AUTH_SECRET=$(openssl rand -hex 32) \
  uv run uvicorn uecp.api.app:create_app --factory --port 8443 &
```

Console (in another terminal):

```sh
cd console && npm install
NEXT_PUBLIC_UECP_DEV_LOGIN=true npm run dev   # http://localhost:3000
```

Sign in as an `admin`, create an API client with the `agent` role under
*API clients*, then run the demo agent with it:

```sh
UECP_CLIENT_ID=cli_... UECP_CLIENT_SECRET=uecs_... uv run python scripts/demo_agent.py
```

Or with Docker (Postgres + pgvector, OPA, NATS, edge API, console on :3000):

```sh
docker compose -f deploy/docker-compose.yml up --build
uv run python scripts/demo_agent.py
```

Example output:

```
Offer 25% off ($315.00/unit) -> QUARANTINE_APPROVAL_REQUIRED in 2 ms
  margin 14.76%, credit utilisation 98.15%
  violated POL-FIN-BRAND-APEX-04 [BLOCK_WITH_OVERRIDE]: projected gross margin 14.76% is below the 22.00% floor
  approval apr_00002 routed to regional_vp_finance@example.com, slack://C04FINANCE
  suggested compliant price: $344.25

Offer 15% off ($357.00/unit) -> HARD_BLOCK in 2 ms
  margin 24.79%, credit utilisation 100.25%
  violated POL-FIN-CREDIT-01 [HARD_BLOCK]: credit utilization 100.25% exceeds the 100.00% ceiling
```

## API

All calls except `/healthz`, `/oauth/token` and the Slack webhook need
`Authorization: Bearer <token>`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/firewall/evaluate` | Evaluate a canonical `CommercialQuote` before it is committed |
| POST | `/v1/mcp/tool-intercept` | Check an AI agent's ERP/CRM write tool call before it runs |
| POST | `/v1/writes/rollback/{token}` | Request the compensating action for an allowed write |
| GET | `/v1/audit/packets/{evaluation_id}` | Audit records for one evaluation |
| GET | `/v1/audit/verify` | Recompute the tenant's hash chain; returns Merkle root |
| POST | `/oauth/token` | OAuth2 client credentials for agents and systems |
| GET | `/v1/me` | The signed-in caller, tenant, roles and permissions |
| GET/POST | `/v1/clients` | List / create API clients (admin) |
| POST | `/v1/clients/{id}/disable` | Disable an API client (admin) |
| POST | `/v1/policies/preview` | Conflicts + which recent decisions a draft would change |
| GET | `/v1/evaluations` | Recent evaluations, newest first (console) |
| GET | `/v1/approvals` | List approval tickets (`?status=PENDING`) |
| POST | `/v1/approvals/{id}/decision` | Approve or reject a quarantined transaction |
| GET | `/v1/policies` | Active policy set |
| GET | `/v1/policies/versions` | Policy set version history |
| POST | `/v1/policies` | Publish a new policy set version |
| POST | `/v1/policies/versions/{v}/activate` | Roll forward or back to a version |
| POST | `/v1/integrations/slack/actions` | Slack interactivity endpoint (signed) |
| GET | `/healthz` | Liveness and OPA reachability |

## Layout

```
src/uecp/cdm/          canonical data model
src/uecp/simulation/   deterministic financial maths
src/uecp/policy/       policy store + OPA client
src/uecp/firewall/     evaluation service + approvals
src/uecp/audit/        hash-chained audit vault (memory + Postgres)
src/uecp/api/          FastAPI edge API
policies/uecp/         Rego rules and Rego unit tests
policies/tenants/      per-tenant policy sets and agent tool autonomy caps (JSON)
fixtures/reference/    per-tenant standard costs and plant inventory (until connectors)
schemas/cdm/           generated JSON Schemas (do not edit by hand)
migrations/            SQL migrations (audit vault, approvals, policy sets)
console/               Next.js web console
deploy/                docker compose for local dev
docs/adr/              architecture decision records
```

## Slack setup

1. Create a Slack app with the `chat:write` bot scope and install it to your
   workspace. Invite the bot to each approval channel.
2. Under *Interactivity*, set the request URL to
   `https://<your-edge-host>/v1/integrations/slack/actions`.
3. Set `UECP_SLACK_BOT_TOKEN` (xoxb-…) and `UECP_SLACK_SIGNING_SECRET` for the
   edge API, and use `slack://<channel_id>` entries in policy `approvers`.

Anyone in the routed channel can approve for now; mapping Slack users to named
approvers arrives with single sign-on.

## Next increments (Phase 1)

1. An MCP server wrapper so off-the-shelf agents reach ERP/CRM tools only
   through the interceptor.
2. Map Slack users to named approvers via the identity provider.
3. Load test in CI against the 250 ms p95 budget under concurrency.
