# Veridion

A cross-system policy and variance autopilot: an AI governance layer above ERP,
CRM and finance tools that catches drift between what a company says its rules
are, what its data shows, and what its people and AI agents actually execute.

The product spec is the **Unified Enterprise Control Plane (UECP)**. Release
0.2.1 covers all seven roadmap phases: the Quote-to-Margin Firewall, the AI
agent gateway, the policy compiler, shadow-mode discovery, lineage and
variance, the customer-hosted edge, and the Retail, Manufacturing and
Healthcare packs. See [CHANGELOG.md](CHANGELOG.md) for what is in the release
and what has not been tested against live systems, and
[docs/deploy.md](docs/deploy.md) to install it.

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
  Approve / Reject buttons to each `slack://<channel>` approver and as a direct
  message to each named approver. Clicks are verified with Slack's request
  signature and count only if the Slack user's email is a named approver on
  the ticket (or a policy-set `approval_admins` entry); other clicks get a
  private "not recorded" reply and are logged. Accepted decisions are recorded
  under the approver's email and the card is replaced with the outcome.
- **MCP agent gateway** (`uecp-mcp`): an MCP server that off-the-shelf agents
  connect to instead of the ERP/CRM tools. Every write goes through
  `/v1/mcp/tool-intercept`; allowed writes run with any corrected arguments and
  the idempotency key, quarantined writes are held until approved
  (`check_approval`), blocked writes never run, and each executed write's
  receipt is linked into the audit packet.
- **Policy compiler** (Phase 2, console > Policy compiler): upload a PDF or
  text SOP; Claude extracts rules into a typed intermediate form, each with a
  verbatim quote. Deterministic checks drop any rule whose quote or number is
  not in the document; the rest compile into policy entries with a
  plain-English explanation and generated boundary tests run through OPA. The
  draft shows conflicts and which recent decisions would change. A *second*
  policy admin approves, which publishes a new policy set version signed with
  Ed25519. Future-dated rules keep the current rule in force until their
  start date.
- **Shadow-mode discovery** (Phase 3, console > Discovery): read past quotes
  from Salesforce (REST/SOQL), Odoo (JSON-RPC) or a CSV export without
  writing anything, map them to the canonical quote with a YAML connector
  spec (transforms, ERP lookup tables, tokenized sensitive fields), and replay
  them against the active policies. The Leakage and Exposure Report prices
  each violation in dollars (margin given away below floor, receivables above
  the credit line, discount above the cap) and breaks it down by policy,
  brand, channel, AI agent versus person, and largest exposures, with a CSV
  export. Mapping suggestions come from name and type rules, plus Claude when
  an API key is set; a person confirms the spec before any run.
- **Entity resolution** (Phase 4, console > Entities): customers and products
  from different systems grouped into golden records. Shared tax id, DUNS,
  LEI, GTIN or MPN joins records; different tax ids never merge; close names
  go to a review queue, and reviewers' decisions are kept. Golden ids stay
  stable across runs, and the crosswalk works as a connector lookup table.
- **Lineage** (console > Lineage and evidence, or click an evaluation): one
  graph from source record and agent, through the rules and policy version
  (and the SOP it was compiled from), to the approval, the write and its
  rollback, each box tied to its audit vault entry.
- **Margin variance to cause** (console > Margin variance): the change in
  gross margin between two periods split into volume, mix, price, cost, new
  and dropped products, adding up exactly; the price effect is traced to the
  agent or person and to the firewall outcome (e.g. an approved override).
- **Rollback execution**: a rollback requested in UECP is picked up by the
  MCP agent gateway, which runs the compensating write (idempotent per token)
  and reports ROLLED_BACK or FAILED.
- **Signed evidence export**: every audit record in a date window with a
  signed manifest (Merkle root, chain anchor, chain status);
  `scripts/verify_audit_export.py` checks it offline.
- **Load test** (`scripts/load_test.py`, CI job `load`): steady-rate test of
  evaluate + tool-intercept against Postgres, gated on p95 < 250 ms for the
  median of three rounds.
- **Integration tests** (`tests/integration`, CI job `integration`): run
  against real Vault, S3 Object Lock, Keycloak and Odoo servers in Docker.
- **Live check** (`uecp-live-check`): tries each configured integration
  against the real account, read-only. See `docs/deploy.md`.
- **Versioned policy sets** in Postgres: publish a new version, see history,
  roll back to any earlier version. Every change is in the audit log.
- **Web console** (`console/`, Next.js): sign-in, overview, evaluations,
  approvals inbox, a policy editor that previews which past decisions would
  change before you publish, version history, and API client management.
- **Sign-in and roles**: OIDC for people, OAuth2 client credentials for agents,
  role-based permissions; approvals record who decided.
- **Customer-hosted edge** (Phase 5, `UECP_ROLE=edge`): the same service
  inside a customer network. It pulls Ed25519-signed policy bundles (policy set
  plus Rego) from the control plane over outbound-only mutual TLS 1.3, refuses
  unsigned, re-signed, older or other-tenant bundles, caches the last good
  bundle on disk and keeps enforcing for 72 hours offline, then applies the
  policy set's fail mode. Policies are read-only at the edge. Heartbeats send
  only the audit chain head hash, Merkle root and decision counts; the control
  plane anchors them in its own chain and flags rewritten or rolled-back
  history (console > Edge nodes and archive).
- **Mutual TLS** (`uecp-serve`, `scripts/make_dev_certs.py`): TLS 1.3 minimum,
  client certificates required on the control plane listener.
- **Tokenization keys from the customer's KMS**: AWS KMS, HashiCorp Vault
  transit or Azure Key Vault unwrap versioned data keys at start-up; tokens
  carry their key version (`tok_v2_...`) so rotation keeps old tokens matchable.
- **Sealed audit archive**: the hash chain copied into signed, chained segments
  in S3 with Object Lock (COMPLIANCE mode, 7-year default retention) or a
  read-only folder; refuses buckets without Object Lock and live chains that
  were rewritten after sealing; re-verified offline from the archive alone.
- **Helm chart** (`deploy/helm/uecp`): control plane or edge, OPA sidecar,
  non-root read-only containers, egress-only NetworkPolicy and a bundle-cache
  volume for edges.
- **Retail pack** (console > Retail, tenant `tnt_omni_apparel_01`): the
  `commerce.publish_promotion` agent tool is checked for net contribution
  margin after landed cost, FX and channel commission, and for Minimum
  Advertised Price agreements; when blocked, UECP proposes the deepest
  compliant discount (the playbook's 35% flash sale: 11% margin against an 18%
  floor, two MAP undercuts, proposed cap 22%). Settlement autopilot matches
  Stripe payouts to GL postings and warehouse return scans, explains each
  variance (FX rounding, fee rate change, timing cutoff, chargeback, refund
  without return, unexplained) and, under the `settlement_auto_clear` policy,
  auto-approves balanced clearing journals for small benign variances and
  sends the rest to the controller. Read-only Shopify (GraphQL, queries only)
  and Stripe (restricted keys only) connectors feed it.
- **Manufacturing pack** (console > Manufacturing): `plm.release_eco` is
  checked before an Engineering Change Order goes live. UECP looks up stock
  of the old component, its value and open POs at every plant, and when the
  cutover would strand stock (`eco_stock_burn`, the playbook's ~$185k of
  fasteners in Germany) it holds the change for the supply chain VP with a
  per-plant cutover date and the POs to cancel. Safety-critical components
  cut over at once and the old stock is quarantined. Read-side analyses:
  missed volume rebates across subsidiaries buying from one global supplier
  (sample: $504,500 left on the table), and shortage rebalancing proposals
  priced at the arm's-length transfer markup.
- **Healthcare pack** (console > Healthcare, tenant `tnt_care_network_01`):
  a lot recall blocks the lot at every location, opens returns and routes
  outreach for affected patients to their clinic's coordinator by patient
  token only; from then on `erp.create_purchase_order` and
  `erp.transfer_stock` naming the lot are hard-blocked, as are orders to
  vendors whose licenses or certificates have expired.
  `crm.sync_patient_record` returns `ALLOW_WITH_REDACTION`: names, MRNs,
  contact details, street addresses, diagnosis codes and full birth dates
  in FHIR R4 or HL7 v2 are replaced with format-preserving keyed tokens
  before leaving the network, and the raw record never reaches the audit
  vault.
- **Data residency**: a node started with `UECP_REGION` serves only tenants
  whose policy set names that region (others get HTTP 421), and a policy
  publish cannot move a tenant to another region.
- **Compliance evidence** (console > Compliance evidence): a snapshot of the
  controls UECP can check itself (audit chain, WORM archive, signing key,
  SSO, fail-closed, managed tokenization key, residency), mapped to SOC 2
  criteria and ISO 27001:2022 Annex A. It supports an audit; it is not one.
- **Audit event feed** (`GET /v1/audit/events?after_seq=`): a cursor feed
  of hash-chained audit entries for a SIEM, Kafka Connect or NATS bridge.
- **Audit vault**: per-tenant SHA-256 hash chain, append-only in Postgres,
  tenant row-level security, chain verification and Merkle root.

## Sign-in and roles

Every call needs a bearer token (see ADR 004).

- **People** use the console, which signs in with your identity provider
  (OIDC). Configure the API with `UECP_OIDC_ISSUERS` and the console with
  `UECP_OIDC_AUTHORITY` / `UECP_OIDC_CLIENT_ID` (read at runtime).
- **AI agents and systems** use OAuth2 client credentials: an admin creates a
  client in the console (*API clients*), and the agent exchanges its id and
  secret at `POST /oauth/token`.
- **Local development**: run the API with `UECP_DEV_LOGIN=true` and the console
  with `UECP_DEV_LOGIN=true` to pick an email and roles on the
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
opa test policies/uecp -v
uv run pytest -q            # API tests start OPA automatically

# Run the edge API locally (in-memory stores, dev sign-in on)
opa run --server policies/uecp &
UECP_DEV_LOGIN=true UECP_AUTH_SECRET=$(openssl rand -hex 32) \
  uv run uvicorn uecp.api.app:create_app --factory --port 8443 &
```

Console (in another terminal):

```sh
cd console && npm install
UECP_DEV_LOGIN=true npm run dev   # http://localhost:3000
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

All calls except `/healthz`, `/oauth/token`, `/.well-known/jwks.json` and the Slack webhook need
`Authorization: Bearer <token>`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/firewall/evaluate` | Evaluate a canonical `CommercialQuote` before it is committed |
| POST | `/v1/mcp/tool-intercept` | Check an AI agent's ERP/CRM write tool call before it runs |
| GET | `/v1/mcp/tickets/{id}` | Approval status for an agent waiting on a quarantined write |
| POST | `/v1/mcp/executions/{evaluation_id}` | Link an allowed write to the target system's receipt |
| POST | `/v1/writes/rollback/{token}` | Request the compensating action for an allowed write |
| GET | `/v1/audit/packets/{evaluation_id}` | Audit records for one evaluation |
| GET | `/v1/audit/verify` | Recompute the tenant's hash chain; returns Merkle root |
| POST | `/oauth/token` | OAuth2 client credentials for agents and systems |
| GET | `/.well-known/jwks.json` | Public keys for checking access tokens |
| POST | `/v1/clients/{id}/revoke-tokens` | Refuse every token a client holds now |
| GET | `/v1/me` | The signed-in caller, tenant, roles and permissions |
| GET/POST | `/v1/clients` | List / create API clients (admin) |
| POST | `/v1/clients/{id}/disable` | Disable an API client (admin) |
| POST | `/v1/policies/compile` | Compile an SOP (text or base64 PDF) into a reviewable draft |
| GET | `/v1/policies/drafts`, `/v1/policies/drafts/{id}` | Compiler drafts |
| POST | `/v1/policies/drafts/{id}/review` | Approve (publish + sign) or reject a draft; not by its uploader |
| GET | `/v1/policies/signing-key` | Public key that verifies policy signatures |
| POST | `/v1/policies/preview` | Conflicts + which recent decisions a draft would change |
| POST | `/v1/connectors/suggest-mapping` | Suggested field mappings and a draft YAML spec for a source |
| POST | `/v1/connectors/preview` | Apply a spec to a few source rows; canonical objects or errors |
| POST | `/v1/discovery/runs` | Read-only pull + replay; stores a Leakage and Exposure Report |
| GET | `/v1/discovery/runs`, `/v1/discovery/runs/{id}`, `/v1/discovery/runs/{id}.csv` | Reports and findings export |
| POST | `/v1/entities/resolve` | Match parties or SKUs across systems into golden records |
| GET | `/v1/entities/{kind}`, `/v1/entities/{kind}/crosswalk` | Current golden records; source id to golden id |
| POST | `/v1/entities/{kind}/review` | Confirm or reject a suggested match |
| GET | `/v1/lineage/{evaluation_id}` | Lineage graph for one decision |
| GET | `/v1/variance` | Margin change between two periods, by effect and cause |
| GET | `/v1/writes/rollback/{token}` | Rollback status |
| GET | `/v1/mcp/rollbacks`, POST `/v1/mcp/rollbacks/{token}/result` | Gateway picks up and reports rollbacks |
| GET | `/v1/audit/export?from=&to=` | Signed evidence bundle |
| GET | `/v1/evaluations` | Recent evaluations, newest first (console) |
| GET | `/v1/approvals` | List approval tickets (`?status=PENDING`) |
| POST | `/v1/approvals/{id}/decision` | Approve or reject a quarantined transaction |
| GET | `/v1/policies` | Active policy set |
| GET | `/v1/policies/versions` | Policy set version history |
| POST | `/v1/policies` | Publish a new policy set version |
| POST | `/v1/policies/versions/{v}/activate` | Roll forward or back to a version |
| POST | `/v1/integrations/slack/actions` | Slack interactivity endpoint (signed) |
| GET | `/v1/edge/bundle` | Signed policy bundle for the caller's tenant (edge role) |
| POST | `/v1/edge/heartbeat` | Edge reports its audit chain head (hashes only) |
| GET | `/v1/edge/nodes` | Fleet view: last seen, bundle lag, chain anomalies |
| GET | `/v1/edge/status` | On an edge: its own sync state |
| POST | `/v1/audit/archive/seal` | Seal unarchived audit entries into WORM storage |
| GET | `/v1/audit/archive` | Sealed segments, re-verified |
| POST | `/v1/retail/promotions/simulate` | Promotion what-if (net margin, MAP, compliant cap) |
| POST | `/v1/retail/settlements/reconcile` | Payouts vs GL; clearing journals and escalations |
| POST | `/v1/manufacturing/eco/simulate` | ECO pre-flight what-if per plant |
| POST | `/v1/manufacturing/rebates` | Missed volume rebates across subsidiaries (`sample: true` for demo data) |
| GET | `/v1/manufacturing/rebalance` | Shortage rebalancing transfers at the arm's-length markup |
| POST/GET | `/v1/healthcare/recalls` | Issue a lot recall (approvers) / list recalls |
| POST | `/v1/healthcare/phi/redact` | Preview PHI tokenization of a FHIR resource or HL7 message |
| GET | `/v1/compliance/evidence` | SOC 2 / ISO 27001 control evidence snapshot |
| GET | `/v1/audit/events` | Cursor feed of audit entries for export |
| GET | `/healthz` | Liveness and OPA reachability |

## Layout

```
src/uecp/cdm/          canonical data model
src/uecp/simulation/   deterministic financial maths
src/uecp/policy/       policy store + OPA client
src/uecp/firewall/     evaluation service + approvals
src/uecp/audit/        hash-chained audit vault (memory + Postgres)
src/uecp/api/          FastAPI edge API
src/uecp/agent_gateway/ MCP server that routes agent write tools through UECP
src/uecp/compiler/     SOP -> rules: extraction, checks, compile, drafts, signing
src/uecp/connectors/   YAML mapping contract, transforms, read-only adapters, mapping suggestions
src/uecp/entities/     entity resolution (golden records, crosswalk)
src/uecp/lineage/      lineage graph from the audit vault
src/uecp/variance/     price / volume / mix / cost decomposition with attribution
src/uecp/edge/         policy bundles, edge sync, mTLS helpers
src/uecp/retail/       promotion simulation and settlement reconciliation
src/uecp/discovery/    replay of historical records and the Leakage and Exposure Report
fixtures/connectors/   sample Salesforce quote export, its mapping spec and ERP lookup tables
fixtures/sops/         gold SOP suite for the compiler (expected rules)
policies/uecp/         Rego rules and Rego unit tests
policies/tenants/      per-tenant policy sets and agent tool autonomy caps (JSON)
fixtures/reference/    per-tenant standard costs and plant inventory (until connectors)
schemas/cdm/           generated JSON Schemas (do not edit by hand)
migrations/            SQL migrations (audit vault, approvals, policy sets)
console/               Next.js web console
deploy/                docker compose for local dev; deploy/helm/uecp Helm chart
docs/adr/              architecture decision records
```

## Slack setup

1. Create a Slack app with the `chat:write`, `users:read` and
   `users:read.email` bot scopes and install it to your workspace. Invite the
   bot to each approval channel.
2. Under *Interactivity*, set the request URL to
   `https://<your-edge-host>/v1/integrations/slack/actions`.
3. Set `UECP_SLACK_BOT_TOKEN` (xoxb-…) and `UECP_SLACK_SIGNING_SECRET` for the
   edge API. Use email addresses (direct-message cards) and/or
   `slack://<channel_id>` entries in policy `approvers`.
4. A click counts only when the clicker's Slack email is a named approver on
   the ticket, or is listed in the policy set's `approval_admins`. If the bot
   cannot read emails, set `UECP_SLACK_USER_MAP` to a JSON object of Slack
   user id to email, e.g. `{"U04ABC": "vp.finance@example.com"}`.

## Connecting an AI agent (MCP)

Create an API client with the `agent` role (console > API clients), then
point the agent's MCP configuration at the gateway instead of at the ERP/CRM
tools:

```json
{
  "mcpServers": {
    "uecp": {
      "command": "uv",
      "args": ["run", "uecp-mcp", "--url", "http://localhost:8443", "--mode", "DRAFT_L2"],
      "env": { "UECP_CLIENT_ID": "cli_...", "UECP_CLIENT_SECRET": "uecs_..." }
    }
  }
}
```

Tools: `crm_commit_quote`, `erp_create_intercompany_sto`, `check_approval`.
For remote agents run `uecp-mcp --transport streamable-http --port 8765`.
Writes go to a sandbox executor (set `UECP_SANDBOX_LOG` to keep a JSONL
trail) until write-back connectors land.

## Policy compiler setup

Rule extraction calls Claude (`claude-opus-5-5` by default, override with
`UECP_COMPILER_MODEL`). On the edge host either run `ant auth login` or set
`ANTHROPIC_API_KEY`. Set `UECP_POLICY_SIGNING_KEY` to an Ed25519 private key
(PEM) so signatures survive restarts:

```bash
openssl genpkey -algorithm ed25519 -out policy-signing.pem
export UECP_POLICY_SIGNING_KEY="$(cat policy-signing.pem)"
```

Without API access, `UECP_COMPILER_RECORDED_DIR=fixtures/sops/recorded`
replays the reference extractions for the sample SOPs in `fixtures/sops/`.
`scripts/eval_compiler.py` measures a model's precision and recall on that
suite (target: 98% precision).

## Discovery setup

Try it with the sample data: in the console open Discovery, choose
`fixtures/connectors/salesforce_quote_lines.csv`, paste
`fixtures/connectors/salesforce_quote.yaml` as the spec, and run with
`UECP_LOOKUP_DIR=fixtures/connectors/lookups` set on the API. The sample
includes the CDM worked example Q-904821 ($5,700 below the 22% floor).

For live pulls, send a `salesforce` source (instance URL + access token of a
read-only integration user) or an `odoo` source (URL, database, user,
password), a `shopify` source (`shop_domain` + Admin API token with read
scopes only) or a `stripe` source (restricted read-only `rk_...` key) to
`POST /v1/discovery/runs`. Credentials are used once and never stored. The API
only connects to `https` hosts ending in `UECP_CONNECTOR_HOST_SUFFIXES`
(default `salesforce.com,force.com,odoo.com,myshopify.com`); Stripe is always
`api.stripe.com`.

Settlement reconciliation can read payouts live from Stripe: send
`"stripe": {"api_key": "rk_...", "payout_ids": ["po_..."]}` with your GL lines
to `POST /v1/retail/settlements/reconcile`.
CRMs rarely hold landed cost or receivables, so specs fill those from ERP
lookup tables (`UECP_LOOKUP_DIR/<NAME>.json`, or inline `lookups` in the
request). Fields listed in `privacy_guardrails.tokenize_fields` are replaced by
a keyed HMAC token (`UECP_TOKENIZATION_KEY`) before mapping.

## Edge deployment

1. On the control plane, create an API client with the `edge` role
   (console > API clients) and note the public key of the customer's own
   policy-signing key (`GET /v1/policies/signing-key`, which shows
   `customer_held: true`). Each customer holds its own signing key; see
   `docs/deploy.md`.
2. Issue certificates from your PKI (cert-manager, Vault PKI, AWS Private CA):
   a server certificate for the control plane and a client certificate per
   edge. For a local trial: `uv run python scripts/make_dev_certs.py certs/`.
3. Install: `helm install plant-01 deploy/helm/uecp -f values-edge.yaml`
   (see `values-edge.example.yaml`). The edge needs only outbound 443 to the
   control plane.

Tokenization: set `UECP_TOKENIZATION_KMS_URI` (`aws-kms://<key arn>`,
`vault-transit://<host>/<mount>/<key>`, `azure-kv://<vault>/<key>/<version>`)
and `UECP_TOKENIZATION_WRAPPED_KEYS=v1:<base64>,v2:<base64>`; the last version
is current. Archive: `UECP_ARCHIVE_URI=s3://bucket/prefix` on a bucket created
with Object Lock enabled.

## Performance

```bash
uv run uvicorn uecp.api.app:create_app --factory --port 8443 --workers 4
uv run python scripts/load_test.py --dev-login --rate 100 --requests 3000 --concurrency 64
```

On a 4-core dev container with Postgres 16: at 100-200 requests/s, p95 is
10-13 ms end to end (server-side processing p95 about 6 ms). One worker
process tops out around 140 requests/s, so run several workers per edge node.
Database connections are pooled (`UECP_DB_POOL_MAX`, default 20 per worker).
Each bearer token is limited to `UECP_RATE_LIMIT_API_PER_MIN` (default 6000)
across all workers; raise it for load tests above 100 requests/s.

## License

Proprietary. Copyright (c) 2026 JD Software Pvt Ltd. All rights reserved. See
[LICENSE](LICENSE). The source is visible on GitHub for evaluation only; using,
copying or deploying it needs a written agreement. Report security issues as
described in [SECURITY.md](SECURITY.md).
