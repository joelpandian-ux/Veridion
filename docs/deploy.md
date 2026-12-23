# Installing Veridion UECP

Two ways to run it: a local demo with Docker Compose, and a production
install on Kubernetes with Helm.

## Images

Each release publishes two images to GitHub Container Registry:

| Image | What |
|---|---|
| `ghcr.io/joelpandian-ux/veridion:<version>` | API, policy firewall, agent gateway (port 8443) |
| `ghcr.io/joelpandian-ux/veridion-console:<version>` | Web console (port 3000), runs as a non-root user |

The console reads its settings when it serves a page, so the published image
works for any deployment. Set these on the console container (the Helm chart
does it from `console.*` values):

| Variable | Meaning |
|---|---|
| `UECP_API_URL` | The API address as browsers reach it, e.g. `https://uecp.example.com` |
| `UECP_OIDC_AUTHORITY`, `UECP_OIDC_CLIENT_ID`, `UECP_OIDC_SCOPE` | Sign-in with your identity provider |
| `UECP_DEV_LOGIN` | `true` only for local demos |

Images are signed with Sigstore cosign (keyless, from this repository's
release workflow) and carry an SBOM and build provenance. Check one before you
deploy it:

```sh
cosign verify ghcr.io/joelpandian-ux/veridion:<version> \
  --certificate-identity-regexp '^https://github.com/joelpandian-ux/Veridion/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Local demo (Docker Compose)

```sh
git clone https://github.com/joelpandian-ux/Veridion && cd Veridion
docker compose -f deploy/docker-compose.yml up --build
```

Open http://localhost:3000, pick an email, a tenant (for example
`tnt_global_mfg_retail_01`, `tnt_omni_apparel_01` or `tnt_care_network_01`)
and roles. The stack runs Postgres, OPA, the API with dev sign-in on, and the
console. Sample reference data is in `fixtures/`.

## Production (Kubernetes and Helm)

The chart is attached to each GitHub release (`uecp-<version>.tgz`) and is in
`deploy/helm/uecp`. It deploys either the central control plane
(`role: control`) or a customer-hosted edge node (`role: edge`); see
`values-control.example.yaml` and `values-edge.example.yaml`.

### 1. Before you install

You need:

- PostgreSQL 16 with the `pgvector` extension. Apply `migrations/` as a
  superuser, then give the app a non-superuser role so row-level security
  applies.
- An OIDC identity provider app for the console (issuer, client id).
- A TLS certificate for the API (and a CA for edge mTLS).
- For tokenization: a key in AWS KMS, HashiCorp Vault or Azure Key Vault
  that wraps the data keys.
- Optional: an S3 bucket with Object Lock for the sealed audit archive, a
  Slack app for approval cards, an Anthropic API key for the policy compiler.

### 2. Secrets

Create one Kubernetes secret (name set by `secrets.name` in the values):

| Key | Used for |
|---|---|
| `auth-secret` | Signing session tokens; at least 32 random characters |
| `database-url` | `postgresql://uecp_app:...@host:5432/uecp` |
| `tenant-signing-keys` | Control plane: JSON object, tenant id to that customer's signing key (see below) |
| `policy-signing-key` | Standalone install run by the customer: their Ed25519 private key (PEM) |
| `anthropic-api-key` | Policy compiler (optional) |
| `vault-token`, `azure-access-token` | Customer KMS access for tokenization or signing keys (optional) |
| `slack-bot-token`, `slack-signing-secret` | Slack approvals (optional) |
| `edge-client-secret` | On edges: OAuth client secret issued by the control plane |

```sh
kubectl create secret generic uecp-secrets \
  --from-literal=auth-secret="$(openssl rand -hex 32)" \
  --from-literal=database-url='postgresql://uecp_app:...@db:5432/uecp' \
  --from-literal=tenant-signing-keys='{"tnt_acme_01": "vault-transit://vault.acme.example:8200/transit/uecp-policy"}'
```

#### Policy-signing keys are held by each customer

Each customer owns the Ed25519 key that signs its policy versions, edge
bundles, audit exports and archive manifests. Veridion never holds it.

- **Recommended:** the customer creates an `ed25519` key in their own
  HashiCorp Vault transit engine and gives the control plane a token that may
  only call `sign` and read that key (`UECP_VAULT_TOKEN_<TENANT>` or
  `vault-token`). The private key never leaves their Vault. After a rotation in
  Vault, new signatures use the new key at once, and earlier audit segments
  still verify as long as Vault keeps the old key version.
- **Standalone install run by the customer:** put their PEM key in
  `policy-signing-key`.
- Their edges pin the matching public key (`edge.controlPlanePublicKey`). To
  rotate, pin both the old and new public keys, switch the signing key, then
  remove the old one. Rotating inside Vault switches the key immediately, and
  its public key only exists after that, so edges keep enforcing their cached
  policy until the new key is pinned; pin it within 72 hours.

A production control plane refuses to start without `tenant-signing-keys`,
and refuses to sign anything for a tenant that has no key of its own.

### 3. Install

```sh
helm install uecp ./uecp-0.2.1.tgz -f my-values.yaml   # chart from the release page
```

The chart sets `UECP_ENVIRONMENT=production`. In production the API refuses
to start if dev sign-in is on, the auth secret is short or missing, the
database or the customer signing keys are not set, sign-in rate limiting is
off, or CORS still allows localhost.

Set `console.enabled: true` with `console.apiUrl` (and the OIDC values) to run
the console from the same chart. `podDisruptionBudget` is on by default and
`autoscaling` adds a CPU-based HorizontalPodAutoscaler.

### 4. Check it

- `GET /healthz` returns `"opa": true`.
- Console > Compliance evidence: every control should be `pass` or `manual`.
  A `fail` names the setting to fix.
- Run the agent gateway in shadow mode (`SHADOW_L1`) for a few weeks first:
  it records what it would have blocked without stopping any write.

### 5. Check the live integrations

`uecp-live-check` tries every configured integration against the real account
and says `pass`, `fail` or `skipped` for each. Run it in the API container,
which already has the right environment, before anyone relies on an
integration:

```sh
kubectl exec deploy/<release>-uecp -c uecp -- /app/.venv/bin/uecp-live-check
```

It only reads, and prints counts and field names, never records or
credentials. Discovery sources take their credentials per request, so for the
check pass them as environment variables, using read-only test accounts:

| Integration | Set | Access it needs |
|---|---|---|
| Salesforce | `UECP_LIVE_SALESFORCE_URL`, `UECP_LIVE_SALESFORCE_TOKEN` | Read on Quote and Quote Line Item |
| Odoo | `UECP_LIVE_ODOO_URL`, `_DB`, `_USER`, `_PASSWORD` | A user that can read sales orders |
| Shopify | `UECP_LIVE_SHOPIFY_DOMAIN`, `UECP_LIVE_SHOPIFY_TOKEN` | `read_orders`, `read_discounts`, `read_products` |
| Stripe | `UECP_LIVE_STRIPE_KEY` | Restricted key (`rk_...`), read on Balance and Payouts; a test-mode key works |
| Slack | `UECP_SLACK_BOT_TOKEN`, `UECP_SLACK_SIGNING_SECRET` | `chat:write`, `users:read`, `users:read.email` |
| Sign-in | `UECP_OIDC_ISSUERS`, and `UECP_LIVE_OIDC_TOKEN` to test one user's roles | An access token from the console sign-in |
| Tokenization keys, signing keys | The settings above | Decrypt; sign and read the key |
| Audit archive | `UECP_ARCHIVE_URI` | Add `--archive-probe` to write one object locked for ten minutes and confirm that deleting it is refused |
| Claude | `ANTHROPIC_API_KEY` | Add `--compile-sample` for one paid call |

Keep the `--json-out` report as evidence. Three things still need a person: one
real Slack approval click, one console sign-in, and comparing a few imported
records with the source.

### Private certificate authorities

If a customer's Vault or identity provider uses a certificate from a private
CA, point `SSL_CERT_FILE` at a PEM file holding that CA **and** the public CAs
(it replaces the default list). With the Helm chart, add the file to the
`tls.secretName` secret as `ca-bundle.pem` and set
`env: { SSL_CERT_FILE: /tls/ca-bundle.pem }`.

### Capacity baseline

CI load figures come from shared machines, so they catch big slowdowns but
don't say what an installation can carry. For that, use a dedicated machine
of the size you plan to run (nothing else on it, no burstable CPU credits):

```sh
docker compose -f deploy/docker-compose.yml up --build -d postgres opa edge
uv run python scripts/load_test.py --dev-login --rate 60 --requests 2400 \
  --concurrency 64 --rounds 5 --json-out load-baseline.json
```

Later, on the same machine, add `--baseline load-baseline.json`: the run fails
if the median p95 is more than 25% worse (`--max-regression-pct`), and refuses
to compare reports from different hardware or settings.

## Main settings

| Variable | Meaning |
|---|---|
| `UECP_ENVIRONMENT` | `production` enables the start-up guard |
| `UECP_ROLE` | `standalone`, `control` or `edge` |
| `UECP_REGION` | Serve only tenants whose policy set has this region |
| `UECP_OPA_URL` | OPA sidecar (the chart runs it on `127.0.0.1:8181`) |
| `UECP_OIDC_ISSUERS` | JSON list of accepted identity providers |
| `UECP_CORS_ORIGINS` | Console origin(s) |
| `UECP_REFERENCE_DIR` | Standard costs, inventory, BOMs and other reference data |
| `UECP_TOKENIZATION_KMS_URI`, `UECP_TOKENIZATION_WRAPPED_KEYS` | KMS-wrapped tokenization keys |
| `UECP_ARCHIVE_URI` | `s3://bucket/prefix` (Object Lock) for the sealed audit archive |
| `UECP_TLS_CERT`, `UECP_TLS_KEY`, `UECP_TLS_CA`, `UECP_TLS_REQUIRE_CLIENT_CERT` | TLS 1.3 / mTLS |
| `ANTHROPIC_API_KEY`, `UECP_COMPILER_MODEL` | Policy compiler |
| `UECP_TENANT_SIGNING_KEYS` | Customer-held signing keys (JSON: tenant id to `vault-transit://` URI or PEM) |
| `UECP_RATE_LIMIT_TOKEN_PER_MIN` | `/oauth/token` requests per minute per client IP (default 30) |
| `UECP_RATE_LIMIT_API_PER_MIN` | Other requests per minute per bearer token (default 6000) |
| `UECP_CONNECTOR_HOST_SUFFIXES` | Hosts discovery may read from (default includes `myshopify.com`) |

Rate limits are per process. Behind a load balancer, run the API with
uvicorn's `--proxy-headers` and `--forwarded-allow-ips` so limits apply to the
real client address.

The README lists the API endpoints, and `docs/adr/` explains the design.

## Upgrading

Read `CHANGELOG.md`, apply new files in `migrations/` in order, then
`helm upgrade`. Policy sets, the audit chain and the archive carry over.
