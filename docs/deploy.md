# Installing Veridion UECP

Two ways to run it: a local demo with Docker Compose, and a production
install on Kubernetes with Helm.

## Images

Each release publishes two images to GitHub Container Registry:

| Image | What |
|---|---|
| `ghcr.io/joelpandian-ux/veridion:<version>` | API, policy firewall, agent gateway (port 8443) |
| `ghcr.io/joelpandian-ux/veridion-console:<version>` | Web console (port 3000), built for `http://localhost:8443` |

The console bakes its API address and sign-in settings in at build time, so
for anything other than a local demo build it yourself:

```sh
docker build console -t my-registry/veridion-console:0.1.0 \
  --build-arg NEXT_PUBLIC_UECP_API_URL=https://uecp.example.com \
  --build-arg NEXT_PUBLIC_OIDC_AUTHORITY=https://login.example.com \
  --build-arg NEXT_PUBLIC_OIDC_CLIENT_ID=veridion-console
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
| `policy-signing-key` | Ed25519 private key (PEM) that signs policy versions |
| `slack-bot-token`, `slack-signing-secret` | Slack approvals (optional) |
| `edge-client-secret` | On edges: OAuth client secret issued by the control plane |

```sh
kubectl create secret generic uecp-secrets \
  --from-literal=auth-secret="$(openssl rand -hex 32)" \
  --from-literal=database-url='postgresql://uecp_app:...@db:5432/uecp' \
  --from-file=policy-signing-key=policy-signing.pem
```

### 3. Install

```sh
helm install uecp ./uecp-0.1.0.tgz -f my-values.yaml   # chart from the release page
```

The chart sets `UECP_ENVIRONMENT=production`. In production the API refuses
to start if dev sign-in is on, the auth secret is short or missing, the
database or policy signing key is not set, or CORS still allows localhost.

### 4. Check it

- `GET /healthz` returns `"opa": true`.
- Console > Compliance evidence: every control should be `pass` or `manual`.
  A `fail` names the setting to fix.
- Run the agent gateway in shadow mode (`SHADOW_L1`) for a few weeks first:
  it records what it would have blocked without stopping any write.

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

The README lists the API endpoints, and `docs/adr/` explains the design.

## Upgrading

Read `CHANGELOG.md`, apply new files in `migrations/` in order, then
`helm upgrade`. Policy sets, the audit chain and the archive carry over.
