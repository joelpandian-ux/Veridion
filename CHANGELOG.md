# Changelog

## [0.3.0] - 2026-12-23

Security release: closes the gaps found in the security review that could be
fixed in code. Upgrading needs a new token signing key and one database
migration; see "From 0.2.x" in `docs/deploy.md`. Veridion is still in testing
and is not yet meant for production use.

### Security

- **Rotating token keys.** Access tokens for API clients are signed with an
  Ed25519 key (`UECP_TOKEN_SIGNING_KEYS`) instead of one shared secret, and
  the public keys are at `/.well-known/jwks.json`. Several keys may be listed,
  so they rotate without downtime. **Production refuses to start without
  it**; `UECP_AUTH_SECRET` is now for development only.
- **Token revocation.** Disabling an API client, or the new "Revoke tokens"
  button (`POST /v1/clients/{id}/revoke-tokens`), stops its tokens within five
  seconds. Before, they worked until they expired, up to an hour later.
- **Rate limits hold across all workers and replicas** through the database.
  Requests with made-up tokens now count against the caller's IP; before,
  each made-up token had a fresh allowance.
- **Browser security headers on the console**: a Content-Security-Policy with
  a nonce per page view, HSTS, frame protection and others.

### Added

- `uecp-live-check` tries each configured integration (Salesforce, Odoo,
  Shopify, Stripe, Slack, sign-in, key services, audit archive, Claude)
  against the real account. It only reads, unless asked for the archive probe.
- Integration tests against real Vault, S3 Object Lock, Keycloak and Odoo
  servers, run in CI.
- The load test can repeat a run and judge the median round (`--rounds`), and
  compare with a baseline from the same machine (`--baseline`).

### Fixed

- After a customer rotated their signing key in Vault, new signatures carried
  the old key id and failed to verify until a restart, and after a restart
  the audit archive reported older segments as not verifying. Both now
  follow the rotation.
- An archive bucket without Object Lock is refused with a clear message
  instead of a raw S3 error.
- Sign-in tokens that name no key were checked against the identity
  provider's first published key, which could be an encryption key.
- The console's sign-in page rendered differently on the server and in the
  browser when company sign-in was configured.
- Odoo fields holding exactly two linked records (such as two tags) were read
  as one record and its name.

## [0.2.1] - 2026-12-23

Maintenance release: dependency and runtime updates. No features, API or
configuration changes. Veridion is still in testing and is not yet meant for
production use.

### Changed

- The API image runs on Python 3.15 (was 3.12) and the console image on
  Node 26 (was 22). Installing from source still needs Python 3.12 or later.
- Higher minimum versions for uvicorn (0.57.0), PyJWT (2.15.1) and psycopg
  (3.3.10); the versions in the published image do not change.
- The console is built with TypeScript 7.
- The GitHub Actions that build, scan and publish the release are updated.

## [0.2.0] - 2026-12-18

Security and deployment hardening: fixes for the gaps found in the v0.1.0
documentation review.

### Security

- **Customer-held signing keys.** Each customer owns the key that signs its
  policy versions, edge bundles, audit exports and archive manifests.
  `UECP_TENANT_SIGNING_KEYS` maps each tenant to its own key: a
  `vault-transit://` URI (the customer's Vault signs; the private key never
  leaves it) or a PEM. A production control plane refuses to start without
  it and refuses to sign for a tenant with no key. Edges may pin several
  public keys, so keys can be rotated without downtime.
- **Rate limiting.** `/oauth/token` is limited per client IP (default 30 a
  minute) and the rest of the API per bearer token (default 6000 a minute);
  over the limit the API answers 429 with `Retry-After`.
- The console image runs as a non-root user (uid 10001).
- Release images are scanned before they are pushed, signed with Sigstore
  cosign (keyless) and published with an SBOM and SLSA provenance; the Helm
  chart is signed too. Versions are checked before anything is published.
- CI audits Python and npm dependencies; Dependabot and CodeQL are enabled;
  GitHub Actions are pinned to commit SHAs.
- `SECURITY.md` explains how to report a vulnerability.

### Fixed

- `boto3` is now a dependency, so S3 audit archives and `aws-kms://` keys work
  in the published image.
- The console reads its API address and sign-in settings at runtime
  (`UECP_API_URL`, `UECP_OIDC_AUTHORITY`, `UECP_OIDC_CLIENT_ID`), so the
  published image works for any deployment without a rebuild.
- The Helm chart now passes `ANTHROPIC_API_KEY`, `VAULT_TOKEN`,
  `AZURE_ACCESS_TOKEN`, `UECP_REGION`, the customer signing keys and the rate
  limits, and can deploy the console, a PodDisruptionBudget and an
  autoscaler.
- Shopify and Stripe are wired into the API: both are discovery sources, and
  settlement reconciliation can read payouts live from Stripe.

### Changed

- The code is under a proprietary license (`LICENSE`), copyright JD Software
  Pvt Ltd; images are labelled `LicenseRef-Veridion-Proprietary` with vendor
  JD Software Pvt Ltd.

## [0.1.0] - 2026-12-17

First release of Veridion UECP: a policy firewall and audit layer between AI
agents (and people) and the ERP, CRM and commerce systems they write to.

### Included

- **Quote-to-Margin Firewall**: every quote is simulated (margin, credit,
  discount) and checked against tenant policies in OPA before it is committed;
  allow, hold for one-click approval (console or Slack), or block.
- **AI agent gateway**: an MCP server and `POST /v1/mcp/tool-intercept` for
  eight write tools (CRM quotes, intercompany transfers, promotions, ECO
  releases, purchase orders, stock transfers, patient record sync), with
  L1/L2/L3 autonomy, automatic corrections, idempotency keys and rollback.
- **Sign-in and roles**: OIDC for people, OAuth2 client credentials for
  agents, seven roles, API client admin.
- **Policies**: versioned policy sets in Postgres, editor with impact preview
  and conflict checks, and a compiler that turns SOP documents into signed,
  reviewed policies (uses the Claude API).
- **Shadow-mode discovery**: read-only Salesforce, Odoo and CSV connectors
  replay history against policies and produce a Leakage and Exposure Report.
- **Accountability**: entity resolution across systems, lineage per decision,
  margin variance explained by cause, signed evidence export, per-tenant
  hash-chained audit vault, sealed WORM archive (S3 Object Lock).
- **Deployment**: control plane and customer-hosted edge with signed policy
  bundles and 72-hour offline operation, TLS 1.3 / mTLS, KMS-wrapped
  tokenization keys (AWS, Vault, Azure), Helm chart, Docker images,
  data residency per region, a production start-up guard.
- **Industry packs**: Retail (promotion margin and MAP checks, settlement
  autopilot, Shopify and Stripe read-only), Manufacturing (ECO pre-flight,
  missed rebates, shortage rebalancing), Healthcare (lot recall quarantine,
  vendor credential checks, PHI tokenization for FHIR R4 and HL7 v2).
- **Compliance**: SOC 2 / ISO 27001 control evidence report; audit event
  feed for SIEM or message-bus export.
- **Console**: Next.js web console for all of the above.

### Not yet tested against live systems

Every integration below is built and covered by tests against recorded or
sample data, but has not run against a real account: Slack, a corporate
identity provider, Salesforce, Odoo, Shopify, Stripe, AWS KMS / Vault /
Azure Key Vault, S3 Object Lock, the Claude API (policy compiler), PLM
(Teamcenter, Windchill), EHRs (Epic, Cerner) and hospital ERPs. Clearing
journals and recall blocks are produced as actions but not written to an
ERP. Plan a pilot with each customer's systems before relying on them.

### Known limits

- PHI tokens are keyed HMAC pseudonyms, not NIST FF1 encryption.
- No native Kafka or NATS publisher; the audit event feed is pull-based.
- Load tested to about 200 requests/second on one node (p95 about 11 ms),
  not to the 50M events/day target.
- Multi-region means one deployment per region; there is no replication.
- The compliance report supports a SOC 2 / ISO 27001 audit; Veridion is not
  certified.
