# Changelog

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
