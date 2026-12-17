# ADR 008: Control plane / edge split, WORM archive and the Retail pack

Status: accepted (Phase 5)

## Context

The architecture blueprint puts enforcement inside the customer's network,
connected to a central control plane by an outbound-only mutual TLS channel,
with 72-hour disconnected operation, customer-managed tokenization keys and
WORM audit storage. The Retail playbook needs a promotion firewall and
settlement reconciliation.

## Decisions

- **One codebase, three roles** (`standalone`, `control`, `edge`). An edge
  swaps its policy store for a read-only `BundlePolicyStore` and wraps OPA so
  that an expired bundle raises, which routes decisions through the policy
  set's existing fail mode instead of new code paths.
- **Bundles carry the Rego**, not only the policy data, so an edge runs
  exactly the reviewed rules. The control plane signs `{content hash, tenant,
  version}` with the same Ed25519 key that signs compiled policies. Edges pin
  the public key and reject older versions (rollback protection). The bundle
  is rebuilt on each pull, so its 72-hour expiry renews while the link is up.
- **Heartbeats carry hashes only** (chain head, Merkle root, counts), so no
  transaction data leaves the customer network. The control plane anchors each
  heartbeat in its own chain, which makes later rewriting of edge history
  detectable.
- **mTLS in-process** (`uecp-serve` patches uvicorn's SSL context to TLS 1.3
  minimum) rather than requiring a service mesh; a mesh can still terminate
  TLS in front. Probes use TCP because kubelet has no client certificate.
- **Tokens carry their key version** (`tok_v1_...`). Rotation adds a version;
  `candidates()` lets matching span versions. Only wrapped keys sit in config;
  the customer's KMS unwraps them at start-up.
- **Archive segments are signed and chained** (each names the previous
  segment's SHA-256). Object Lock in COMPLIANCE mode prevents deletion; the
  chaining and signatures make tampering with any copy detectable. Sealing
  refuses to continue if the live chain no longer matches what was sealed.
- **Retail numbers come from reference data, not the agent**: landed cost,
  MAP and channel take rates are looked up server-side, so an agent cannot
  pass a flattering cost. The proposed cap is the minimum of the margin cap
  and the MAP cap, rounded down to a whole percent.
- **Settlement auto-clearing is a policy** (`settlement_auto_clear`) evaluated
  in OPA per variance, so the limit and the allowed causes are versioned,
  previewable and audited like any other rule.

## Not done yet

- Clearing journals are approved and audited but not written to NetSuite/SAP:
  there is no ledger write connector yet.
- Live Shopify, Stripe, AWS KMS, Vault, Azure Key Vault and S3 were not
  exercised; tests use recorded/mocked responses and a fake S3 that checks the
  Object Lock request parameters.
- An edge without a local Postgres keeps its audit chain in memory.
