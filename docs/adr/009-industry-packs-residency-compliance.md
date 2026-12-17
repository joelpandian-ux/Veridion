# ADR 009: Manufacturing and Healthcare packs, residency, compliance evidence

Status: accepted (Phase 6)

## Context

Phase 6 of the roadmap adds the remaining vertical playbooks (Manufacturing,
Healthcare) and the platform work needed to sell into regulated customers:
data residency, an export path for audit events, and evidence for SOC 2 and
ISO 27001 audits.

## Decisions

1. **Vertical writes reuse the gateway.** `plm.release_eco`,
   `erp.create_purchase_order`, `erp.transfer_stock` and
   `crm.sync_patient_record` are handlers in `McpGateway`, sharing one tail
   (`_finish`) for autonomy, tickets, audit and rollback tokens. The rule
   types live in `policies/uecp/firewall/verticals.rego`. Numbers come from
   reference data, never from the agent.
2. **ECO pre-flight proposes, it does not rewrite.** The ECO handler returns
   `proposed_arguments` (per-plant dates, POs to cancel) rather than
   `adjusted_arguments`, because changing an engineering release is a human
   decision. Safety-critical components are never phased: they cut over and
   the old stock is quarantined.
3. **Recalls are rebuilt from the audit vault.** A recall is an audited L3
   action (`healthcare.recall`); the in-memory registry the gateway checks is
   rebuilt from the vault on start-up, so a restart cannot forget a recall.
4. **PHI never enters the vault.** For `crm.sync_patient_record` the audit
   entry holds the tokenized record and a SHA-256 of the original arguments.
   Tokens are keyed HMAC-SHA256, format-preserving, deterministic per tenant
   and field. They are pseudonyms, not FF1 encryption; a customer that needs
   reversibility uses FF1 in its own HSM with the same token format.
   Redaction applies at every autonomy level, including shadow mode.
5. **Residency is enforced where policy sets load.** `ResidencyGuard` wraps
   the policy repository: every tenant-scoped request loads the tenant's
   policy set first, so this is a single choke point. Mismatches return
   421 Misdirected Request. Tenants without a region are served anywhere.
6. **Export is pull, not push.** `GET /v1/audit/events` is a cursor feed of
   hash-chained entries; a Kafka Connect HTTP source or a small NATS bridge
   can publish it. No Kafka or NATS client is bundled yet.
7. **Compliance evidence is honest about scope.** The endpoint reports only
   controls the platform can observe and marks the rest `manual`.

## Not done

- Native Kafka/NATS publishers and a 50M events/day load test.
- Multi-region replication of the control plane (residency is enforced, but
  each region is a separate deployment).
- Live FHIR/HL7 interfaces (Epic, Cerner) and PLM connectors (Teamcenter,
  Windchill); tests use fixtures.
