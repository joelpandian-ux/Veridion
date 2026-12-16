# ADR 007: Entity resolution, lineage, variance to cause, rollback, evidence export

Status: accepted (Phase 4)

## Decisions

- **Entity resolution is deterministic and explainable.** Strong keys first
  (equal joins, different vetoes), then a name score: the larger of a
  typo-tolerant token Dice coefficient and whole-string similarity after
  removing legal suffixes. Dice keeps "Acme" from swallowing "Acme Industrial
  Valves". Thresholds: 0.92 auto-merge, 0.75 review. Reviewer decisions are
  stored and override scores; the previous crosswalk keeps golden ids stable.
  Raw tax ids are HMAC-tokenized on arrival. No model is involved, so the
  same input always gives the same golden records.
- **Lineage is derived from the audit vault**, not a separate graph store.
  Every node carries the hash of the entry that proves it. Agent writes now
  also record `write.compensation_available` against the evaluation, so the
  rollback token is reachable from the decision.
- **Variance uses a standard price/volume/mix bridge** over committed quotes
  (allowed, or quarantined and approved), with new and dropped products as
  their own lines so the effects sum exactly to the margin change. The price
  effect is attributed per line to the actor and firewall outcome.
- **Rollback execution stays at the edge.** UECP never holds ERP write
  credentials; the MCP gateway polls requested rollbacks, runs the
  compensating tool with idempotency key `rollback:<token>` and reports back.
- **Evidence exports are signed with the control-plane Ed25519 key** used for
  policy bundles, and verifiable offline. Exports are themselves audited.

## Known limits

- Variance and export read the tenant's whole audit chain; a time index on
  the vault is needed past a few hundred thousand entries.
- Entity resolution compares candidate pairs from shared tokens; it is meant
  for tens of thousands of records per kind, not millions.
