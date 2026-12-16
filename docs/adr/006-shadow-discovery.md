# ADR 006: Shadow-mode discovery and the connector contract

Status: accepted (Phase 3)

## Context

Before a customer lets UECP stop a single write, they need to see what it
would have caught on their own history, in dollars, without UECP touching
their systems (FRD FR-A01..A04, roadmap Phase 3).

## Decision

- **Read-only adapters behind one protocol** (`SourceConnector.describe/read`).
  There is no write method. Salesforce uses GET-only REST/SOQL; Odoo calls are
  checked against an allow-list of read methods. Both poll on a cursor field
  (`LastModifiedDate`, `write_date`) and take no locks. Everything spliced into
  SOQL is validated as an identifier or ISO date first.
- **Declarative YAML mapping** (CDM v1.2 section 3): dotted target paths,
  `line_items[].x` for per-line fields, named transforms, lookup tables and
  constants. Lookup tables are also how ERP facts (standard cost, credit
  limit, AR) enrich CRM records until entity resolution lands in Phase 4.
- **Tokenize before mapping**: listed fields become `tok_` + HMAC-SHA256 keyed
  per deployment, deterministic per tenant so records still join.
- **Suggestions, not auto-mapping**: rules (name/type similarity) always run;
  Claude is optional and only sees field names, types and truncated samples,
  never tokenized fields. Disagreements are capped below the confidence
  threshold so a person must confirm them.
- **Replay uses the live firewall's maths and Rego** with the policies in
  effect on `as_of`, but writes no tickets and no evaluation records. One
  `discovery.run` audit entry records source, spec, policy version and totals.
- **Dollar impact per category, never summed**: margin below floor, AR above
  the credit line, discount above the cap. Discount overage and margin leakage
  can be the same dollars.
- Source credentials are request-scoped and never stored; live hosts are
  restricted to an allow-listed set of domain suffixes (SSRF guard).

## Consequences

- AR exposure comes from a point-in-time lookup, so replayed credit numbers
  overstate exposure when many quotes for one account are replayed together.
  Running AR by date needs the ledger connector (Phase 4).
- CDC (Salesforce Change Data Capture, Debezium) and NetSuite/SAP adapters are
  not built yet; `sync_mode: CDC_REALTIME` is accepted in specs but polls.
