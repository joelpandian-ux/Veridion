# ADR 002: Money and percentage arithmetic

Status: accepted (2026-12-16)

## Decision
- All money and percentage maths uses `decimal.Decimal`, never `float`.
- Money rounds half-up to cents; percentages round half-up to 2 decimals, after
  the full-precision calculation. The full-precision trace is stored in the
  audit vault.
- Suggested compliant prices round **up** to the tenant's price increment
  (default 0.05), so a suggestion can never land below the policy floor.
- Values are passed to OPA as JSON numbers only for threshold comparisons; no
  arithmetic happens in Rego.
- LLMs never produce numbers that are written to a system of record. Any
  LLM-proposed figure is recomputed by the deterministic solver first.
