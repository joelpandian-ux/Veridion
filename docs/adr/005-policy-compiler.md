# ADR 005: Policy compiler: the model fills a form, code decides

Status: accepted (Phase 2)

## Context

FR-B01..B03 ask for SOP documents to become enforced policies. Letting an
LLM write Rego or policy JSON directly would put unreviewable model output in
the enforcement path, and a wrong threshold costs real money.

## Decision

1. The model (Claude, through structured outputs) fills a typed intermediate
   representation (`uecp.compiler.ir`): rule type, threshold, severity, scope,
   approvers, exceptions, dates, a verbatim source quote and a confidence.
2. Deterministic code checks every proposed rule against the document: the
   quote must appear in the text (after whitespace/case/quote normalisation)
   and the threshold must appear in the quote. Failing rules are shown but
   left out. Exceptions the IR cannot express become warnings, never silent
   drops.
3. Compiled rules use the existing parameterised Rego rule types. New Rego
   is written by engineers only for genuinely new rule shapes.
4. Each compiled policy gets boundary tests (at, just below, just above the
   threshold) evaluated through the real Rego before review.
5. Four-eyes review: the uploader cannot approve. Approval re-checks that the
   active policy set has not changed since compilation, publishes a new
   version, and signs `{tenant, version, content_hash, draft, document hash,
   compiler, approver}` with Ed25519. The signature and public key go to the
   audit vault; edge nodes verify signatures in Phase 5.
6. A replacement dated in the future keeps the current rule until the day
   before, so a policy update never opens a gap.

## Consequences

Extraction quality is measured against a gold suite (`fixtures/sops`,
`scripts/eval_compiler.py`); the deterministic checks bound the damage of a
bad extraction to "rule left out", never "wrong number enforced".
