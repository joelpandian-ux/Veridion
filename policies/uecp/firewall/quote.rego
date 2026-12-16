# Pre-write firewall rules for CommercialQuote commits (FR-C01..C03).
#
# input:
#   context:    {brand_code, channel, uecp_entity_id, jurisdiction, actor_type}
#   simulation: numbers from uecp.simulation.simulate_quote
#   policies:   the tenant's active policy set (see policies/tenants/*.json)
#
# Policy logic is parameterised data; this file holds the rule *types*.
# Phase 2 (policy compiler) generates new policy entries, not new Rego, for
# the common rule types, and new Rego only for genuinely new rule shapes.
package uecp.firewall

import rego.v1

# A policy applies when every key in its scope matches the request context.
# An empty scope applies everywhere.
applies(p) if {
	every k, v in object.get(p, "scope", {}) {
		input.context[k] == v
	}
}

violation(p, msg) := {
	"policy_id": p.policy_id,
	"rule_name": p.rule_name,
	"severity": p.severity,
	"message": msg,
}

violations contains v if {
	some p in input.policies
	p.type == "margin_floor"
	applies(p)
	input.simulation.projected_gross_margin_pct < p.params.min_margin_pct
	v := violation(p, sprintf("projected gross margin %.2f%% is below the %.2f%% floor", [
		input.simulation.projected_gross_margin_pct,
		p.params.min_margin_pct,
	]))
}

violations contains v if {
	some p in input.policies
	p.type == "credit_ceiling"
	applies(p)
	input.simulation.credit_utilization_pct > p.params.max_utilization_pct
	v := violation(p, sprintf("credit utilization %.2f%% exceeds the %.2f%% ceiling", [
		input.simulation.credit_utilization_pct,
		p.params.max_utilization_pct,
	]))
}

violations contains v if {
	some p in input.policies
	p.type == "max_discount"
	applies(p)
	input.simulation.max_line_discount_pct > p.params.max_discount_pct
	v := violation(p, sprintf("line discount %.2f%% exceeds the %.2f%% maximum", [
		input.simulation.max_line_discount_pct,
		p.params.max_discount_pct,
	]))
}

# Policies that applied to this request (for policy_checks_passed / audit).
evaluated contains p.policy_id if {
	some p in input.policies
	applies(p)
}

blocking_severities := {"BLOCK_WITH_OVERRIDE", "HARD_BLOCK"}

# Tiered enforcement (FR-C03). ALERT_ONLY violations are logged (L1 shadow)
# but never stop the write.
decision := "HARD_BLOCK" if {
	some v in violations
	v.severity == "HARD_BLOCK"
} else := "QUARANTINE_APPROVAL_REQUIRED" if {
	some v in violations
	v.severity in blocking_severities
} else := "ALLOW_COMMIT"
