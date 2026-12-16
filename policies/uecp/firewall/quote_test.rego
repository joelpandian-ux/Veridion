package uecp.firewall_test

import rego.v1

import data.uecp.firewall

policies := [
	{
		"policy_id": "POL-FIN-BRAND-APEX-04",
		"type": "margin_floor",
		"rule_name": "B2B Direct Minimum Contribution Margin Floor (22%)",
		"severity": "BLOCK_WITH_OVERRIDE",
		"scope": {"brand_code": "APEX_PRO", "channel": "B2B_DIRECT"},
		"params": {"min_margin_pct": 22},
	},
	{
		"policy_id": "POL-FIN-CREDIT-01",
		"type": "credit_ceiling",
		"rule_name": "Counterparty credit limit ceiling",
		"severity": "HARD_BLOCK",
		"scope": {},
		"params": {"max_utilization_pct": 100},
	},
	{
		"policy_id": "POL-FIN-DISC-02",
		"type": "max_discount",
		"rule_name": "Maximum line discount (B2B direct)",
		"severity": "ALERT_ONLY",
		"scope": {"channel": "B2B_DIRECT"},
		"params": {"max_discount_pct": 20},
	},
]

ctx := {"brand_code": "APEX_PRO", "channel": "B2B_DIRECT"}

sim(margin, util, disc) := {
	"projected_gross_margin_pct": margin,
	"credit_utilization_pct": util,
	"max_line_discount_pct": disc,
}

test_spec_example_is_quarantined if {
	inp := {"context": ctx, "policies": policies, "simulation": sim(14.76, 98.15, 25)}
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as inp
	ids := {v.policy_id | some v in firewall.violations with input as inp}
	ids == {"POL-FIN-BRAND-APEX-04", "POL-FIN-DISC-02"}
}

test_healthy_quote_is_allowed if {
	inp := {"context": ctx, "policies": policies, "simulation": sim(30, 50, 10)}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	count(firewall.violations) == 0 with input as inp
}

test_alert_only_does_not_block if {
	inp := {"context": ctx, "policies": policies, "simulation": sim(30, 50, 25)}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	count(firewall.violations) == 1 with input as inp
}

test_credit_breach_hard_blocks if {
	inp := {"context": ctx, "policies": policies, "simulation": sim(14, 101, 0)}
	firewall.decision == "HARD_BLOCK" with input as inp
}

test_scope_excludes_other_brand if {
	inp := {
		"context": {"brand_code": "VOLT_IND", "channel": "B2B_DIRECT"},
		"policies": policies,
		"simulation": sim(10, 50, 0),
	}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	not "POL-FIN-BRAND-APEX-04" in firewall.evaluated with input as inp
}
