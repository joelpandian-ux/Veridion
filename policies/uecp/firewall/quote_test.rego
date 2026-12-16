package uecp.firewall_test

import rego.v1

import data.uecp.firewall

policies := [
	{
		"policy_id": "POL-FIN-BRAND-APEX-04",
		"type": "margin_floor",
		"object": "CommercialQuote",
		"rule_name": "B2B Direct Minimum Contribution Margin Floor (22%)",
		"severity": "BLOCK_WITH_OVERRIDE",
		"scope": {"brand_code": "APEX_PRO", "channel": "B2B_DIRECT"},
		"params": {"min_margin_pct": 22},
	},
	{
		"policy_id": "POL-FIN-CREDIT-01",
		"type": "credit_ceiling",
		"object": "CommercialQuote",
		"rule_name": "Counterparty credit limit ceiling",
		"severity": "HARD_BLOCK",
		"scope": {},
		"params": {"max_utilization_pct": 100},
	},
	{
		"policy_id": "POL-FIN-DISC-02",
		"type": "max_discount",
		"object": "CommercialQuote",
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
	inp := {"object": "CommercialQuote", "context": ctx, "policies": policies, "simulation": sim(14.76, 98.15, 25)}
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as inp
	ids := {v.policy_id | some v in firewall.violations with input as inp}
	ids == {"POL-FIN-BRAND-APEX-04", "POL-FIN-DISC-02"}
}

test_healthy_quote_is_allowed if {
	inp := {"object": "CommercialQuote", "context": ctx, "policies": policies, "simulation": sim(30, 50, 10)}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	count(firewall.violations) == 0 with input as inp
}

test_alert_only_does_not_block if {
	inp := {"object": "CommercialQuote", "context": ctx, "policies": policies, "simulation": sim(30, 50, 25)}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	count(firewall.violations) == 1 with input as inp
}

test_credit_breach_hard_blocks if {
	inp := {"object": "CommercialQuote", "context": ctx, "policies": policies, "simulation": sim(14, 101, 0)}
	firewall.decision == "HARD_BLOCK" with input as inp
}

test_scope_excludes_other_brand if {
	inp := {
		"object": "CommercialQuote",
		"context": {"brand_code": "VOLT_IND", "channel": "B2B_DIRECT"},
		"policies": policies,
		"simulation": sim(10, 50, 0),
	}
	firewall.decision == "ALLOW_COMMIT" with input as inp
	not "POL-FIN-BRAND-APEX-04" in firewall.evaluated with input as inp
}

sto_policies := [
	{
		"policy_id": "POL-TAX-OECD-TP-02",
		"type": "transfer_price_markup",
		"object": "StockTransfer",
		"rule_name": "Arm's-length cost-plus transfer pricing (6%)",
		"severity": "AUTO_ADJUST",
		"scope": {},
		"params": {"min_markup_pct": 6},
	},
	{
		"policy_id": "POL-MFG-SAFETY-STOCK-01",
		"type": "safety_stock_floor",
		"object": "StockTransfer",
		"rule_name": "Supplying plant keeps safety stock",
		"severity": "BLOCK_WITH_OVERRIDE",
		"scope": {},
		"params": {},
	},
]

sto(markup, after) := {
	"object": "StockTransfer",
	"context": {},
	"policies": array.concat(policies, sto_policies),
	"simulation": {
		"transfer_markup_pct": markup,
		"supplying_qty_after": after,
		"supplying_safety_stock": 500,
	},
}

test_sto_low_markup_is_auto_adjust_only if {
	inp := sto(0.56, 3000)
	firewall.decision == "ALLOW_COMMIT" with input as inp
	{v.policy_id | some v in firewall.violations with input as inp} == {"POL-TAX-OECD-TP-02"}
	firewall.evaluated == {"POL-TAX-OECD-TP-02", "POL-MFG-SAFETY-STOCK-01"} with input as inp
}

test_sto_below_safety_stock_quarantined if {
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as sto(10, 100)
}
