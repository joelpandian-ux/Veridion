package uecp.firewall_test

import rego.v1

import data.uecp.firewall

promo_policies := [
	{
		"policy_id": "M", "type": "promo_margin_floor", "object": "PromotionPublish", "rule_name": "m",
		"severity": "BLOCK_WITH_OVERRIDE", "scope": {}, "params": {"min_net_margin_pct": 18},
	},
	{
		"policy_id": "MAP", "type": "map_floor", "object": "PromotionPublish", "rule_name": "map",
		"severity": "HARD_BLOCK", "scope": {}, "params": {},
	},
]

test_flash_sale_blocked if {
	firewall.decision == "HARD_BLOCK" with input as {
		"object": "PromotionPublish", "context": {}, "policies": promo_policies,
		"simulation": {
			"min_net_margin_pct": 11, "worst_sku": "S1", "map_undercut_count": 1,
			"map_undercuts": [{"uecp_sku_id": "S1", "promo_price": 65, "map_price": 78}],
		},
	}
}

test_compliant_promo_allowed if {
	firewall.decision == "ALLOW_COMMIT" with input as {
		"object": "PromotionPublish", "context": {}, "policies": promo_policies,
		"simulation": {
			"min_net_margin_pct": 23, "worst_sku": "S1", "map_undercut_count": 0,
			"map_undercuts": [],
		},
	}
}

clear := [{
	"policy_id": "AC", "type": "settlement_auto_clear", "object": "SettlementVariance",
	"rule_name": "ac", "severity": "BLOCK_WITH_OVERRIDE", "scope": {},
	"params": {"max_auto_clear_usd": 500, "auto_clear_causes": ["fx_rounding", "fee_rate_shift"]},
}]

test_small_benign_variance_auto_clears if {
	firewall.decision == "ALLOW_COMMIT" with input as {
		"object": "SettlementVariance", "context": {},
		"policies": clear, "simulation": {"cause": "fx_rounding", "abs_variance_usd": 0.03},
	}
}

test_chargeback_escalates if {
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as {
		"object": "SettlementVariance",
		"context": {}, "policies": clear, "simulation": {"cause": "chargeback", "abs_variance_usd": 5},
	}
}

test_large_benign_variance_escalates if {
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as {
		"object": "SettlementVariance",
		"context": {}, "policies": clear, "simulation": {"cause": "fee_rate_shift", "abs_variance_usd": 500},
	}
}
