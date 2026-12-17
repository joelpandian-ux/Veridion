package uecp.firewall_test

import rego.v1

import data.uecp.firewall

eco := [{
	"policy_id": "ECO", "type": "eco_stock_burn", "object": "EngineeringChange", "rule_name": "e",
	"severity": "BLOCK_WITH_OVERRIDE", "scope": {}, "params": {"min_stock_value_usd": 10000},
}]

test_eco_with_stranded_stock_needs_approval if {
	firewall.decision == "QUARANTINE_APPROVAL_REQUIRED" with input as {
		"object": "EngineeringChange",
		"context": {}, "policies": eco, "simulation": {
			"safety_critical": false,
			"max_plant_stock_value_usd": 185010, "plants_with_stock": ["PL_DE_01"],
		},
	}
}

test_safety_critical_eco_cuts_over if {
	firewall.decision == "ALLOW_COMMIT" with input as {
		"object": "EngineeringChange",
		"context": {}, "policies": eco, "simulation": {
			"safety_critical": true,
			"max_plant_stock_value_usd": 185010, "plants_with_stock": ["PL_DE_01"],
		},
	}
}

supply := [
	{
		"policy_id": "LOT", "type": "recalled_lot_block", "object": "SupplyOrder", "rule_name": "l",
		"severity": "HARD_BLOCK", "scope": {}, "params": {},
	},
	{
		"policy_id": "CRED", "type": "vendor_credential_valid", "object": "SupplyOrder", "rule_name": "c",
		"severity": "HARD_BLOCK", "scope": {}, "params": {},
	},
]

test_recalled_lot_hard_blocked if {
	firewall.decision == "HARD_BLOCK" with input as {
		"object": "SupplyOrder", "context": {},
		"policies": supply, "simulation": {"recalled_lots": ["LOT-8841-X"], "expired_credentials": []},
	}
}

test_clean_order_allowed if {
	firewall.decision == "ALLOW_COMMIT" with input as {
		"object": "SupplyOrder", "context": {},
		"policies": supply, "simulation": {"recalled_lots": [], "expired_credentials": []},
	}
}
