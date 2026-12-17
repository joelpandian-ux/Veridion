# Retail pack rule types (Retail playbook steps 1 and 3).
#
# PromotionPublish simulation (uecp.retail.promo.simulate_promotion):
#   min_net_margin_pct, worst_sku, map_undercut_count, map_undercuts,
#   suggested_max_discount_pct
# SettlementVariance simulation (uecp.retail.settlement):
#   cause, abs_variance_usd
package uecp.firewall

import rego.v1

# Net contribution margin after landed cost, FX and channel commission.
violations contains v if {
	some p in input.policies
	p.type == "promo_margin_floor"
	applies(p)
	input.simulation.min_net_margin_pct < p.params.min_net_margin_pct
	v := violation(p, sprintf("net contribution margin %.2f%% on %s is below the %.2f%% floor", [
		input.simulation.min_net_margin_pct,
		input.simulation.worst_sku,
		p.params.min_net_margin_pct,
	]))
}

# Minimum Advertised Price agreements.
violations contains v if {
	some p in input.policies
	p.type == "map_floor"
	applies(p)
	input.simulation.map_undercut_count > 0
	u := input.simulation.map_undercuts[0]
	v := violation(p, sprintf("promo price %.2f undercuts the %.2f MAP on %s (%d SKU(s) affected)", [
		u.promo_price,
		u.map_price,
		u.uecp_sku_id,
		input.simulation.map_undercut_count,
	]))
}

# L3 autopilot for settlement variances: only known benign causes, only small amounts.
violations contains v if {
	some p in input.policies
	p.type == "settlement_auto_clear"
	applies(p)
	not input.simulation.cause in {c | some c in p.params.auto_clear_causes}
	v := violation(p, sprintf("%s variances always go to accounting", [input.simulation.cause]))
}

violations contains v if {
	some p in input.policies
	p.type == "settlement_auto_clear"
	applies(p)
	input.simulation.cause in {c | some c in p.params.auto_clear_causes}
	input.simulation.abs_variance_usd >= p.params.max_auto_clear_usd
	v := violation(p, sprintf("variance $%.2f is at or above the $%.2f auto-clear limit", [
		input.simulation.abs_variance_usd,
		p.params.max_auto_clear_usd,
	]))
}
