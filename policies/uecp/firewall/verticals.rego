# Manufacturing and Healthcare pack rule types (Vertical playbooks 1 and 3).
#
# EngineeringChange simulation (uecp.manufacturing.eco.simulate_eco):
#   safety_critical, max_plant_stock_value_usd, plants_with_stock
# SupplyOrder simulation (uecp.healthcare.supply):
#   recalled_lots, expired_credentials
# PatientDataEgress simulation (uecp.healthcare.phi):
#   phi_field_count, phi_fields, destination
package uecp.firewall

import rego.v1

# POL-MFG-ECO-BURN-02: exhaust non-safety-critical stock before cutover.
violations contains v if {
	some p in input.policies
	p.type == "eco_stock_burn"
	applies(p)
	not input.simulation.safety_critical
	input.simulation.max_plant_stock_value_usd >= p.params.min_stock_value_usd
	v := violation(p, sprintf("cutover would strand $%.2f of the old component at %v", [
		input.simulation.max_plant_stock_value_usd,
		input.simulation.plants_with_stock,
	]))
}

# No purchase, transfer or dispense of a recalled or quarantined lot.
violations contains v if {
	some p in input.policies
	p.type == "recalled_lot_block"
	applies(p)
	count(input.simulation.recalled_lots) > 0
	v := violation(p, sprintf("lot(s) %v are under recall or quarantine", [input.simulation.recalled_lots]))
}

# No order to a vendor whose credential (license, certification) has lapsed.
violations contains v if {
	some p in input.policies
	p.type == "vendor_credential_valid"
	applies(p)
	count(input.simulation.expired_credentials) > 0
	v := violation(p, sprintf("vendor credential(s) expired: %v", [input.simulation.expired_credentials]))
}

# PHI may leave the trusted network only as tokens.
violations contains v if {
	some p in input.policies
	p.type == "phi_egress_redaction"
	applies(p)
	input.simulation.phi_field_count > 0
	v := violation(p, sprintf("%d PHI field(s) bound for %s will be tokenized", [
		input.simulation.phi_field_count,
		input.simulation.destination,
	]))
}
