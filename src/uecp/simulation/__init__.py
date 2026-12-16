"""Deterministic financial simulation. No floats, no LLMs."""

from uecp.simulation.margin import QuoteSimulation, compliant_unit_price, simulate_quote

__all__ = ["QuoteSimulation", "compliant_unit_price", "simulate_quote"]
