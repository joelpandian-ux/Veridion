"""Intermediate representation the LLM fills in (FR-B01).

The model never writes Rego or policy JSON. It only fills in these typed
fields, each with a verbatim quote from the source document. Everything after
this point (grounding checks, policy entries, tests, explanations) is
deterministic code.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RuleType = Literal[
    "margin_floor",
    "credit_ceiling",
    "max_discount",
    "transfer_price_markup",
    "safety_stock_floor",
    "unsupported",
]
Severity = Literal["ALERT_ONLY", "AUTO_ADJUST", "BLOCK_WITH_OVERRIDE", "HARD_BLOCK"]


class ExtractedRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_type: RuleType = Field(
        description=(
            "margin_floor: minimum gross margin % on quotes. credit_ceiling: maximum credit "
            "utilisation % of a customer's limit. max_discount: maximum line discount % off "
            "list. transfer_price_markup: minimum intercompany transfer markup % over standard "
            "cost. safety_stock_floor: a stock transfer must not leave the supplying plant "
            "below safety stock. unsupported: a rule that fits none of these."
        )
    )
    title: str = Field(description="Short name for the rule, in the document's words.")
    threshold_pct: float | None = Field(
        description="The rule's percentage number exactly as written; null for safety_stock_floor."
    )
    severity: Severity = Field(
        description=(
            "HARD_BLOCK: never allowed. BLOCK_WITH_OVERRIDE: allowed only with named approval. "
            "AUTO_ADJUST: the system corrects the value (transfer pricing only). "
            "ALERT_ONLY: report but allow."
        )
    )
    brand_code: str | None = Field(description="Brand code the rule is limited to, or null.")
    channel: str | None = Field(description="Sales channel code the rule is limited to, or null.")
    uecp_entity_id: str | None = Field(description="Legal entity id it is limited to, or null.")
    jurisdiction: str | None = Field(description="Country/jurisdiction code, or null.")
    actor_type: str | None = Field(
        description="HUMAN or AI_AGENT if the rule only covers one kind of actor, or null."
    )
    approvers: list[str] = Field(description="Email addresses of people who may approve.")
    exceptions: list[str] = Field(
        description="Any exception or condition in the text that the fields above cannot express."
    )
    effective_from: str | None = Field(description="YYYY-MM-DD the rule starts, or null.")
    effective_to: str | None = Field(description="YYYY-MM-DD the rule ends, or null.")
    source_quote: str = Field(
        description="The sentence(s) stating the rule, copied verbatim from the document."
    )
    confidence: Literal["high", "medium", "low"]


class Extraction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[ExtractedRule]
    unsupported_statements: list[str] = Field(
        description="Verbatim policy statements that could not be expressed as rules."
    )
