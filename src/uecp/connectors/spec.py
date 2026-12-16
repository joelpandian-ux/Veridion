"""Connector adapter contract: declarative YAML mapping (CDM v1.2 section 3, FR-A01).

Example::

    connector_spec:
      adapter_id: "salesforce_cpq_rest"
      canonical_target: "CommercialQuote"
      source_object: "Quote"
      sync_mode: "POLL"
      cursor_field: "LastModifiedDate"
      group_by: "Id"                  # rows sharing this value form one object
      privacy_guardrails:
        tokenize_fields: ["Account.TaxId__c"]
      constants:
        actor_context.requested_action: "COMMIT_QUOTE"
      field_mappings:
        - source: "Id"
          target: "source_system.native_id"
        - source: "QuoteLineItems.Quantity"
          target: "line_items[].qty"
          transform: "TO_DECIMAL"
        - source: "QuoteLineItems.Product2.ProductCode"
          target: "line_items[].erp_landed_cost_unit"
          lookup_table: "STANDARD_COST_USD"

Targets are dotted paths into the canonical object; ``line_items[].x`` sets a
field on the line built from each source row.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

CanonicalTarget = Literal["CommercialQuote"]
SyncMode = Literal["POLL", "BATCH", "CDC_REALTIME"]


class PrivacyGuardrails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokenize_fields: list[str] = Field(default_factory=list)
    kms_key_uri: str | None = None  # customer-managed keys arrive with the edge split


class FieldMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    target: str
    transform: str | list[str] | None = None
    lookup_table: str | None = None
    match_priority: int | None = None
    default: Any = None
    required: bool = True

    def transforms(self) -> list[str]:
        if self.transform is None:
            return []
        return [self.transform] if isinstance(self.transform, str) else list(self.transform)


class ConnectorSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    adapter_id: str
    canonical_target: CanonicalTarget
    source_object: str = ""
    sync_mode: SyncMode = "POLL"
    cursor_field: str | None = None
    group_by: str | None = None
    privacy_guardrails: PrivacyGuardrails = Field(default_factory=PrivacyGuardrails)
    constants: dict[str, Any] = Field(default_factory=dict)
    field_mappings: list[FieldMapping]

    @classmethod
    def from_yaml(cls, text: str) -> ConnectorSpec:
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or "connector_spec" not in data:
            raise ValueError("expected a top-level 'connector_spec' mapping")
        return cls.model_validate(data["connector_spec"])

    @classmethod
    def from_file(cls, path: Path) -> ConnectorSpec:
        return cls.from_yaml(path.read_text())

    def to_yaml(self) -> str:
        body = self.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
        return yaml.safe_dump({"connector_spec": body}, sort_keys=False)
