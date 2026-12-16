"""Pydantic models for the 8 canonical CDM v1.2 objects.

These models are the source of truth; ``scripts/export_schemas.py`` writes the
JSON Schema (draft 2020-12) files in ``schemas/cdm/`` from them, and a test
fails if the checked-in schemas drift from the models (see ADR 001).

Money is always ``Decimal`` (see ADR 002). Currency codes are ISO 4217.
"""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

Money = Annotated[Decimal, Field(max_digits=20, decimal_places=6)]
Pct = Annotated[Decimal, Field(ge=Decimal("-1000"), le=Decimal("1000"), decimal_places=6)]
CurrencyCode = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]


class CdmModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, frozen=True)


class SourceRef(CdmModel):
    """Deterministic source lineage key: where a canonical record came from."""

    vendor: str = Field(description="Source system type, e.g. salesforce_cpq, sap_s4hana")
    instance: str = Field(description="Source system instance, e.g. na-prod-01")
    native_id: str = Field(description="Primary key in the source system")


# --------------------------------------------------------------------------- #
# 1. LegalEntity  (SAP T001, NetSuite Subsidiary, SF Account business unit)
# --------------------------------------------------------------------------- #
class LegalEntity(CdmModel):
    uecp_entity_id: str
    tenant_id: str
    name: str
    tax_id: str | None = Field(default=None, description="TaxID / GSTIN / EIN")
    lei: str | None = Field(default=None, description="Legal Entity Identifier")
    functional_currency: CurrencyCode
    jurisdiction: str = Field(description="ISO 3166-2 style, e.g. US-DE, IN-KA")
    parent_entity_id: str | None = None
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 2. PartyCounterparty  (SAP BUT000/KNA1/LFA1, NetSuite Customer/Vendor, SF Account)
# --------------------------------------------------------------------------- #
class PartyRole(StrEnum):
    CUSTOMER = "CUSTOMER"
    VENDOR = "VENDOR"
    BOTH = "BOTH"


class PartyCounterparty(CdmModel):
    uecp_party_id: str
    tenant_id: str
    name: str
    role: PartyRole
    duns: str | None = None
    iban_hash: str | None = Field(
        default=None, description="sha256 of IBAN; raw IBAN never leaves edge"
    )
    tax_id_hash: str | None = None
    credit_limit: Money | None = None
    credit_currency: CurrencyCode | None = None
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 3. CatalogItem / SKU  (SAP MARA/MARC, NetSuite InventoryItem, SF Product2)
# --------------------------------------------------------------------------- #
class CatalogItem(CdmModel):
    uecp_sku_id: str
    tenant_id: str
    native_sku_code: str
    description: str | None = None
    gtin: str | None = Field(default=None, pattern=r"^\d{8,14}$")
    mpn: str | None = None
    cas_number: str | None = None
    uom_iso: str | None = None
    brand_code: str | None = None
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 4. BillOfMaterials  (SAP STKO/STPO, NetSuite AssemblyBOM, CPQ ProductBundle)
# --------------------------------------------------------------------------- #
class BomComponent(CdmModel):
    uecp_sku_id: str
    qty_per: Decimal
    uom_iso: str | None = None
    substitute_sku_ids: list[str] = Field(default_factory=list)
    safety_critical: bool = False


class BillOfMaterials(CdmModel):
    uecp_bom_id: str
    tenant_id: str
    parent_sku_id: str
    revision: str
    eco_number: str | None = None
    plant_code: str | None = None
    effective_from: date | None = None
    components: list[BomComponent]
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 5. CommercialQuote  (SAP VBAK QT, NetSuite Estimate, SF SBQQ__Quote__c)
#    Shape follows the CDM v1.2 "Canonical CommercialQuote & Margin Payload".
# --------------------------------------------------------------------------- #
class LegalEntityRef(CdmModel):
    uecp_entity_id: str
    currency: CurrencyCode
    jurisdiction: str


class BrandContext(CdmModel):
    brand_code: str
    sister_brands: list[str] = Field(default_factory=list)
    channel: str


class CounterpartyRef(CdmModel):
    uecp_party_id: str
    tax_id_hash: str | None = None
    credit_limit_usd: Money
    current_ar_exposure_usd: Money


class QuoteLineItem(CdmModel):
    line_no: int = Field(ge=1)
    uecp_sku_id: str
    gtin: str | None = None
    qty: Decimal = Field(gt=0)
    list_unit_price: Money = Field(ge=0)
    proposed_unit_price: Money = Field(ge=0)
    discount_pct: Pct | None = None
    erp_landed_cost_unit: Money = Field(ge=0)
    lot_allocation: str | None = None


class ActorType(StrEnum):
    HUMAN = "HUMAN"
    AI_AGENT = "AI_AGENT"
    RPA_BOT = "RPA_BOT"
    SYSTEM = "SYSTEM"


class ActorContext(CdmModel):
    actor_type: ActorType
    agent_id: str | None = None
    user_id: str | None = None
    requested_action: str


class CommercialQuote(CdmModel):
    schema_uri: str | None = Field(default=None, alias="$schema")
    uecp_event_id: str
    tenant_id: str
    source_system: SourceRef
    legal_entity: LegalEntityRef
    brand_context: BrandContext
    counterparty: CounterpartyRef
    line_items: list[QuoteLineItem] = Field(min_length=1)
    actor_context: ActorContext


# --------------------------------------------------------------------------- #
# 6. OrderCommitment  (SAP VBAK SO / EKKO PO, NetSuite SalesOrder/PurchaseOrder)
# --------------------------------------------------------------------------- #
class OrderKind(StrEnum):
    SALES_ORDER = "SALES_ORDER"
    PURCHASE_ORDER = "PURCHASE_ORDER"
    STOCK_TRANSFER = "STOCK_TRANSFER"


class OrderLine(CdmModel):
    line_no: int = Field(ge=1)
    uecp_sku_id: str
    qty: Decimal = Field(gt=0)
    unit_price: Money
    currency: CurrencyCode


class OrderCommitment(CdmModel):
    uecp_order_id: str
    tenant_id: str
    kind: OrderKind
    uecp_entity_id: str
    uecp_party_id: str | None = None
    po_number: str | None = None
    incoterms: str | None = None
    quote_ref: str | None = Field(default=None, description="uecp_quote_id this order came from")
    lines: list[OrderLine] = Field(min_length=1)
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 7. BatchLotTrace  (SAP MCH1/MCHA, NetSuite InventoryNumber, SF Asset)
# --------------------------------------------------------------------------- #
class LotStatus(StrEnum):
    RELEASED = "RELEASED"
    QUARANTINED = "QUARANTINED"
    RECALLED = "RECALLED"
    EXPIRED = "EXPIRED"


class BatchLotTrace(CdmModel):
    uecp_lot_id: str
    tenant_id: str
    uecp_sku_id: str
    lot_number: str
    expiry: date | None = None
    ndc: str | None = None
    udi: str | None = None
    status: LotStatus = LotStatus.RELEASED
    location_code: str | None = None
    qty_on_hand: Decimal | None = None
    source_refs: list[SourceRef] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 8. LedgerImpact  (SAP ACDOCA, NetSuite TransactionLine, SF RevenueSchedule)
# --------------------------------------------------------------------------- #
class LedgerImpact(CdmModel):
    uecp_journal_id: str
    tenant_id: str
    uecp_entity_id: str
    gl_account: str
    cost_center: str | None = None
    posting_date: date
    amount: Money = Field(description="Signed: debit positive, credit negative")
    currency: CurrencyCode
    fx_rate_to_functional: Decimal | None = None
    reference: str | None = None
    created_at: datetime | None = None
    source_refs: list[SourceRef] = Field(default_factory=list)
