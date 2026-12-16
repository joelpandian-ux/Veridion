"""UECP Canonical Data Model (CDM v1.2)."""

from uecp.cdm.models import (
    ActorContext,
    ActorType,
    BatchLotTrace,
    BillOfMaterials,
    BomComponent,
    BrandContext,
    CatalogItem,
    CommercialQuote,
    CounterpartyRef,
    LedgerImpact,
    LegalEntity,
    LegalEntityRef,
    OrderCommitment,
    OrderLine,
    PartyCounterparty,
    QuoteLineItem,
    SourceRef,
)

CANONICAL_ENTITIES = (
    LegalEntity,
    PartyCounterparty,
    CatalogItem,
    BillOfMaterials,
    CommercialQuote,
    OrderCommitment,
    BatchLotTrace,
    LedgerImpact,
)

__all__ = [
    "CANONICAL_ENTITIES",
    "ActorContext",
    "ActorType",
    "BatchLotTrace",
    "BillOfMaterials",
    "BomComponent",
    "BrandContext",
    "CatalogItem",
    "CommercialQuote",
    "CounterpartyRef",
    "LedgerImpact",
    "LegalEntity",
    "LegalEntityRef",
    "OrderCommitment",
    "OrderLine",
    "PartyCounterparty",
    "QuoteLineItem",
    "SourceRef",
]
