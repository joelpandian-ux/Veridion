"""Read-only source connectors, the YAML mapping contract and mapping suggestions."""

from uecp.connectors.base import ConnectorError, SourceConnector, SourceField
from uecp.connectors.mapper import MapResult, map_rows
from uecp.connectors.spec import ConnectorSpec, FieldMapping
from uecp.connectors.tokenize import Tokenizer
from uecp.connectors.transforms import LookupTables, TransformError

__all__ = [
    "ConnectorError",
    "ConnectorSpec",
    "FieldMapping",
    "LookupTables",
    "MapResult",
    "SourceConnector",
    "SourceField",
    "Tokenizer",
    "TransformError",
    "map_rows",
]
