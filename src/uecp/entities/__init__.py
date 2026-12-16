"""Entity resolution: golden records for parties and products across systems."""

from uecp.entities.resolve import (
    GoldenRecord,
    MatchEvidence,
    Resolution,
    SourceRecord,
    name_similarity,
    normalise_name,
    resolve,
)

__all__ = [
    "GoldenRecord",
    "MatchEvidence",
    "Resolution",
    "SourceRecord",
    "name_similarity",
    "normalise_name",
    "resolve",
]
