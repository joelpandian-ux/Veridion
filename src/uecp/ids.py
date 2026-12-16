"""Identifier helpers.

The CDM identity standard is UUIDv7 (time-ordered) plus prefixed, human-readable
ids for API objects (``eval_<uuid7>``, ``apr_<n>``). Python < 3.14 has no
``uuid.uuid7`` so we implement RFC 9562 section 5.7 directly.
"""

from __future__ import annotations

import os
import time
import uuid


def uuid7(unix_ms: int | None = None) -> uuid.UUID:
    """Return an RFC 9562 version 7 UUID (48-bit ms timestamp + 74 random bits)."""
    ms = int(time.time() * 1000) if unix_ms is None else unix_ms
    if not 0 <= ms < 1 << 48:
        raise ValueError("timestamp out of range for UUIDv7")
    rand = int.from_bytes(os.urandom(10), "big")
    rand_a = rand >> 68 & 0xFFF  # 12 bits
    rand_b = rand & ((1 << 62) - 1)  # 62 bits
    value = ms << 80 | 0x7 << 76 | rand_a << 64 | 0b10 << 62 | rand_b
    return uuid.UUID(int=value)


def prefixed(prefix: str) -> str:
    """Return ``<prefix>_<uuid7>``, e.g. ``eval_0193d4a2-...``."""
    return f"{prefix}_{uuid7()}"
