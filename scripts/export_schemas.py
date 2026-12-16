"""Write JSON Schema (draft 2020-12) files for the canonical entities.

Usage: uv run python scripts/export_schemas.py [--check]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from uecp.cdm import CANONICAL_ENTITIES

OUT = Path(__file__).resolve().parents[1] / "schemas" / "cdm"
DIALECT = "https://json-schema.org/draft/2020-12/schema"


def render() -> dict[str, str]:
    files: dict[str, str] = {}
    for model in CANONICAL_ENTITIES:
        schema = model.model_json_schema(by_alias=True, mode="validation")
        schema = {
            "$schema": DIALECT,
            "$id": f"https://veridion.dev/schemas/cdm/v1.2/{model.__name__}.json",
            **schema,
        }
        files[f"{model.__name__}.json"] = json.dumps(schema, indent=2, sort_keys=False) + "\n"
    return files


def main() -> int:
    check = "--check" in sys.argv
    files = render()
    stale = []
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = OUT / name
        if check:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            path.write_text(text)
    if stale:
        print("Stale schemas (run scripts/export_schemas.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
