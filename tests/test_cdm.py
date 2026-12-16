import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from uecp.cdm import CommercialQuote

ROOT = Path(__file__).resolve().parents[1]


def test_spec_example_validates(spec_quote: dict[str, Any]) -> None:
    q = CommercialQuote.model_validate(spec_quote)
    assert q.line_items[0].erp_landed_cost_unit == Decimal("268.50")
    assert q.actor_context.actor_type == "AI_AGENT"


def test_unknown_fields_rejected(spec_quote: dict[str, Any]) -> None:
    spec_quote["surprise"] = 1
    with pytest.raises(ValidationError):
        CommercialQuote.model_validate(spec_quote)


def test_quote_needs_lines(spec_quote: dict[str, Any]) -> None:
    spec_quote["line_items"] = []
    with pytest.raises(ValidationError):
        CommercialQuote.model_validate(spec_quote)


def test_checked_in_json_schemas_are_current() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "export_schemas.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout
