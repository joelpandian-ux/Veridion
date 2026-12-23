"""How the load test turns several rounds into one verdict."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "load_test.py"
spec = importlib.util.spec_from_file_location("load_test", SCRIPT)
assert spec and spec.loader
load_test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load_test)


def _round(p95: float, errors: dict[str, int] | None = None) -> dict[str, Any]:
    return {
        "requests": 100,
        "concurrency": 8,
        "target_rate_rps": 60,
        "client_ms": {"p95": p95},
        "errors": errors or {},
    }


def test_one_noisy_round_does_not_decide_but_is_shown() -> None:
    r = load_test.summarise([_round(10), _round(384), _round(12)])
    assert r["client_ms"]["p95"] == 12
    assert r["round_p95_ms"] == [10, 384, 12] and r["p95_spread_ms"] == 374


def test_errors_in_any_round_count() -> None:
    r = load_test.summarise([_round(10), _round(9, {"HTTP 500": 2}), _round(11)])
    assert r["errors"] == {"HTTP 500": 2}


def test_regression_against_a_baseline_from_the_same_machine() -> None:
    base = {**_round(10), "host": {"cores": 4}}
    assert load_test.regression({**base, "client_ms": {"p95": 12.4}}, base, 25) is None
    assert "over 12.5 ms" in load_test.regression({**base, "client_ms": {"p95": 13}}, base, 25)
    with pytest.raises(ValueError, match="host"):
        load_test.regression({**base, "host": {"cores": 8}}, base, 25)
