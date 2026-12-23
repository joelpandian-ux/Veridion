"""The live check must never report a pass it didn't earn, or leak a credential."""

from __future__ import annotations

import pytest

from uecp.livecheck import checks, main, run


def test_unconfigured_integrations_are_skipped_not_passed() -> None:
    results = run(checks(False, False), {})
    assert {r.status for r in results} == {"skipped"}
    assert next(r for r in results if r.name == "stripe").detail == "set UECP_LIVE_STRIPE_KEY"


def test_nothing_checked_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("UECP_LIVE_STRIPE_KEY", raising=False)
    assert main(["--only", "stripe"]) == 1


def test_a_failure_does_not_stop_the_rest_or_show_the_secret() -> None:
    def boom(env: object) -> str:
        raise RuntimeError("rejected token xoxb-very-secret at slack")

    results = run({"a": boom, "b": lambda env: "ok"}, {"UECP_SLACK_BOT_TOKEN": "xoxb-very-secret"})
    assert [r.status for r in results] == ["fail", "pass"]
    assert results[0].detail == "RuntimeError: rejected token [redacted] at slack"


def test_a_stripe_secret_key_is_refused() -> None:
    (r,) = run(
        {"stripe": checks(False, False)["stripe"]}, {"UECP_LIVE_STRIPE_KEY": "sk_live_abcdef"}
    )
    assert r.status == "fail" and "restricted" in r.detail and "sk_live_abcdef" not in r.detail
