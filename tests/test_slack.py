from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest
from conftest import ALL, TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.config import Settings
from uecp.firewall.approvals import ApprovalTicket
from uecp.integrations.slack import (
    SlackDirectory,
    SlackNotifier,
    approval_blocks,
    parse_action,
    slack_channels,
    verify_signature,
)

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"
SECRET = "test-signing-secret"


def sign(body: bytes, ts: int | None = None) -> dict[str, str]:
    ts = ts or int(time.time())
    sig = hmac.new(SECRET.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return {
        "X-Slack-Request-Timestamp": str(ts),
        "X-Slack-Signature": f"v0={sig}",
        "Content-Type": "application/x-www-form-urlencoded",
    }


VP = "regional_vp_finance@example.com"
USERS = {"U123": VP, "U999": "intern@example.com"}


def click(ticket_id: str, approve: bool = True, user: str = "U123") -> bytes:
    payload = {
        "type": "block_actions",
        "user": {"id": user, "username": "vp.finance" if user == "U123" else "someone"},
        "response_url": "https://hooks.slack.com/actions/T/1/abc",
        "actions": [
            {
                "action_id": "uecp_approve" if approve else "uecp_reject",
                "value": json.dumps({"t": TENANT, "id": ticket_id}),
            }
        ],
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


class Recorder:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200, json={"ok": True})


@pytest.fixture
def setup(opa_url: str) -> tuple[TestClient, Recorder]:
    rec = Recorder()
    http = httpx.Client(transport=httpx.MockTransport(rec))
    notifier = SlackNotifier(
        "xoxb-test",
        client=http,
        background=False,
        directory=SlackDirectory("xoxb-test", USERS, client=http),
    )
    settings = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        slack_signing_secret=SECRET,
        auth_secret=TEST_SECRET,
    )
    app = create_app(settings, vault=InMemoryAuditVault(), notifier=notifier)
    return TestClient(app), rec


def test_signature_verification() -> None:
    body = b"payload=x"
    h = sign(body)
    ts, sig = h["X-Slack-Request-Timestamp"], h["X-Slack-Signature"]
    assert verify_signature(SECRET, ts, body, sig)
    assert not verify_signature(SECRET, ts, body + b"tampered", sig)
    assert not verify_signature("other", ts, body, sig)
    old = sign(body, ts=int(time.time()) - 3600)
    assert not verify_signature(
        SECRET, old["X-Slack-Request-Timestamp"], body, old["X-Slack-Signature"]
    )
    assert not verify_signature(SECRET, "not-a-number", body, sig)


def test_card_contents() -> None:
    t = ApprovalTicket("apr_00001", TENANT, "eval_1", ["slack://C04FINANCE"], ["POL-1"])
    blocks = approval_blocks(
        t,
        {
            "title": "Quote Q-1",
            "facts": {"Gross margin": "14.76%"},
            "violations": [{"policy_id": "POL-1", "message": "below floor"}],
        },
    )
    text = json.dumps(blocks)
    assert "Quote Q-1" in text and "14.76%" in text and "below floor" in text
    buttons = blocks[-1]["elements"]
    assert [b["action_id"] for b in buttons] == ["uecp_approve", "uecp_reject"]
    assert json.loads(buttons[0]["value"]) == {"t": TENANT, "id": "apr_00001"}
    assert slack_channels(["a@example.com", "slack://C04FINANCE/p1"]) == ["C04FINANCE"]


def test_quarantine_posts_card_and_click_approves(
    setup: tuple[TestClient, Recorder], spec_quote: dict[str, Any]
) -> None:
    client, rec = setup
    H = bearer(ALL)
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]

    # One card to the finance channel, one direct message to the named approver.
    assert len(rec.requests) == 2
    posted = [json.loads(r.content) for r in rec.requests]
    assert all(r.url == "https://slack.com/api/chat.postMessage" for r in rec.requests)
    assert rec.requests[0].headers["Authorization"] == "Bearer xoxb-test"
    assert [p["channel"] for p in posted] == ["C04FINANCE", "U123"]
    assert "14.76%" in json.dumps(posted[0]["blocks"])
    assert VP in json.dumps(posted[0]["blocks"])

    body = click(ticket)
    r = client.post("/v1/integrations/slack/actions", content=body, headers=sign(body))
    assert r.status_code == 200
    t = client.get("/v1/approvals", headers=H).json()[0]
    assert t["status"] == "APPROVED" and t["decided_by"] == VP
    # The card is replaced with the outcome via Slack's response_url.
    assert str(rec.requests[-1].url) == "https://hooks.slack.com/actions/T/1/abc"
    assert "approved" in rec.requests[-1].content.decode()

    # A second click doesn't change the decision.
    body = click(ticket, approve=False)
    assert (
        client.post("/v1/integrations/slack/actions", content=body, headers=sign(body)).status_code
        == 200
    )
    assert client.get("/v1/approvals", headers=H).json()[0]["status"] == "APPROVED"
    packet = client.get(f"/v1/audit/packets/{ev['evaluation_id']}", headers=H).json()
    assert [e["kind"] for e in packet["entries"]] == ["firewall.evaluation", "approval.decision"]


def test_unsigned_click_rejected(setup: tuple[TestClient, Recorder]) -> None:
    client, _ = setup
    body = click("apr_00001")
    headers = sign(body)
    headers["X-Slack-Signature"] = "v0=" + "0" * 64
    assert (
        client.post("/v1/integrations/slack/actions", content=body, headers=headers).status_code
        == 401
    )


def test_response_url_must_be_slack() -> None:
    rec = Recorder()
    n = SlackNotifier(
        "x", client=httpx.Client(transport=httpx.MockTransport(rec)), background=False
    )
    t = ApprovalTicket("apr_1", TENANT, "e", [], [])
    n.ticket_decided(t, "http://169.254.169.254/latest/meta-data")
    assert rec.requests == []


def test_parse_action_rejects_foreign_actions() -> None:
    payload = {"actions": [{"action_id": "something_else", "value": "{}"}]}
    with pytest.raises(ValueError):
        parse_action(urlencode({"payload": json.dumps(payload)}).encode())


def test_click_from_someone_not_routed_is_refused(
    setup: tuple[TestClient, Recorder], spec_quote: dict[str, Any]
) -> None:
    client, rec = setup
    H = bearer(ALL)
    ev = client.post("/v1/firewall/evaluate", json=spec_quote, headers=H).json()
    ticket = ev["remediation_workflow"]["approval_ticket_id"]

    for user in ("U999", "U_UNKNOWN"):  # wrong person; no email found
        body = click(ticket, user=user)
        r = client.post("/v1/integrations/slack/actions", content=body, headers=sign(body))
        assert r.status_code == 200
        reply = json.loads(rec.requests[-1].content)
        assert reply["response_type"] == "ephemeral" and "not recorded" in reply["text"]

    assert client.get("/v1/approvals", headers=H).json()[0]["status"] == "PENDING"
    packet = client.get(f"/v1/audit/packets/{ev['evaluation_id']}", headers=H).json()
    kinds = [e["kind"] for e in packet["entries"]]
    assert kinds == ["firewall.evaluation", "approval.refused", "approval.refused"]


def test_directory_looks_up_slack_and_caches() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("users.info"):
            return httpx.Response(
                200, json={"ok": True, "user": {"id": "U7", "profile": {"email": "A@Example.com"}}}
            )
        return httpx.Response(200, json={"ok": False, "error": "users_not_found"})

    d = SlackDirectory("xoxb", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert d.email_for("U7") == "a@example.com"
    assert d.email_for("U7") == "a@example.com"
    assert d.user_for("a@example.com") == "U7"
    assert calls == ["/api/users.info"]
    assert d.user_for("nobody@example.com") is None
    assert SlackDirectory(None).email_for("U1") is None
