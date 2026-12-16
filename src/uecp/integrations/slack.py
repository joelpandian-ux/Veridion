"""Slack approval cards (FR-C03 b).

When a transaction is quarantined, every ``slack://<channel_id>`` entry in the
ticket's ``routed_to`` gets a card with Approve / Reject buttons. Slack posts
button clicks to ``POST /v1/integrations/slack/actions``; we verify Slack's
request signature, record the decision, and replace the card with the outcome.

Authorisation model for now: membership of the routed channel is the approval
right. Mapping Slack users to named approvers comes with SSO (NFR-04).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

import httpx

from uecp.firewall.approvals import ApprovalTicket

log = logging.getLogger(__name__)

SLACK_API = "https://slack.com/api"
MAX_SKEW_S = 300


def slack_channels(routed_to: list[str]) -> list[str]:
    return [r.removeprefix("slack://").split("/")[0] for r in routed_to if r.startswith("slack://")]


def approval_blocks(ticket: ApprovalTicket, summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Block Kit card for a pending ticket."""
    lines = [f"*{summary.get('title', 'Transaction quarantined')}*"]
    if summary.get("actor"):
        lines.append(f"Requested by `{summary['actor']}`")
    for k, v in summary.get("facts", {}).items():
        lines.append(f"• {k}: *{v}*")
    violated = summary.get("violations", [])
    value = json.dumps({"t": ticket.tenant_id, "id": ticket.approval_ticket_id})
    blocks: list[dict[str, Any]] = [
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}},
    ]
    if violated:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "\n".join(
                        f":warning: `{v['policy_id']}` {v['message']}" for v in violated
                    ),
                },
            }
        )
    blocks += [
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        f"Ticket {ticket.approval_ticket_id} · evaluation {ticket.evaluation_id}"
                    ),
                }
            ],
        },
        {
            "type": "actions",
            "block_id": "uecp_approval",
            "elements": [
                {
                    "type": "button",
                    "action_id": "uecp_approve",
                    "style": "primary",
                    "text": {"type": "plain_text", "text": "Approve"},
                    "value": value,
                },
                {
                    "type": "button",
                    "action_id": "uecp_reject",
                    "style": "danger",
                    "text": {"type": "plain_text", "text": "Reject"},
                    "value": value,
                },
            ],
        },
    ]
    return blocks


def decided_blocks(ticket: ApprovalTicket) -> list[dict[str, Any]]:
    icon = ":white_check_mark:" if ticket.status == "APPROVED" else ":no_entry:"
    text = (
        f"{icon} Ticket {ticket.approval_ticket_id} *{ticket.status.lower()}* "
        f"by {ticket.decided_by}"
    )
    return [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]


def verify_signature(
    signing_secret: str, timestamp: str, body: bytes, signature: str, now: float | None = None
) -> bool:
    """Slack request signing v0: HMAC-SHA256 over ``v0:{timestamp}:{body}``."""
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs((now if now is not None else time.time()) - ts) > MAX_SKEW_S:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = "v0=" + hmac.new(signing_secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class SlackAction:
    tenant_id: str
    ticket_id: str
    approve: bool
    slack_user: str
    response_url: str | None


def parse_action(body: bytes) -> SlackAction:
    form = parse_qs(body.decode())
    payload = json.loads(form["payload"][0])
    action = payload["actions"][0]
    if action["action_id"] not in ("uecp_approve", "uecp_reject"):
        raise ValueError(f"unexpected action {action['action_id']}")
    value = json.loads(action["value"])
    user = payload.get("user", {})
    return SlackAction(
        tenant_id=value["t"],
        ticket_id=value["id"],
        approve=action["action_id"] == "uecp_approve",
        slack_user=f"slack:{user.get('username') or user.get('id', 'unknown')}",
        response_url=payload.get("response_url"),
    )


class SlackNotifier:
    def __init__(
        self,
        bot_token: str,
        client: httpx.Client | None = None,
        background: bool = True,
    ) -> None:
        self._client = client or httpx.Client(timeout=5)
        self._headers = {"Authorization": f"Bearer {bot_token}"}
        self._pool = ThreadPoolExecutor(max_workers=2) if background else None

    def _run(self, fn: Any, *args: Any) -> None:
        # Posting to Slack must never add latency to the firewall path.
        if self._pool is not None:
            self._pool.submit(self._safe, fn, *args)
        else:
            self._safe(fn, *args)

    @staticmethod
    def _safe(fn: Any, *args: Any) -> None:
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - notification failures are logged, not raised
            log.exception("Slack notification failed")

    def ticket_opened(self, ticket: ApprovalTicket, summary: dict[str, Any]) -> None:
        for channel in slack_channels(ticket.routed_to):
            self._run(self._post_card, channel, ticket, summary)

    def _post_card(self, channel: str, ticket: ApprovalTicket, summary: dict[str, Any]) -> None:
        resp = self._client.post(
            f"{SLACK_API}/chat.postMessage",
            headers=self._headers,
            json={
                "channel": channel,
                "text": f"Approval needed: {summary.get('title', ticket.approval_ticket_id)}",
                "blocks": approval_blocks(ticket, summary),
            },
        )
        data = resp.json()
        if not data.get("ok"):
            raise RuntimeError(f"chat.postMessage failed: {data.get('error')}")

    def ticket_decided(self, ticket: ApprovalTicket, response_url: str | None) -> None:
        # Only ever call back to Slack's own hooks host.
        if response_url and response_url.startswith("https://hooks.slack.com/"):
            self._run(self._replace, response_url, ticket)

    def _replace(self, response_url: str, ticket: ApprovalTicket) -> None:
        self._client.post(
            response_url,
            json={
                "replace_original": True,
                "text": ticket.status,
                "blocks": decided_blocks(ticket),
            },
        )
