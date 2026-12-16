"""Slack approval cards (FR-C03 b).

When a transaction is quarantined, every ``slack://<channel_id>`` entry in the
ticket's ``routed_to`` gets a card with Approve / Reject buttons. Slack posts
button clicks to ``POST /v1/integrations/slack/actions``; we verify Slack's
request signature, record the decision, and replace the card with the outcome.

Named approvers (email addresses in ``routed_to``) also get the card as a
direct message, found with ``users.lookupByEmail``.

Who may click: a Slack user is mapped to their email (``users.info``, scope
``users:read.email``, or a static ``UECP_SLACK_USER_MAP``). The click counts
only if that email is one of the ticket's named approvers or one of the
policy set's ``approval_admins``, the same rule the console applies. Being in
the channel is not enough. Anyone else gets a private "not yours" reply and
the attempt is written to the audit vault.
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


class SlackDirectory:
    """Maps Slack user ids to email addresses and back, with a small cache."""

    def __init__(
        self,
        bot_token: str | None,
        static_map: dict[str, str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._token = bot_token
        self._client = client or httpx.Client(timeout=5)
        self._email_by_user: dict[str, str] = {k: v.lower() for k, v in (static_map or {}).items()}
        self._user_by_email: dict[str, str] = {v: k for k, v in self._email_by_user.items()}

    def _get(self, method: str, params: dict[str, str]) -> dict[str, Any] | None:
        if not self._token:
            return None
        r = self._client.get(
            f"{SLACK_API}/{method}",
            params=params,
            headers={"Authorization": f"Bearer {self._token}"},
        )
        data: dict[str, Any] = r.json()
        if not data.get("ok"):
            log.warning("Slack %s failed: %s", method, data.get("error"))
            return None
        return data

    def email_for(self, user_id: str) -> str | None:
        if user_id in self._email_by_user:
            return self._email_by_user[user_id]
        data = self._get("users.info", {"user": user_id})
        email = ((data or {}).get("user", {}).get("profile", {}) or {}).get("email")
        if not email:
            return None
        email = str(email).lower()
        self._email_by_user[user_id] = email
        self._user_by_email[email] = user_id
        return email

    def user_for(self, email: str) -> str | None:
        email = email.lower()
        if email in self._user_by_email:
            return self._user_by_email[email]
        data = self._get("users.lookupByEmail", {"email": email})
        user_id = (data or {}).get("user", {}).get("id")
        if not user_id:
            return None
        self._user_by_email[email] = str(user_id)
        self._email_by_user[str(user_id)] = email
        return str(user_id)


def may_decide(email: str | None, ticket: ApprovalTicket, approval_admins: list[str]) -> bool:
    if not email:
        return False
    e = email.lower()
    return e in {r.lower() for r in ticket.routed_to} or e in {a.lower() for a in approval_admins}


def approval_blocks(ticket: ApprovalTicket, summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Block Kit card for a pending ticket."""
    lines = [f"*{summary.get('title', 'Transaction quarantined')}*"]
    if summary.get("actor"):
        lines.append(f"Requested by `{summary['actor']}`")
    named = [r for r in ticket.routed_to if not r.startswith("slack://")]
    if named:
        lines.append("Approvers: " + ", ".join(named))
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
    slack_user_id: str = ""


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
        slack_user_id=str(user.get("id", "")),
    )


class SlackNotifier:
    def __init__(
        self,
        bot_token: str,
        client: httpx.Client | None = None,
        background: bool = True,
        directory: SlackDirectory | None = None,
    ) -> None:
        self._client = client or httpx.Client(timeout=5)
        self.directory = directory or SlackDirectory(bot_token, client=self._client)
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
        for email in (r for r in ticket.routed_to if "@" in r and "://" not in r):
            self._run(self._dm_card, email, ticket, summary)

    def _dm_card(self, email: str, ticket: ApprovalTicket, summary: dict[str, Any]) -> None:
        user_id = self.directory.user_for(email)
        if user_id:
            self._post_card(user_id, ticket, summary)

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

    def click_refused(self, response_url: str | None, text: str) -> None:
        """Tell only the person who clicked why their click did not count."""
        if response_url and response_url.startswith("https://hooks.slack.com/"):
            self._run(self._ephemeral, response_url, text)

    def _ephemeral(self, response_url: str, text: str) -> None:
        self._client.post(
            response_url,
            json={"response_type": "ephemeral", "replace_original": False, "text": text},
        )

    def _replace(self, response_url: str, ticket: ApprovalTicket) -> None:
        self._client.post(
            response_url,
            json={
                "replace_original": True,
                "text": ticket.status,
                "blocks": decided_blocks(ticket),
            },
        )
