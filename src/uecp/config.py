from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    opa_url: str
    database_url: str | None
    policy_dir: Path
    reference_dir: Path = REPO_ROOT / "fixtures" / "reference"
    run_migrations: bool = True
    slack_bot_token: str | None = None
    slack_signing_secret: str | None = None
    cors_origins: tuple[str, ...] = ("http://localhost:3000",)
    auth_secret: str | None = None
    dev_login: bool = False
    oidc_issuers: tuple[dict[str, Any], ...] = ()
    # Slack user id -> email, for workspaces where the bot lacks users:read.email.
    slack_user_map: dict[str, str] | None = None
    # Policy compiler: Claude model for rule extraction, and the Ed25519 key
    # that signs approved policy versions (PEM; throwaway key if unset).
    compiler_model: str = "claude-opus-5-5"
    compiler_recorded_dir: Path | None = None
    policy_signing_key: str | None = None
    # Discovery: hosts live connectors may reach, and server-side lookup tables.
    connector_host_suffixes: tuple[str, ...] = ("salesforce.com", "force.com", "odoo.com")
    lookup_dir: Path | None = None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            opa_url=os.environ.get("UECP_OPA_URL", "http://localhost:8181"),
            database_url=os.environ.get("UECP_DATABASE_URL") or None,
            policy_dir=Path(os.environ.get("UECP_POLICY_DIR", REPO_ROOT / "policies")),
            reference_dir=Path(
                os.environ.get("UECP_REFERENCE_DIR", REPO_ROOT / "fixtures" / "reference")
            ),
            run_migrations=os.environ.get("UECP_RUN_MIGRATIONS", "true").lower() == "true",
            slack_bot_token=os.environ.get("UECP_SLACK_BOT_TOKEN") or None,
            slack_signing_secret=os.environ.get("UECP_SLACK_SIGNING_SECRET") or None,
            auth_secret=os.environ.get("UECP_AUTH_SECRET") or None,
            dev_login=os.environ.get("UECP_DEV_LOGIN", "false").lower() == "true",
            oidc_issuers=tuple(json.loads(os.environ.get("UECP_OIDC_ISSUERS", "[]"))),
            slack_user_map=json.loads(os.environ.get("UECP_SLACK_USER_MAP", "{}")) or None,
            compiler_model=os.environ.get("UECP_COMPILER_MODEL", "claude-opus-5-5"),
            compiler_recorded_dir=(
                Path(os.environ["UECP_COMPILER_RECORDED_DIR"])
                if os.environ.get("UECP_COMPILER_RECORDED_DIR")
                else None
            ),
            policy_signing_key=os.environ.get("UECP_POLICY_SIGNING_KEY") or None,
            connector_host_suffixes=tuple(
                h.strip().lower()
                for h in os.environ.get(
                    "UECP_CONNECTOR_HOST_SUFFIXES", "salesforce.com,force.com,odoo.com"
                ).split(",")
                if h.strip()
            ),
            lookup_dir=Path(os.environ["UECP_LOOKUP_DIR"])
            if os.environ.get("UECP_LOOKUP_DIR")
            else None,
            cors_origins=tuple(
                o.strip()
                for o in os.environ.get("UECP_CORS_ORIGINS", "http://localhost:3000").split(",")
                if o.strip()
            ),
        )
