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
    # Deployment role: "standalone" (all in one), "control" (central SaaS) or
    # "edge" (inside the customer network, policies only from signed bundles).
    role: str = "standalone"
    edge_tenant_id: str | None = None
    edge_id: str | None = None
    control_plane_url: str | None = None
    edge_client_id: str | None = None
    edge_client_secret: str | None = None
    control_plane_public_key: str | None = None  # pinned Ed25519 PEM
    edge_cache_dir: Path = Path("/var/lib/uecp")
    edge_sync_seconds: float = 60.0
    # Sealed audit archive: s3://bucket/prefix (Object Lock) or file:///path.
    archive_uri: str | None = None
    archive_retention_days: int = 2555
    archive_seconds: float = 0.0  # >0: seal archive_tenants on this interval
    archive_tenants: tuple[str, ...] = ()
    # Data residency: this node serves only tenants whose policy set names this region.
    region: str | None = None
    # "production" refuses to start with development defaults (see production_problems).
    environment: str = "development"

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            opa_url=os.environ.get("UECP_OPA_URL", "http://localhost:8181"),
            region=os.environ.get("UECP_REGION") or None,
            environment=os.environ.get("UECP_ENVIRONMENT", "development").lower(),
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
            role=os.environ.get("UECP_ROLE", "standalone"),
            edge_tenant_id=os.environ.get("UECP_EDGE_TENANT_ID") or None,
            edge_id=os.environ.get("UECP_EDGE_ID") or None,
            control_plane_url=os.environ.get("UECP_CONTROL_PLANE_URL") or None,
            edge_client_id=os.environ.get("UECP_EDGE_CLIENT_ID") or None,
            edge_client_secret=os.environ.get("UECP_EDGE_CLIENT_SECRET") or None,
            control_plane_public_key=os.environ.get("UECP_CONTROL_PLANE_PUBLIC_KEY") or None,
            edge_cache_dir=Path(os.environ.get("UECP_EDGE_CACHE_DIR", "/var/lib/uecp")),
            edge_sync_seconds=float(os.environ.get("UECP_EDGE_SYNC_SECONDS", "60")),
            archive_uri=os.environ.get("UECP_ARCHIVE_URI") or None,
            archive_retention_days=int(os.environ.get("UECP_ARCHIVE_RETENTION_DAYS", "2555")),
            archive_seconds=float(os.environ.get("UECP_ARCHIVE_SECONDS", "0")),
            archive_tenants=tuple(
                t.strip()
                for t in os.environ.get("UECP_ARCHIVE_TENANTS", "").split(",")
                if t.strip()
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


def production_problems(s: Settings) -> list[str]:
    """Development defaults that must not reach production (UECP_ENVIRONMENT=production)."""
    problems = []
    if s.dev_login:
        problems.append("UECP_DEV_LOGIN is on: anyone could sign in as anyone")
    if not s.auth_secret or len(s.auth_secret) < 32:
        problems.append("UECP_AUTH_SECRET is missing or shorter than 32 characters")
    if s.role != "edge" and not s.database_url:
        problems.append("UECP_DATABASE_URL is not set: approvals and audit would be in memory")
    if s.role != "edge" and not s.policy_signing_key:
        problems.append("UECP_POLICY_SIGNING_KEY is not set: policy signatures use a throwaway key")
    if any("localhost" in o for o in s.cors_origins):
        problems.append("UECP_CORS_ORIGINS still allows localhost")
    return problems
