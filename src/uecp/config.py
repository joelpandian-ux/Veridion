from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    opa_url: str
    database_url: str | None
    policy_dir: Path
    reference_dir: Path = REPO_ROOT / "fixtures" / "reference"
    run_migrations: bool = True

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
        )
