"""Bootstrap an API client directly in the database (e.g. the first agent).

    UECP_DATABASE_URL=postgresql://... uv run python scripts/create_client.py \
        --tenant tnt_global_mfg_retail_01 --name "Salesforce quote agent" --roles agent

Prints the client_id and the client_secret. The secret is not stored and
cannot be shown again. After that, tenant admins manage clients in the console.
"""

from __future__ import annotations

import argparse
import os

from uecp.auth.clients import PostgresClientStore


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--roles", required=True, help="comma-separated, e.g. agent")
    args = ap.parse_args()
    dsn = os.environ["UECP_DATABASE_URL"]
    client, secret = PostgresClientStore(dsn).create(
        args.tenant, args.name, [r.strip() for r in args.roles.split(",")], "scripts/create_client"
    )
    print(f"client_id:     {client.client_id}")
    print(f"client_secret: {secret}")


if __name__ == "__main__":
    main()
