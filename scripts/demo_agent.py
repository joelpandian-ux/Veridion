"""Demo: a mock AI sales agent negotiating a quote through the UECP firewall.

Start the stack, create an API client with the ``agent`` role (console >
API clients, or scripts/create_client.py), then:

    UECP_CLIENT_ID=cli_... UECP_CLIENT_SECRET=uecs_... \
        uv run python scripts/demo_agent.py [--url http://localhost:8443]
"""

from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8443")
    args = ap.parse_args()

    base = json.loads((ROOT / "fixtures" / "quote_spec_example.json").read_text())
    token = httpx.post(
        f"{args.url}/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": os.environ["UECP_CLIENT_ID"],
            "client_secret": os.environ["UECP_CLIENT_SECRET"],
        },
        timeout=5,
    )
    token.raise_for_status()
    headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
    client = httpx.Client(base_url=args.url, headers=headers, timeout=5)

    print("Agent: salesforce_quote_negotiator_v3, 250 x sku_ind_valve_404, list $420.00\n")
    for discount in (35, 25, 15):
        quote = copy.deepcopy(base)
        price = round(420 * (100 - discount) / 100, 2)
        quote["line_items"][0]["proposed_unit_price"] = price
        quote["line_items"][0]["discount_pct"] = discount
        r = client.post("/v1/firewall/evaluate", json=quote).json()
        sim = r["deterministic_simulation"]
        print(
            f"Offer {discount}% off (${price:.2f}/unit) -> {r['decision']} in {r['latency_ms']} ms"
        )
        print(
            f"  margin {sim['projected_gross_margin_pct']}%, "
            f"credit utilisation {sim['credit_utilization_pct']}%"
        )
        for v in r["violated_policies"]:
            print(f"  violated {v['policy_id']} [{v['severity']}]: {v['message']}")
        rem = r.get("remediation_workflow") or {}
        if rem.get("approval_ticket_id"):
            print(f"  approval {rem['approval_ticket_id']} routed to {', '.join(rem['routed_to'])}")
        if "suggested_compliant_unit_price" in rem:
            print(f"  suggested compliant price: ${rem['suggested_compliant_unit_price']:.2f}")
        print()

    print("See the decisions in the console: http://localhost:3000")


if __name__ == "__main__":
    main()
