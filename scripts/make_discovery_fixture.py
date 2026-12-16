"""Regenerate fixtures/connectors/salesforce_quote_lines.csv (deterministic).

A Salesforce-shaped export of historical quotes, one row per quote line, as
the Salesforce adapter yields it. Q-904821 is the CDM v1.2 worked example
(14.76% margin against a 22% floor: $5,700 leakage).

    uv run python scripts/make_discovery_fixture.py
"""

from __future__ import annotations

import csv
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "fixtures" / "connectors"

SKUS = {
    "VALVE-404": ("268.50", "420.00"),
    "PUMP-220": ("910.00", "1450.00"),
    "SEAL-KIT-9": ("12.40", "24.00"),
    "ACTUATOR-7": ("455.00", "690.00"),
    "GAUGE-3": ("38.00", "65.00"),
}
ACCOUNTS = {
    "001A00000PTY884120": ("500000", "412000"),
    "001A00000PTY100200": ("250000", "40000"),
    "001A00000PTY300400": ("1200000", "980000"),
    "001A00000PTY550010": ("80000", "71000"),
    "001A00000PTY772001": ("400000", "120000"),
}
TAX_IDS = {a: f"98-{i:07d}" for i, a in enumerate(ACCOUNTS, start=1110001)}
BRANDS = ["APEX_PRO", "APEX_PRO", "APEX_LITE", "VOLT_IND"]
CHANNELS = ["B2B_DIRECT", "B2B_DIRECT", "DISTRIBUTOR"]
AGENTS = ["salesforce_quote_negotiator_v3", "renewals_bot_v1"]
OWNERS = ["akhan", "mlopez", "tnguyen"]
COLUMNS = [
    "Id",
    "Name",
    "LastModifiedDate",
    "CurrencyIsoCode",
    "Legal_Entity__c",
    "Brand__c",
    "Sales_Channel__c",
    "Account.Id",
    "Account.TaxId__c",
    "Created_By_Agent__c",
    "Agent_Id__c",
    "Owner.Alias",
    "QuoteLineItems.Product2.ProductCode",
    "QuoteLineItems.Quantity",
    "QuoteLineItems.ListPrice",
    "QuoteLineItems.UnitPrice",
    "QuoteLineItems.Discount",
]


def main() -> None:
    rnd = random.Random(20261216)
    rows = [
        {
            "Id": "0Q0A00000904821",
            "Name": "Q-904821",
            "LastModifiedDate": "2026-11-03T14:22:05Z",
            "CurrencyIsoCode": "USD",
            "Legal_Entity__c": "ent_us_brand_a",
            "Brand__c": "APEX_PRO",
            "Sales_Channel__c": "B2B_DIRECT",
            "Account.Id": "001A00000PTY884120",
            "Account.TaxId__c": TAX_IDS["001A00000PTY884120"],
            "Created_By_Agent__c": "true",
            "Agent_Id__c": AGENTS[0],
            "Owner.Alias": "akhan",
            "QuoteLineItems.Product2.ProductCode": "VALVE-404",
            "QuoteLineItems.Quantity": "250",
            "QuoteLineItems.ListPrice": "420.00",
            "QuoteLineItems.UnitPrice": "315.00",
            "QuoteLineItems.Discount": "25.00",
        }
    ]
    for n in range(1, 60):
        qid = f"0Q0A00000{910000 + n}"
        name = f"Q-{910000 + n}"
        acct = rnd.choice(list(ACCOUNTS))
        agent = rnd.random() < 0.55
        head = {
            "Id": qid,
            "Name": name,
            "LastModifiedDate": f"2026-{rnd.randint(9, 11):02d}-{rnd.randint(1, 28):02d}"
            f"T{rnd.randint(8, 18):02d}:{rnd.randint(0, 59):02d}:00Z",
            "CurrencyIsoCode": "USD",
            "Legal_Entity__c": "ent_us_brand_a" if rnd.random() < 0.8 else "ent_in_brand_b",
            "Brand__c": rnd.choice(BRANDS),
            "Sales_Channel__c": rnd.choice(CHANNELS),
            "Account.Id": acct,
            "Account.TaxId__c": TAX_IDS[acct],
            "Created_By_Agent__c": "true" if agent else "false",
            "Agent_Id__c": rnd.choice(AGENTS) if agent else "",
            "Owner.Alias": rnd.choice(OWNERS),
        }
        for sku in rnd.sample(list(SKUS), rnd.randint(1, 3)):
            cost, list_price = SKUS[sku]
            # Agents discount more aggressively in this sample.
            disc = rnd.choice([0, 5, 10, 12, 15, 18, 20] + ([25, 28, 32, 35] if agent else [22]))
            unit = float(list_price) * (100 - disc) / 100
            rows.append(
                {
                    **head,
                    "QuoteLineItems.Product2.ProductCode": sku,
                    "QuoteLineItems.Quantity": str(rnd.choice([5, 10, 20, 40, 80, 120, 200])),
                    "QuoteLineItems.ListPrice": list_price,
                    "QuoteLineItems.UnitPrice": f"{unit:.2f}",
                    "QuoteLineItems.Discount": f"{disc:.2f}",
                }
            )
    with (OUT / "salesforce_quote_lines.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    lookups = OUT / "lookups"
    (lookups / "STANDARD_COST_USD.json").write_text(
        json.dumps({k: v[0] for k, v in SKUS.items()}, indent=2) + "\n"
    )
    (lookups / "SKU_ID.json").write_text(
        json.dumps({k: "sku_" + k.lower().replace("-", "_") for k in SKUS}, indent=2) + "\n"
    )
    (lookups / "CREDIT_LIMIT_USD.json").write_text(
        json.dumps({k: v[0] for k, v in ACCOUNTS.items()}, indent=2) + "\n"
    )
    (lookups / "AR_EXPOSURE_USD.json").write_text(
        json.dumps({k: v[1] for k, v in ACCOUNTS.items()}, indent=2) + "\n"
    )
    (lookups / "ENTITY_JURISDICTION.json").write_text(
        json.dumps({"ent_us_brand_a": "US-DE", "ent_in_brand_b": "IN-KA"}, indent=2) + "\n"
    )
    print(f"wrote {len(rows)} rows")


if __name__ == "__main__":
    main()
