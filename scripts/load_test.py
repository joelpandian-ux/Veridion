"""Concurrency load test for the firewall (NFR-01: p95 under 250 ms).

Fires a mix of quote evaluations and agent tool-call intercepts at a running
edge node, either at a fixed arrival rate (``--rate``, the realistic test) or
as fast as ``--concurrency`` in-flight requests allow (a saturation test),
then reports latency percentiles, the decision mix and any errors. Exits
non-zero if p95 is over budget or any request failed, so CI can gate on it.

One run on a shared machine says little: a neighbour's burst can multiply p95.
``--rounds`` repeats the run and judges the median round, and the report shows
the spread, so noise is visible instead of looking like a slowdown. On a
dedicated machine, save a report with ``--json-out`` and pass it to later runs
as ``--baseline`` to catch regressions (see "Capacity baseline" in
docs/deploy.md).

    uv run python scripts/load_test.py --url http://localhost:8443 \\
        --rate 100 --requests 3000 --concurrency 64 --p95-budget-ms 250

Auth: ``--token``, or ``UECP_CLIENT_ID``/``UECP_CLIENT_SECRET`` (an agent API
client), or ``--dev-login`` against a stack started with UECP_DEV_LOGIN=true.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import platform
import random
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tnt_global_mfg_retail_01"


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered) + 0.5) - 1))
    return ordered[k]


def make_request(rng: random.Random, base_quote: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if rng.random() < 0.7:
        q = copy.deepcopy(base_quote)
        q["uecp_event_id"] = f"load-{rng.getrandbits(64):016x}"
        li = q["line_items"][0]
        discount = rng.choice([10, 15, 20, 25, 30, 35])
        li["discount_pct"] = discount
        li["proposed_unit_price"] = round(420 * (100 - discount) / 100, 2)
        li["qty"] = rng.choice([50, 100, 250])
        q["counterparty"]["current_ar_exposure_usd"] = rng.choice([100000, 300000, 412000])
        return "/v1/firewall/evaluate", q
    return "/v1/mcp/tool-intercept", {
        "mcp_session_id": f"load_{rng.getrandbits(32):08x}",
        "agent_identity": "load_test_agent",
        "target_tool": "sap_s4hana.create_intercompany_sto",
        "tool_arguments": {
            "supplying_plant": "PL_DE_01",
            "receiving_plant": "PL_IN_04",
            "uecp_sku_id": "sku_ind_valve_404",
            "quantity": rng.choice([100, 600, 1200, 3900]),
            "transfer_price_usd": rng.choice([270.0, 285.0, 290.0]),
        },
        "execution_mode": rng.choice(["AUTONOMOUS_L3", "DRAFT_L2", "SHADOW_L1"]),
    }


def get_token(args: argparse.Namespace) -> str:
    if args.token:
        return str(args.token)
    if args.dev_login:
        r = httpx.post(
            f"{args.url}/v1/dev/login",
            json={"email": "load-test@example.com", "tenant_id": TENANT, "roles": ["agent"]},
            timeout=10,
        )
    else:
        r = httpx.post(
            f"{args.url}/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": os.environ["UECP_CLIENT_ID"],
                "client_secret": os.environ["UECP_CLIENT_SECRET"],
            },
            timeout=10,
        )
    r.raise_for_status()
    return str(r.json()["access_token"])


async def run(args: argparse.Namespace) -> dict[str, Any]:
    token = get_token(args)
    base_quote = json.loads((ROOT / "fixtures" / "quote_spec_example.json").read_text())
    rng = random.Random(args.seed)
    work = [make_request(rng, base_quote) for _ in range(args.requests + args.warmup)]
    client_ms: list[float] = []
    server_ms: list[float] = []
    decisions: Counter[str] = Counter()
    errors: Counter[str] = Counter()

    limits = httpx.Limits(
        max_connections=args.concurrency, max_keepalive_connections=args.concurrency
    )
    async with httpx.AsyncClient(
        base_url=args.url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
        limits=limits,
    ) as client:
        in_flight = asyncio.Semaphore(args.concurrency)

        async def one(i: int, path: str, body: dict[str, Any], due: float) -> None:
            async with in_flight:
                try:
                    r = await client.post(path, json=body)
                except httpx.HTTPError as exc:
                    errors[type(exc).__name__] += 1
                    return
            # Measured from when the request was due, not when it was sent, so a
            # backed-up server can't hide its queueing (coordinated omission).
            elapsed = (time.perf_counter() - due) * 1000
            if i < args.warmup:
                return
            if r.status_code != 200:
                errors[f"HTTP {r.status_code}"] += 1
                return
            data = r.json()
            client_ms.append(elapsed)
            server_ms.append(float(data.get("latency_ms", 0)))
            decisions[data["decision"]] += 1

        started = time.perf_counter()
        tasks = []
        for i, (path, body) in enumerate(work):
            due = started + i / args.rate if args.rate else time.perf_counter()
            if args.rate:
                await asyncio.sleep(max(0.0, due - time.perf_counter()))
            else:
                await in_flight.acquire()
                in_flight.release()
            tasks.append(asyncio.create_task(one(i, path, body, due)))
        await asyncio.gather(*tasks)
        wall = time.perf_counter() - started

    return {
        "requests": args.requests,
        "concurrency": args.concurrency,
        "target_rate_rps": args.rate or "unthrottled",
        "wall_s": round(wall, 2),
        "throughput_rps": round(len(client_ms) / wall, 1) if wall else 0,
        "client_ms": {
            "p50": round(percentile(client_ms, 50), 1),
            "p95": round(percentile(client_ms, 95), 1),
            "p99": round(percentile(client_ms, 99), 1),
            "max": round(max(client_ms, default=0), 1),
            "mean": round(statistics.fmean(client_ms), 1) if client_ms else 0,
        },
        "server_ms": {
            "p50": round(percentile(server_ms, 50), 1),
            "p95": round(percentile(server_ms, 95), 1),
            "p99": round(percentile(server_ms, 99), 1),
        },
        "decisions": dict(decisions),
        "errors": dict(errors),
    }


def host_info() -> dict[str, Any]:
    """What the load generator ran on; figures from different hosts don't compare."""
    model = platform.processor()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        names = [ln for ln in cpuinfo.read_text().splitlines() if ln.startswith("model name")]
        model = names[0].partition(":")[2].strip() if names else model
    return {"cpu": model, "cores": os.cpu_count(), "python": platform.python_version()}


def summarise(rounds: list[dict[str, Any]]) -> dict[str, Any]:
    """The round with the median p95, plus the spread and the errors of every round."""
    by_p95 = sorted(rounds, key=lambda r: r["client_ms"]["p95"])
    errors: Counter[str] = Counter()
    for r in rounds:
        errors.update(r["errors"])
    p95s = [r["client_ms"]["p95"] for r in rounds]
    # With an even count, take the slower of the two middle rounds.
    return {
        **by_p95[len(rounds) // 2],
        "errors": dict(errors),
        "rounds": len(rounds),
        "round_p95_ms": p95s,
        "p95_spread_ms": round(max(p95s) - min(p95s), 1),
    }


def regression(report: dict[str, Any], baseline: dict[str, Any], allowed_pct: float) -> str | None:
    """Why this report is worse than the baseline, or None. Raises if they don't compare."""
    for key in ("requests", "concurrency", "target_rate_rps", "host"):
        if report[key] != baseline.get(key):
            raise ValueError(
                f"baseline is not comparable: {key} was {baseline.get(key)}, now {report[key]}"
            )
    now, then = report["client_ms"]["p95"], baseline["client_ms"]["p95"]
    limit = then * (1 + allowed_pct / 100)
    return f"p95 {now} ms is over {limit:.1f} ms (baseline {then} ms)" if now > limit else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8443")
    ap.add_argument("--requests", type=int, default=2000)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument(
        "--rate",
        type=float,
        default=0,
        help="open-loop arrival rate in requests/s (0 = as fast as --concurrency allows)",
    )
    ap.add_argument("--p95-budget-ms", type=float, default=250.0)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--token")
    ap.add_argument("--dev-login", action="store_true")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--rounds", type=int, default=1, help="repeat, and judge the median round")
    ap.add_argument("--pause", type=float, default=3.0, help="seconds between rounds")
    ap.add_argument("--baseline", type=Path, help="earlier --json-out report from this machine")
    ap.add_argument("--max-regression-pct", type=float, default=25.0)
    args = ap.parse_args()
    if args.rounds < 1:
        ap.error("--rounds must be at least 1")

    rounds = []
    for n in range(args.rounds):
        if n:
            time.sleep(args.pause)
        rounds.append(asyncio.run(run(args)))
    report = {**summarise(rounds), "host": host_info(), "p95_budget_ms": args.p95_budget_ms}
    problems = []
    if report["errors"]:
        problems.append("some requests failed")
    if report["client_ms"]["p95"] > args.p95_budget_ms:
        problems.append("p95 is over budget")
    if args.baseline:
        try:
            worse = regression(
                report, json.loads(args.baseline.read_text()), args.max_regression_pct
            )
        except ValueError as exc:
            worse = str(exc)
        if worse:
            problems.append(worse)
    report["problems"] = problems
    report["pass"] = not problems
    text = json.dumps(report, indent=2)
    print(text)
    if args.json_out:
        args.json_out.write_text(text + "\n")
    sys.exit(0 if report["pass"] else 1)


if __name__ == "__main__":
    main()
