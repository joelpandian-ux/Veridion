"""``uecp-live-check``: try each configured integration against the real account.

Run it with the same environment as the API, before a customer relies on an
integration. It only reads, and prints counts and field names, never record
contents or credentials. An integration that isn't configured is skipped and
the report names what to set, so a skip can't be mistaken for a pass.

    uecp-live-check                         # everything that is configured
    uecp-live-check --only slack,stripe
    uecp-live-check --json-out live-check.json

Two checks do more than read, and run only when asked for by flag:

* ``--compile-sample`` sends one made-up policy sentence to Claude (a paid call).
* ``--archive-probe`` writes one small object to the archive bucket, locked for
  ten minutes, and confirms that S3 refuses to delete it.

Exits 1 if any check failed or nothing was checked.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from itertools import islice
from pathlib import Path
from typing import Any

import httpx

from uecp.auth.oidc import JwksCache, OidcIssuer, OidcVerifier
from uecp.compiler.signing import signer_from_ref, verify
from uecp.connectors.adapters.odoo import OdooConnector
from uecp.connectors.adapters.salesforce import SalesforceConnector
from uecp.connectors.adapters.shopify import ShopifyConnector
from uecp.connectors.adapters.stripe import StripeConnector
from uecp.connectors.base import SourceConnector
from uecp.connectors.keys import keyring_from_env

Env = Mapping[str, str]
SAMPLE = 5
SECRET_WORDS = ("TOKEN", "SECRET", "PASSWORD", "KEY")


class Skip(Exception):
    """Not configured; the message says what to set."""


@dataclass
class Result:
    name: str
    status: str  # pass | fail | skipped
    detail: str
    ms: int


def _need(env: Env, *names: str) -> list[str]:
    missing = [n for n in names if not env.get(n)]
    if missing:
        raise Skip("set " + ", ".join(missing))
    return [env[n] for n in names]


def _read(c: SourceConnector, source_object: str, fields: list[str]) -> str:
    """Describe an object and read a few rows; reports which fields came back empty."""
    known = {f.name for f in c.describe(source_object)}
    if absent := [f for f in fields if f not in known]:
        raise RuntimeError(f"{source_object} has no field {', '.join(absent)} for this user")
    rows = list(islice(c.read(source_object, fields, limit=SAMPLE), SAMPLE))
    if not rows:
        return f"{source_object}: {len(known)} fields visible, but no records to read"
    empty = [f for f in fields if all(r.get(f) is None for r in rows)]
    note = f"; always empty: {', '.join(empty)}" if empty else ""
    return f"{source_object}: {len(known)} fields visible, read {len(rows)} rows{note}"


def salesforce(env: Env) -> str:
    url, token = _need(env, "UECP_LIVE_SALESFORCE_URL", "UECP_LIVE_SALESFORCE_TOKEN")
    fields = ["Name", "LastModifiedDate", "QuoteLineItems.Quantity", "QuoteLineItems.UnitPrice"]
    return _read(SalesforceConnector(url, token), "Quote", fields)


def odoo(env: Env) -> str:
    url, db, user, password = _need(
        env,
        "UECP_LIVE_ODOO_URL",
        "UECP_LIVE_ODOO_DB",
        "UECP_LIVE_ODOO_USER",
        "UECP_LIVE_ODOO_PASSWORD",
    )
    fields = ["name", "order_line.product_uom_qty", "order_line.price_unit"]
    return _read(OdooConnector(url, db, user, password), "sale.order", fields)


def shopify(env: Env) -> str:
    shop, token = _need(env, "UECP_LIVE_SHOPIFY_DOMAIN", "UECP_LIVE_SHOPIFY_TOKEN")
    c = ShopifyConnector(shop, token)
    return "; ".join(
        _read(c, o, [f.name for f in c.describe(o)]) for o in ("Order", "DiscountNode")
    )


def stripe(env: Env) -> str:
    (key,) = _need(env, "UECP_LIVE_STRIPE_KEY")
    c = StripeConnector(key, stripe_account=env.get("UECP_LIVE_STRIPE_ACCOUNT") or None)
    return "; ".join(
        _read(c, o, [f.name for f in c.describe(o)]) for o in ("Payout", "BalanceTransaction")
    )


def slack(env: Env) -> str:
    token, _ = _need(env, "UECP_SLACK_BOT_TOKEN", "UECP_SLACK_SIGNING_SECRET")
    r = httpx.get(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    data = r.json()
    if not data.get("ok"):
        raise RuntimeError(f"Slack auth.test: {data.get('error')}")
    granted = set(r.headers.get("x-oauth-scopes", "").replace(" ", "").split(","))
    if missing := {"chat:write", "users:read", "users:read.email"} - granted:
        raise RuntimeError(f"the Slack app lacks scopes: {', '.join(sorted(missing))}")
    return "bot token and scopes are good; still click Approve on one real card by hand"


def oidc(env: Env) -> str:
    (raw,) = _need(env, "UECP_OIDC_ISSUERS")
    issuers = [OidcIssuer(**i) for i in json.loads(raw)]
    if not issuers:
        raise Skip("set UECP_OIDC_ISSUERS")
    if token := env.get("UECP_LIVE_OIDC_TOKEN"):
        p = OidcVerifier(issuers).verify(token)
        if not p.roles:
            raise RuntimeError("the token is valid but its groups map to no role; check role_map")
        return f"token accepted for {p.tenant_id} with roles {', '.join(sorted(p.roles))}"
    cache = JwksCache()
    for i in issuers:
        cache.key(i, None)
    return (
        f"signing keys fetched from {len(issuers)} issuer(s); "
        "set UECP_LIVE_OIDC_TOKEN to a real access token to check groups and roles"
    )


def tokenization(env: Env) -> str:
    uri, _ = _need(env, "UECP_TOKENIZATION_KMS_URI", "UECP_TOKENIZATION_WRAPPED_KEYS")
    if uri.startswith("local://"):
        raise Skip("UECP_TOKENIZATION_KMS_URI is local://, not a customer key service")
    ring = keyring_from_env()
    return f"{ring.source} unwrapped key version(s) {', '.join(ring.versions)}"


def signing(env: Env) -> str:
    (raw,) = _need(env, "UECP_TENANT_SIGNING_KEYS")
    refs: dict[str, str] = json.loads(raw)
    if not refs:
        raise Skip("set UECP_TENANT_SIGNING_KEYS")
    for tenant, ref in refs.items():
        signer = signer_from_ref(ref, tenant, env=env)
        signature = signer.sign({"purpose": "uecp-live-check", "tenant_id": tenant})
        if not verify(signature, signer.public_key_pem):
            raise RuntimeError(f"{tenant}: the signature does not match the public key")
    return f"signed and verified a test message for {len(refs)} tenant(s)"


def archive(env: Env, probe: bool = False) -> str:
    from uecp.audit.archive import S3ObjectLockSink, sink_from_uri

    (uri,) = _need(env, "UECP_ARCHIVE_URI")
    if not uri.startswith("s3://"):
        raise Skip("UECP_ARCHIVE_URI is not an s3:// bucket")
    sink = sink_from_uri(uri)
    assert isinstance(sink, S3ObjectLockSink)
    sink.keys("live-check")
    if not probe:
        return "bucket has Object Lock on; add --archive-probe to prove a delete is refused"
    from botocore.exceptions import ClientError  # type: ignore[import-untyped]

    key = f"live-check/{uuid.uuid4().hex}.json"
    sink.put(key, b'{"purpose":"uecp-live-check"}', datetime.now(UTC) + timedelta(minutes=10))
    where = {"Bucket": sink.bucket, "Key": sink._k(key)}
    version_id = sink.s3.head_object(**where)["VersionId"]
    try:
        sink.s3.delete_object(**where, VersionId=version_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        # A missing s3:DeleteObjectVersion permission gives the same code, so read the lock too.
        held = sink.s3.get_object_retention(**where, VersionId=version_id)["Retention"]["Mode"]
        return f"delete of a locked object refused ({code}, {held} retention)"
    raise RuntimeError("S3 deleted an object that was under retention")


def claude(env: Env, compile_sample: bool = False) -> str:
    _need(env, "ANTHROPIC_API_KEY")
    if not compile_sample:
        raise Skip("add --compile-sample (a paid call)")
    from uecp.compiler.extract import DEFAULT_MODEL, ClaudeExtractor

    extractor = ClaudeExtractor(env.get("UECP_COMPILER_MODEL") or DEFAULT_MODEL)
    text = "Discounts above 20% require approval from the CFO."
    found = extractor.extract(text, {})
    if len(found.rules) != 1:
        raise RuntimeError(f"expected one rule from the sample sentence, got {len(found.rules)}")
    return f"{extractor.name} extracted the sample rule; test real SOPs with eval_compiler.py"


def checks(archive_probe: bool, compile_sample: bool) -> dict[str, Callable[[Env], str]]:
    return {
        "salesforce": salesforce,
        "odoo": odoo,
        "shopify": shopify,
        "stripe": stripe,
        "slack": slack,
        "oidc": oidc,
        "tokenization-keys": tokenization,
        "signing-keys": signing,
        "archive": lambda env: archive(env, archive_probe),
        "claude": lambda env: claude(env, compile_sample),
    }


def redact(text: str, env: Env) -> str:
    """Remove configured secrets from an error message, longest first."""
    secrets = {v for k, v in env.items() if any(w in k for w in SECRET_WORDS) and len(v) >= 6}
    secrets |= {base64.b64encode(s.encode()).decode() for s in secrets}
    for s in sorted(secrets, key=len, reverse=True):
        text = text.replace(s, "[redacted]")
    return text


def run(todo: Mapping[str, Callable[[Env], str]], env: Env) -> list[Result]:
    out = []
    for name, check in todo.items():
        start = time.perf_counter()
        try:
            status, detail = "pass", check(env)
        except Skip as exc:
            status, detail = "skipped", str(exc)
        except Exception as exc:  # noqa: BLE001 - one broken integration must not hide the rest
            status, detail = "fail", f"{type(exc).__name__}: {exc}"
        ms = round((time.perf_counter() - start) * 1000)
        out.append(Result(name, status, redact(detail, env)[:500], ms))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="uecp-live-check", description="Check configured integrations against real accounts"
    )
    ap.add_argument("--only", help="comma-separated names, e.g. slack,stripe")
    ap.add_argument("--archive-probe", action="store_true", help="write one locked test object")
    ap.add_argument("--compile-sample", action="store_true", help="make one paid Claude call")
    ap.add_argument("--json-out", type=Path)
    a = ap.parse_args(argv)
    todo = checks(a.archive_probe, a.compile_sample)
    if a.only:
        names = [n.strip() for n in a.only.split(",")]
        if unknown := [n for n in names if n not in todo]:
            ap.error(f"unknown check {', '.join(unknown)}; choose from {', '.join(todo)}")
        todo = {n: todo[n] for n in names}
    results = run(todo, os.environ)
    for r in results:
        print(f"{r.status:8} {r.name:18} {r.detail}")
    if a.json_out:
        report: dict[str, Any] = {
            "uecp_version": version("uecp"),
            "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "results": [asdict(r) for r in results],
        }
        a.json_out.write_text(json.dumps(report, indent=2) + "\n")
    statuses = {r.status for r in results}
    if "pass" not in statuses and "fail" not in statuses:
        print("nothing was checked: no integration is configured", file=sys.stderr)
        return 1
    return 1 if "fail" in statuses else 0


if __name__ == "__main__":
    sys.exit(main())
