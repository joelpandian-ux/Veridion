"""Rate limiting (token buckets), applied before authentication.

* ``/oauth/token`` - per client IP, so a leaked client id can't be brute-forced
  for its secret (``UECP_RATE_LIMIT_TOKEN_PER_MIN``, default 30).
* every other path except ``/healthz`` - per bearer token
  (``UECP_RATE_LIMIT_API_PER_MIN``, default 6000). Calls without a token, and
  with one this process hasn't yet seen accepted, count against the client IP,
  so sending random tokens doesn't get around the limit.

With a database the buckets are shared, so a limit holds across all workers
and replicas. To keep that cheap a process takes tokens from the shared bucket
a few at a time and spends them within a second. If the database fails, each
process falls back to limiting on its own. Without a database (development, or
an edge with one worker) buckets are per process.

Behind a load balancer run uvicorn with ``--proxy-headers`` and
``--forwarded-allow-ips`` so the client IP is the caller's, not the proxy's.
Over the limit the API answers 429 with ``Retry-After``.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable

import psycopg
from fastapi import Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout

from uecp import db

log = logging.getLogger(__name__)

EXEMPT = {"/healthz"}
MAX_KEYS = 100_000
LEASE_S = 1.0


class TokenBucket:
    """``per_min`` requests a minute, with bursts up to ``burst``; LRU-bounded key set."""

    def __init__(self, per_min: int, burst: int | None = None) -> None:
        self.per_min = per_min
        self.rate = per_min / 60.0
        self.burst = float(burst if burst is not None else max(1, per_min // 6))
        self._b: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def take(self, key: str, now: float | None = None) -> float:
        """0 if allowed, else seconds until the next request would be."""
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._b.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            wait = 0.0
            if tokens >= 1:
                tokens -= 1
            else:
                wait = (1 - tokens) / self.rate
            self._b[key] = (tokens, now)
            while len(self._b) > MAX_KEYS:
                self._b.popitem(last=False)
            return wait


class SharedBucket:
    """The same limit held in Postgres (``rate_limit_take``), leased in small batches."""

    def __init__(self, local: TokenBucket, dsn: str, name: str) -> None:
        self.local, self.dsn, self.name = local, dsn, name
        self.batch = max(1, int(local.burst) // 20)
        # key -> (requests left, usable until, blocked until), on the monotonic clock
        self._leases: OrderedDict[str, tuple[int, float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def try_lease(self, key: str) -> float | None:
        """Answer from what this process already knows; None if it must ask the database."""
        now = time.monotonic()
        with self._lock:
            left, until, blocked = self._leases.get(key, (0, 0.0, 0.0))
            if blocked > now:
                return blocked - now
            if left > 0 and until > now:
                self._leases[key] = (left - 1, until, 0.0)
                return 0.0
        return None

    def take(self, key: str) -> float:
        try:
            with db.pool(self.dsn).connection(timeout=1) as conn:
                r = conn.execute(
                    "SELECT * FROM rate_limit_take(%s, %s, %s, %s)",
                    (f"{self.name}:{key}", self.local.per_min, self.local.burst, self.batch),
                ).fetchone()
        except (psycopg.Error, PoolTimeout) as exc:
            log.warning("shared rate limit unavailable, limiting per process: %s", exc)
            return self.local.take(key)
        assert r is not None
        granted, wait = int(r["granted"]), float(r["wait_s"])
        now = time.monotonic()
        with self._lock:
            left, until, _ = self._leases.pop(key, (0, 0.0, 0.0))
            if granted:
                # Another request may have leased meanwhile: keep what it has left.
                left = (left if until > now else 0) + granted - 1
                self._leases[key] = (left, now + LEASE_S, 0.0)
            else:
                self._leases[key] = (0, 0.0, now + wait)
            while len(self._leases) > MAX_KEYS:
                self._leases.popitem(last=False)
        return 0.0 if granted else wait


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class RateLimiter:
    def __init__(self, token_per_min: int, api_per_min: int, dsn: str | None = None) -> None:
        def bucket(per_min: int, name: str, burst: int | None = None) -> TokenBucket | SharedBucket:
            local = TokenBucket(per_min, burst)
            return SharedBucket(local, dsn, name) if dsn else local

        self.token = (
            bucket(token_per_min, "token", min(10, token_per_min)) if token_per_min > 0 else None
        )
        self.api = bucket(api_per_min, "api") if api_per_min > 0 else None
        self._accepted: OrderedDict[str, None] = OrderedDict()

    def _bucket_and_key(
        self, request: Request, token: str | None
    ) -> tuple[TokenBucket | SharedBucket | None, str]:
        path = request.url.path
        if path in EXEMPT or request.method == "OPTIONS":
            return None, ""
        if path == "/oauth/token":
            return self.token, "ip:" + _ip(request)
        if token in self._accepted:
            return self.api, "tok:" + str(token)
        return self.api, "ip:" + _ip(request)

    async def __call__(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        auth = request.headers.get("Authorization", "")
        token = None
        if auth.lower().startswith("bearer "):
            token = hashlib.sha256(auth[7:].encode()).hexdigest()[:32]
        bucket, key = self._bucket_and_key(request, token)
        wait = 0.0
        if isinstance(bucket, SharedBucket):
            known = bucket.try_lease(key)
            wait = await run_in_threadpool(bucket.take, key) if known is None else known
        elif bucket is not None:
            wait = bucket.take(key)
        if wait > 0:
            return JSONResponse(
                {"detail": "rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": str(max(1, math.ceil(wait)))},
            )
        response = await call_next(request)
        if token:
            # Set by uecp.api.auth. The status alone won't do: an unknown path is a 404
            # whatever the token.
            self._remember(token, getattr(request.state, "authenticated", None))
        return response

    def _remember(self, token: str, authenticated: bool | None) -> None:
        """Track which tokens authentication accepts (only ever called on the event loop)."""
        if authenticated is False:
            self._accepted.pop(token, None)
        elif authenticated:
            self._accepted[token] = None
            self._accepted.move_to_end(token)
            while len(self._accepted) > MAX_KEYS:
                self._accepted.popitem(last=False)
