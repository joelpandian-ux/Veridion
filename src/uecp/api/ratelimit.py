"""In-process rate limiting (token buckets), applied before authentication.

* ``/oauth/token`` - per client IP, so a leaked client id can't be brute-forced
  for its secret (``UECP_RATE_LIMIT_TOKEN_PER_MIN``, default 30).
* every other path except ``/healthz`` - per bearer token, or per client IP
  for calls without one (``UECP_RATE_LIMIT_API_PER_MIN``, default 6000).

Limits are per process: with N replicas the cluster-wide ceiling is N times
the setting. Behind a load balancer run uvicorn with ``--proxy-headers`` and
``--forwarded-allow-ips`` so the client IP is the caller's, not the proxy's.
Over the limit the API answers 429 with ``Retry-After``.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse

EXEMPT = {"/healthz"}
MAX_KEYS = 100_000


class TokenBucket:
    """``per_min`` requests a minute, with bursts up to ``burst``; LRU-bounded key set."""

    def __init__(self, per_min: int, burst: int | None = None) -> None:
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


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class RateLimiter:
    def __init__(self, token_per_min: int, api_per_min: int) -> None:
        self.token = (
            TokenBucket(token_per_min, burst=min(10, token_per_min)) if token_per_min > 0 else None
        )
        self.api = TokenBucket(api_per_min) if api_per_min > 0 else None

    def check(self, request: Request) -> float:
        path = request.url.path
        if path in EXEMPT or request.method == "OPTIONS":
            return 0.0
        if path == "/oauth/token":
            return self.token.take("ip:" + _ip(request)) if self.token else 0.0
        if self.api is None:
            return 0.0
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            key = "tok:" + hashlib.sha256(auth[7:].encode()).hexdigest()[:32]
        else:
            key = "ip:" + _ip(request)
        return self.api.take(key)

    async def __call__(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        wait = self.check(request)
        if wait > 0:
            return JSONResponse(
                {"detail": "rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": str(max(1, math.ceil(wait)))},
            )
        return await call_next(request)
