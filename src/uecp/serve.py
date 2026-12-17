"""``uecp-serve``: run the API, with mutual TLS 1.3 when certificates are configured.

    UECP_TLS_CERT=... UECP_TLS_KEY=... UECP_TLS_CA=... UECP_TLS_REQUIRE_CLIENT_CERT=true \\
        uecp-serve --host 0.0.0.0 --port 8443 --workers 2
"""

from __future__ import annotations

import argparse
import os
import ssl

import uvicorn
import uvicorn.config

_create = uvicorn.config.create_ssl_context


def _tls13_context(*args: object, **kwargs: object) -> ssl.SSLContext:
    ctx = _create(*args, **kwargs)  # type: ignore[arg-type]
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


# Module level on purpose: uvicorn's spawned workers re-import this module,
# so every worker's listener refuses anything below TLS 1.3.
uvicorn.config.create_ssl_context = _tls13_context


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the UECP API")
    ap.add_argument("--host", default=os.environ.get("UECP_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("UECP_PORT", "8443")))
    ap.add_argument("--workers", type=int, default=int(os.environ.get("WEB_CONCURRENCY", "1")))
    a = ap.parse_args()
    cert, key = os.environ.get("UECP_TLS_CERT"), os.environ.get("UECP_TLS_KEY")
    ca = os.environ.get("UECP_TLS_CA")
    require = os.environ.get("UECP_TLS_REQUIRE_CLIENT_CERT", "false").lower() == "true"
    # An edge uses its certificate as a *client* of the control plane and
    # serves in-cluster callers behind a NetworkPolicy: UECP_TLS_LISTEN=false.
    listen_tls = os.environ.get("UECP_TLS_LISTEN", "true").lower() == "true"
    kw: dict[str, object] = {}
    if cert and key and listen_tls:
        kw = {
            "ssl_certfile": cert,
            "ssl_keyfile": key,
            "ssl_ca_certs": ca,
            "ssl_cert_reqs": ssl.CERT_REQUIRED if require else ssl.CERT_NONE,
        }
    uvicorn.run(
        "uecp.api.app:create_app",
        factory=True,
        host=a.host,
        port=a.port,
        workers=a.workers,
        **kw,  # type: ignore[arg-type]
    )


if __name__ == "__main__":
    main()
