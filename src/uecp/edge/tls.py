"""Mutual TLS 1.3 for the control channel.

Edge -> control plane traffic is outbound-only HTTPS on 443 with client
certificates. The control plane's listener (``uecp-serve``) requires a client
certificate signed by the configured CA, and both sides refuse anything below
TLS 1.3.

Environment:
  UECP_TLS_CERT / UECP_TLS_KEY      this node's certificate and key (PEM)
  UECP_TLS_CA                       CA bundle that signs the *other* side
  UECP_TLS_REQUIRE_CLIENT_CERT      "true" on the control plane listener

``scripts/make_dev_certs.py`` creates a throwaway CA, a server and an edge
client certificate for local testing.
"""

from __future__ import annotations

import os
import ssl
from typing import Any

import httpx


def client_ssl_context(
    ca: str | None, cert: str | None = None, key: str | None = None
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert and key:
        ctx.load_cert_chain(cert, key)
    return ctx


def server_ssl_context(cert: str, key: str, ca: str | None, require_client: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    if ca:
        ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED if require_client else ssl.CERT_OPTIONAL
    return ctx


def edge_http_client(settings: Any = None, timeout: float = 15) -> httpx.Client:
    """HTTP client for the control channel, with a client certificate when configured."""
    cert, key, ca = (os.environ.get(n) for n in ("UECP_TLS_CERT", "UECP_TLS_KEY", "UECP_TLS_CA"))
    if cert or ca:
        return httpx.Client(timeout=timeout, verify=client_ssl_context(ca, cert, key))
    return httpx.Client(timeout=timeout)
