"""Shared factory for outgoing HTTP clients.

Every httpx client builds its own TLS context unless one is passed in, and building one loads the whole CA bundle
into OpenSSL: about 0.6 MB of native memory that is not returned to the operating system. The periodic checks
(ONVIF per camera every minute, own-API watchdog, remote methods) created a client per request, so the service
grew by several MB per minute (measured: 409 MB -> 621 MB in 37 minutes). One verified TLS context is now shared
by all clients; it is read-only after creation and safe to share.
"""
from __future__ import annotations

import ssl
import threading
from typing import Any

import httpx

_ctx: ssl.SSLContext | None = None
_lock = threading.Lock()


def tls_context() -> ssl.SSLContext:
    """The process-wide default (certificate-verifying) TLS context, created once."""
    global _ctx
    if _ctx is None:
        with _lock:
            if _ctx is None:
                _ctx = httpx.create_ssl_context()
    return _ctx


def client(**kwargs: Any) -> httpx.AsyncClient:
    """httpx.AsyncClient with the shared TLS context (verify=False or an explicit context are kept as given)."""
    if kwargs.get("verify", True) is True:
        kwargs["verify"] = tls_context()
    return httpx.AsyncClient(**kwargs)
