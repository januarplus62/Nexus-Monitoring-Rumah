"""Trusted reverse-proxy handling (e.g. `tailscale serve`).

Forwarding headers are trusted ONLY for connections that arrive on one of
NEXUS's dedicated proxy listeners:
  * a unix socket (mode 0600: only the service user, which runs the proxy), or
  * a TCP listener on a dedicated loopback address such as 127.77.0.1. A
    userspace tailscaled forwards tailnet connections to 127.0.0.1 only, so
    this address is never reachable from the tailnet directly. Any local
    process could still connect to it; that can only change the recorded
    client IP / Tailscale identity, never authentication. On every other listener the headers are
removed before the application sees them, so a client can never spoof its IP,
scheme or Tailscale identity.

For a trusted connection:
  * client IP   <- last X-Forwarded-For entry (the one the proxy itself added)
  * scheme      <- X-Forwarded-Proto (https -> https/wss)
  * identity    <- Tailscale-User-Login / Tailscale-User-Name (informational:
                   recorded for audit, never grants NEXUS rights)
If the proxy sent no usable client IP the client stays unknown (treated as
remote, never as local).

Cloudflare Tunnel (Tahap 10) has its OWN loopback origin listener (e.g.
127.77.0.2:8000). Only there:
  * client IP   <- Cf-Connecting-Ip
  * scheme      <- https (the tunnel always terminates TLS at Cloudflare)
  * Cloudflare Access: the Cf-Access-Jwt-Assertion token is verified (signature,
    issuer, audience, expiry). Without a valid token the request is refused
    with 403 when Access is required (the default) — before NEXUS's own login,
    which is still required afterwards.
Cloudflare headers arriving on any other listener are discarded.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("nexus.proxy")

PROXY_HEADERS = (b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"forwarded",
                 b"tailscale-user-login", b"tailscale-user-name", b"tailscale-user-profile-pic", b"tailscale-headers-info",
                 b"cf-connecting-ip", b"cf-connecting-ipv6", b"cf-access-jwt-assertion",
                 b"cf-access-authenticated-user-email", b"cf-ipcountry", b"cf-ray", b"cf-visitor", b"cf-warp-tag-id",
                 b"cdn-loop", b"true-client-ip", b"x-real-ip")


@dataclass
class ProxyActivity:
    """Last request that really came through the trusted proxy (evidence for remote-access checks)."""
    last_ts: float | None = None
    last_ip: str | None = None
    last_login: str | None = None
    count: int = 0
    recent_ips: dict[str, float] = field(default_factory=dict)

    def record(self, ip: str | None, login: str | None) -> bool:
        """Returns True when this client IP was not seen recently (worth one log line)."""
        self.last_ts, self.last_ip, self.last_login = time.time(), ip, login
        self.count += 1
        new = bool(ip) and ip not in self.recent_ips
        if ip:
            self.recent_ips[ip] = self.last_ts
            if len(self.recent_ips) > 64:
                self.recent_ips.pop(min(self.recent_ips, key=self.recent_ips.get))
        return new

    def as_dict(self) -> dict[str, Any]:
        return {"last_ts": self.last_ts, "last_ip": self.last_ip, "last_login": self.last_login, "count": self.count}


def _valid_ip(value: str) -> str | None:
    value = value.strip().strip('"')
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


class TrustedProxyMiddleware:
    def __init__(self, app, socket_path: str | None, activity: ProxyActivity | None = None,
                 tcp: tuple[str, int] | None = None, cloudflare: tuple[str, int] | None = None,
                 cf_policy: Callable[[], Any] | None = None, cf_activity: ProxyActivity | None = None) -> None:
        self.app = app
        self.socket_path = str(socket_path) if socket_path else None
        self.tcp = (str(tcp[0]), int(tcp[1])) if tcp else None
        self.cloudflare = (str(cloudflare[0]), int(cloudflare[1])) if cloudflare else None
        self.cf_policy = cf_policy
        self.activity = activity or ProxyActivity()
        self.cf_activity = cf_activity or ProxyActivity()

    def listener(self, scope) -> str | None:
        """'proxy' (tailscale serve etc.), 'cloudflare', or None for an untrusted listener."""
        server = scope.get("server")
        if not server:
            return None
        if server[1] is None:
            return "proxy" if self.socket_path and str(server[0]) == self.socket_path else None
        addr = (str(server[0]), int(server[1]))
        if self.tcp is not None and addr == self.tcp:
            return "proxy"
        if self.cloudflare is not None and addr == self.cloudflare:
            return "cloudflare"
        return None

    def is_trusted(self, scope) -> bool:
        return self.listener(scope) == "proxy"

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        kind = self.listener(scope)
        if kind == "cloudflare":
            return await self._cloudflare(scope, receive, send)
        trusted = kind == "proxy"
        found: dict[bytes, str] = {}
        kept = []
        for name, value in scope.get("headers", []):
            if name in PROXY_HEADERS:
                if trusted:
                    found[name] = value.decode("latin-1")   # last occurrence wins
                continue                                     # never passed on to the application
            kept.append((name, value))
        if not trusted:
            if len(kept) != len(scope.get("headers", [])):
                scope = {**scope, "headers": kept}
            return await self.app(scope, receive, send)

        xff = found.get(b"x-forwarded-for", "")
        ip = _valid_ip(xff.split(",")[-1]) if xff else None
        proto = found.get(b"x-forwarded-proto", "").split(",")[-1].strip().lower()
        login = found.get(b"tailscale-user-login") or None
        scope = dict(scope, headers=kept, client=(ip, 0) if ip else None)
        if proto == "https":
            scope["scheme"] = "wss" if scope["type"] == "websocket" else "https"
        state = dict(scope.get("state") or {})
        state["proxy"] = {"via": "trusted-proxy", "tailscale_login": login,
                          "tailscale_name": found.get(b"tailscale-user-name") or None}
        scope["state"] = state
        # only requests that carry a real client address count as evidence of remote access; a header-less
        # request (e.g. NEXUS's own listener health probe) is served as an unknown/remote client
        if ip and self.activity.record(ip, login):
            # uvicorn's access log shows the proxy's own address; this line shows the real client once
            log.info("trusted proxy: request from new client %s (tailscale login: %s, scheme: %s)",
                     ip, login or "-", scope["scheme"])
        elif ip is None:
            log.debug("trusted proxy: request without a usable X-Forwarded-For; client treated as unknown/remote")
        return await self.app(scope, receive, send)

    async def _cloudflare(self, scope, receive, send):
        found: dict[bytes, str] = {}
        kept = []
        for name, value in scope.get("headers", []):
            if name in PROXY_HEADERS:
                found[name] = value.decode("latin-1")
                continue
            kept.append((name, value))
        ip = _valid_ip(found.get(b"cf-connecting-ip", ""))
        policy = self.cf_policy() if self.cf_policy else None
        identity = None
        if policy is None or policy.verifier is None:
            if policy is None or policy.access_required:
                return await _deny(scope, send, "Cloudflare Access is required for tunnel access but not configured in NEXUS")
        else:
            from security.cf_access import AccessError
            try:
                identity = await policy.verifier.verify(found.get(b"cf-access-jwt-assertion"))
            except AccessError as exc:
                log.warning("cloudflare tunnel: request from %s refused: %s", ip or "unknown", exc)
                if policy.access_required:
                    return await _deny(scope, send, "Cloudflare Access token missing or invalid")
        scope = dict(scope, headers=kept, client=(ip, 0) if ip else None)
        scope["scheme"] = "wss" if scope["type"] == "websocket" else "https"
        state = dict(scope.get("state") or {})
        state["proxy"] = {"via": "cloudflare", "access_email": identity.email if identity else None,
                          "cf_ray": found.get(b"cf-ray"), "tailscale_login": None}
        scope["state"] = state
        if ip and self.cf_activity.record(ip, identity.email if identity else None):
            log.info("cloudflare tunnel: request from new client %s (access identity: %s)",
                     ip, identity.email if identity else "-")
        return await self.app(scope, receive, send)


async def _deny(scope, send, message: str) -> None:
    if scope["type"] == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return
    body = json.dumps({"detail": message}).encode()
    await send({"type": "http.response.start", "status": 403,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                            (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})
