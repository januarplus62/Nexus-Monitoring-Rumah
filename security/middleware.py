"""Pure ASGI middleware (safe with streaming responses such as live MJPEG):
security headers, request body size limit, global per-IP API rate limit."""
from __future__ import annotations

import json

from security.rate_limit import RateLimiter

CSP = ("default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


class SecurityMiddleware:
    def __init__(self, app, max_body: int = 1_048_576, rate_limit: int = 600, rate_window: float = 60.0) -> None:
        self.app = app
        self.max_body = max_body
        self.limiter = RateLimiter(rate_limit, rate_window)

    async def _reject(self, send, status: int, detail: str, extra: list | None = None) -> None:
        body = json.dumps({"detail": detail}).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())] + (extra or [])
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        ip = (scope.get("client") or ("-", 0))[0]
        path = scope.get("path", "")
        if path.startswith("/api/") and path != "/api/health":
            if not self.limiter.hit(ip):
                return await self._reject(send, 429, "too many requests",
                                          [(b"retry-after", str(self.limiter.retry_after(ip)).encode())])
        headers = dict(scope.get("headers") or [])
        try:
            length = int(headers.get(b"content-length", b"0") or 0)
        except ValueError:
            return await self._reject(send, 400, "invalid content-length")
        if length > self.max_body:
            return await self._reject(send, 413, "request body too large")

        received = 0

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > self.max_body:
                    raise ValueError("request body too large")
            return msg

        https = scope.get("scheme") == "https"

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                names = {k.lower() for k, _ in hdrs}
                for k, v in ((b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"),
                             (b"referrer-policy", b"no-referrer"), (b"content-security-policy", CSP.encode()),
                             (b"permissions-policy", b"camera=(), microphone=(), geolocation=(self)"),
                             (b"cross-origin-opener-policy", b"same-origin")):
                    if k not in names:
                        hdrs.append((k, v))
                if https:
                    hdrs.append((b"strict-transport-security", b"max-age=31536000"))
                if path.startswith("/api/") and b"cache-control" not in names:
                    hdrs.append((b"cache-control", b"no-store"))
                elif path.startswith("/static/") and b"cache-control" not in names:
                    # revalidate (cheap 304 via ETag) so an updated dashboard is used right after a restart;
                    # without it browsers cache heuristically and kept running the old page scripts
                    hdrs.append((b"cache-control", b"no-cache"))
                message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, limited_receive, send_with_headers)
