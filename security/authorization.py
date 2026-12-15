"""Authorization: role-based permissions enforced as FastAPI dependencies.

Every API route except the liveness probe and the login/status endpoints
requires an authenticated principal and a named permission. Cookie sessions
must also present the session's CSRF token (X-CSRF-Token) and, if the browser
sends one, a same-host Origin on state-changing requests.
"""
from __future__ import annotations

import asyncio
from typing import Callable
from urllib.parse import urlparse

from fastapi import HTTPException, Request, WebSocket

from security.authentication import AuthService, Principal

SESSION_COOKIE = "nexus_session"
CSRF_HEADER = "x-csrf-token"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

PERMISSIONS = {
    "view": "read dashboards, devices, cameras, traffic, Wi-Fi",
    "cameras.live": "view camera snapshots and live video",
    "network.scan": "trigger network scans and Wi-Fi rescans",
    "devices.manage": "rename, recategorize, annotate and remove devices",
    "cameras.manage": "add, edit, delete, import and probe cameras",
    "notifications.manage": "mark notifications read",
    "audit.view": "read audit logs and login history of all users",
    "users.manage": "manage users, roles and their sessions/tokens",
    "firewall.manage": "change firewall rules",
    "remote.manage": "configure remote access methods",
    "system.manage": "settings, backups and maintenance",
}


def client_ip(conn: Request | WebSocket) -> str | None:
    return conn.client.host if conn.client else None


def _bearer(conn: Request | WebSocket) -> str | None:
    h = conn.headers.get("authorization", "")
    return h[7:].strip() if h[:7].lower() == "bearer " else None


async def resolve_principal(conn: Request | WebSocket) -> Principal | None:
    cached = getattr(conn.state, "principal", "unset")
    if cached != "unset":
        return cached
    auth: AuthService = conn.app.state.auth
    token = _bearer(conn)
    if token:
        principal = await asyncio.to_thread(auth.resolve_token, token, client_ip(conn))
    else:
        principal = await asyncio.to_thread(auth.resolve_session, conn.cookies.get(SESSION_COOKIE))
    conn.state.principal = principal
    return principal


def same_origin(conn: Request | WebSocket) -> bool:
    origin = conn.headers.get("origin")
    if not origin:
        return True  # non-browser clients; browsers always send Origin on cross-site unsafe requests
    host = conn.headers.get("host", "")
    try:
        return urlparse(origin).netloc.lower() == host.lower()
    except ValueError:
        return False


def require(permission: str, *, allow_password_change_pending: bool = False) -> Callable:
    if permission not in PERMISSIONS:
        raise ValueError(f"unknown permission: {permission}")

    async def dependency(request: Request) -> Principal:
        principal = await resolve_principal(request)
        if principal is None:
            raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
        if request.method in UNSAFE and principal.auth == "session":
            if not same_origin(request):
                raise HTTPException(403, "cross-origin request rejected")
            if not AuthService.csrf_valid(principal, request.headers.get(CSRF_HEADER)):
                raise HTTPException(403, "missing or invalid CSRF token")
        if principal.must_change_password and not allow_password_change_pending:
            raise HTTPException(403, "password change required before using NEXUS")
        if not principal.can(permission):
            raise HTTPException(403, f"permission '{permission}' required")
        return principal

    dependency.permission = permission  # type: ignore[attr-defined]
    return dependency


async def require_authenticated(request: Request) -> Principal:
    """Any logged-in user, including one that must still change the password."""
    principal = await resolve_principal(request)
    if principal is None:
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
    if request.method in UNSAFE and principal.auth == "session":
        if not same_origin(request):
            raise HTTPException(403, "cross-origin request rejected")
        if not AuthService.csrf_valid(principal, request.headers.get(CSRF_HEADER)):
            raise HTTPException(403, "missing or invalid CSRF token")
    return principal


async def authorize_websocket(ws: WebSocket, permission: str = "view") -> Principal | None:
    """Cookie or bearer auth for WebSockets plus an Origin check against cross-site WebSocket hijacking."""
    if not same_origin(ws):
        return None
    principal = await resolve_principal(ws)
    if principal is None or principal.must_change_password or not principal.can(permission):
        return None
    return principal
