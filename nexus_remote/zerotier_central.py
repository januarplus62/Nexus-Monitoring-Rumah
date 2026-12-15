"""ZeroTier Central API client (official REST API, https://docs.zerotier.com/api-central/).

Two editions, same endpoint paths (verified against docs.zerotier.com/api-central-examples/, 2026-12-14):
  * Legacy Central: https://api.zerotier.com/api/v1,  "Authorization: token <personal API token>"
  * New Central:    https://central.zerotier.com/api/v2, "Authorization: Bearer <service account token>"
                    (service account tokens require a paid plan per the ZeroTier docs)

Used for network information and member management (node registration and
authorization). The API token is read from NEXUS's encrypted SecretStore at
call time; it is never stored in code, config files, logs or API responses.
Every change (authorize, rename) is an explicit administrator action.
"""
from __future__ import annotations

import re
import time
from typing import Any

import httpx
from core.http import client as http_client

CENTRAL_URL = "https://api.zerotier.com/api/v1"
EDITIONS = {"legacy": ("https://api.zerotier.com/api/v1", "token"),
            "new": ("https://central.zerotier.com/api/v2", "Bearer")}
TOKEN_SECRET = "zerotier.central_token"
NETWORK_RE = re.compile(r"^[0-9a-f]{16}$")
NODE_RE = re.compile(r"^[0-9a-f]{10}$")
ONLINE_WINDOW_S = 300   # Central reports last-seen times; a member seen within 5 minutes is treated as online


class CentralError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def valid_token(token: str) -> str:
    token = (token or "").strip()
    # no whitespace/control characters (header injection); service-account tokens may use URL-safe punctuation
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,512}", token):
        raise CentralError("the ZeroTier Central API token looks invalid (16-512 characters, no spaces)")
    return token


def normalize_member(m: dict[str, Any], now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    cfg = m.get("config") or {}
    seen_ms = max(int(m.get("lastSeen") or 0), int(m.get("lastOnline") or 0))
    seen = seen_ms / 1000 if seen_ms else None
    online = m.get("online") if isinstance(m.get("online"), bool) else bool(seen and now - seen <= ONLINE_WINDOW_S)
    return {
        "node_id": m.get("nodeId") or str(m.get("id", "")).split("-")[-1],
        "name": m.get("name") or None,
        "description": m.get("description") or None,
        "authorized": bool(cfg.get("authorized")),
        "ips": list(m.get("ipAssignments") or cfg.get("ipAssignments") or []),   # docs examples use both
        "last_seen": seen,
        "online": online,
        "physical_address": m.get("physicalAddress") or None,
        "client_version": m.get("clientVersion") or None,
        "hidden": bool(m.get("hidden")),
    }


class ZeroTierCentral:
    def __init__(self, token: str, edition: str = "legacy", timeout: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        if edition not in EDITIONS:
            raise CentralError("edition must be 'legacy' or 'new'")
        self._token = valid_token(token)
        self.edition = edition
        self.base_url, self._scheme = EDITIONS[edition]
        self.timeout = timeout
        self.transport = transport

    def __repr__(self) -> str:          # never leak the token through repr/logging
        return f"ZeroTierCentral({self.edition})"

    async def _request(self, method: str, path: str, json: dict[str, Any] | None = None) -> Any:
        async with http_client(timeout=self.timeout, transport=self.transport,
                                     headers={"Authorization": f"{self._scheme} {self._token}",
                                              "User-Agent": "nexus-network-monitor"}) as c:
            try:
                r = await c.request(method, f"{self.base_url}{path}", json=json)
            except httpx.HTTPError as exc:
                raise CentralError(f"ZeroTier Central unreachable: {type(exc).__name__}") from None
        if r.status_code in (401, 403):
            raise CentralError("ZeroTier Central rejected the API token (invalid, expired or no access)", r.status_code)
        if r.status_code == 404:
            raise CentralError("network or member not found in ZeroTier Central", 404)
        if r.status_code >= 400:
            raise CentralError(f"ZeroTier Central error HTTP {r.status_code}", r.status_code)
        try:
            return r.json()
        except ValueError:
            raise CentralError("ZeroTier Central returned a non-JSON response") from None

    async def network(self, network_id: str) -> dict[str, Any]:
        _check_network(network_id)
        n = await self._request("GET", f"/network/{network_id}")
        cfg = n.get("config") or {}
        return {"id": n.get("id"), "name": cfg.get("name"), "private": cfg.get("private"),
                "online_members": n.get("onlineMemberCount"), "authorized_members": n.get("authorizedMemberCount"),
                "total_members": n.get("totalMemberCount"),
                "ip_ranges": [f"{p.get('ipRangeStart')}-{p.get('ipRangeEnd')}"
                              for p in cfg.get("ipAssignmentPools") or []],
                "routes": [r.get("target") for r in cfg.get("routes") or []]}

    async def members(self, network_id: str) -> list[dict[str, Any]]:
        _check_network(network_id)
        now = time.time()
        rows = await self._request("GET", f"/network/{network_id}/member")
        if not isinstance(rows, list):
            raise CentralError("unexpected member list format")
        return [normalize_member(m, now) for m in rows if isinstance(m, dict)]

    async def update_member(self, network_id: str, node_id: str, authorized: bool | None = None,
                            name: str | None = None) -> dict[str, Any]:
        _check_network(network_id)
        if not NODE_RE.fullmatch(node_id or ""):
            raise CentralError("node id must be 10 lowercase hex characters", 400)
        body: dict[str, Any] = {}
        if name is not None:
            body["name"] = name[:64]
        if authorized is not None:
            body["config"] = {"authorized": bool(authorized)}
        if not body:
            raise CentralError("nothing to change", 400)
        return normalize_member(await self._request("POST", f"/network/{network_id}/member/{node_id}", json=body))


def _check_network(network_id: str) -> None:
    if not NETWORK_RE.fullmatch(network_id or ""):
        raise CentralError("network id must be 16 lowercase hex characters", 400)
