"""Server Security API (SSH, ports, firewall, Fail2ban, integrity, connections) — monitor only.

Nothing here changes the server: there is no endpoint that runs commands, edits sshd/UFW/Fail2ban or bans IPs.
The only writes are NEXUS's own data: thresholds (settings) and "accept the current state as baseline".
Permissions: reading = `audit.view` (security data: usernames, IP addresses); settings / baseline = `system.manage`
(audited). Every query value is validated by FastAPI (ranges, enums).
"""
from __future__ import annotations

import asyncio
import csv
import io
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from security.audit import audit_request
from security.authorization import require
from server_security.monitor import ServerSecurityError

router = APIRouter(prefix="/api/server-security", tags=["server-security"])
VIEW = [Depends(require("audit.view"))]
MANAGE = [Depends(require("system.manage"))]


def _mon(request: Request):
    return request.app.state.server_security


async def _call(fn, *args, **kwargs):
    return await asyncio.to_thread(fn, *args, **kwargs)


@router.get("/overview", dependencies=VIEW)
async def overview(request: Request) -> dict[str, Any]:
    return await _call(_mon(request).overview)


@router.get("/ports", dependencies=VIEW)
async def ports(request: Request) -> list[dict[str, Any]]:
    return await _call(_mon(request).ports)


@router.get("/ssh", dependencies=VIEW)
async def ssh_events(request: Request, limit: int = Query(200, ge=1, le=1000),
                     kind: Literal["success", "failed", "probe", "penalty"] | None = None) -> list[dict[str, Any]]:
    return await _call(_mon(request).ssh_events, limit, kind)


@router.get("/suspicious", dependencies=VIEW)
async def suspicious(request: Request, hours: int = Query(24, ge=1, le=720)) -> list[dict[str, Any]]:
    return await _call(_mon(request).suspicious_ips, hours)


@router.get("/bans", dependencies=VIEW)
async def bans(request: Request, limit: int = Query(200, ge=1, le=1000)) -> list[dict[str, Any]]:
    return await _call(_mon(request).bans, limit)


@router.get("/firewall", dependencies=VIEW)
async def firewall(request: Request) -> dict[str, Any]:
    return _mon(request).firewall()


@router.get("/events", dependencies=VIEW)
async def events(request: Request, limit: int = Query(200, ge=1, le=1000),
                 kind: str | None = Query(None, max_length=40, pattern=r"^[a-z_]+$"),
                 severity: Literal["info", "warning", "critical"] | None = None,
                 before: float | None = Query(None, ge=0)) -> list[dict[str, Any]]:
    return await _call(_mon(request).events, limit, kind, severity, before)


@router.get("/connections", dependencies=VIEW)
async def connections(request: Request, hours: int = Query(24, ge=1, le=720)) -> dict[str, Any]:
    mon = _mon(request)
    return {"now": mon.state.get("connections") or {}, "history": await _call(mon.connection_history, hours)}


@router.get("/processes", dependencies=VIEW)
async def processes(request: Request) -> dict[str, Any]:
    return _mon(request).processes()


@router.get("/integrity", dependencies=VIEW)
async def integrity(request: Request) -> dict[str, Any]:
    return _mon(request).integrity()


@router.get("/hardening", dependencies=VIEW)
async def hardening(request: Request) -> dict[str, Any]:
    return await _call(_mon(request).hardening)


@router.get("/export/{what}", dependencies=VIEW)
async def export(request: Request, what: Literal["ssh", "events", "suspicious", "ports"]) -> Response:
    """CSV report (spreadsheet-safe: cells starting with = + - @ are prefixed with ')."""
    mon = _mon(request)
    rows = await _call({"ssh": lambda: mon.ssh_events(1000), "events": lambda: mon.events(1000),
                        "suspicious": lambda: mon.suspicious_ips(168), "ports": mon.ports}[what])
    buf = io.StringIO()
    if rows:
        cols = [c for c in rows[0].keys() if c != "detail"]
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            w.writerow([_cell(r.get(c)) for c in cols])
    await audit_request(request, "server_security.export", target=what)
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="nexus-server-security-{what}.csv"'})


def _cell(v: Any) -> str:
    if isinstance(v, (list, set, tuple)):
        v = " ".join(map(str, v))
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@router.get("/settings", dependencies=VIEW)
async def get_settings(request: Request) -> dict[str, Any]:
    return await _call(_mon(request).settings)


@router.put("/settings", dependencies=MANAGE)
async def put_settings(request: Request) -> dict[str, Any]:
    try:
        raw = await request.json()
    except ValueError:
        raise HTTPException(400, "body must be JSON") from None
    try:
        out = await _call(_mon(request).update_settings, raw)
    except ServerSecurityError as exc:
        raise HTTPException(400, str(exc)) from None
    await audit_request(request, "server_security.settings", detail=raw)
    return out


@router.post("/baseline/{what}", dependencies=MANAGE)
async def accept_baseline(request: Request, what: Literal["ports", "files", "identity", "ufw", "all"]) -> dict[str, Any]:
    """Accept the current state as normal (NEXUS data only; the server is not changed)."""
    res = await _mon(request).accept_baseline(what)
    await audit_request(request, "server_security.baseline", target=what)
    return res


@router.post("/refresh", dependencies=MANAGE)
async def refresh(request: Request) -> dict[str, Any]:
    await _mon(request).run_all()
    await audit_request(request, "server_security.refresh")
    return {"ok": True}
