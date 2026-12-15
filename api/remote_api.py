"""REST API for the Multi Remote Access Engine (observation, selection, settings, history).

Changing settings needs `remote.manage` (admin). Running checks needs
`network.scan`. Nothing here installs software, logs in to a VPN or changes
system/network configuration.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from nexus_remote.remote_manager import METHODS, RemoteConfigError
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/remote")
SENSITIVE_DETAIL_KEYS = ("peers", "control_url", "public_key", "config_files", "networks", "central", "devices",
                         "log", "ingress", "connector", "origin")


class RemoteUpdate(BaseModel):
    enabled: bool | None = None
    priority: int | None = Field(None, ge=1, le=99)
    config: dict[str, Any] | None = None


class DeviceUpdate(BaseModel):
    is_known: bool


def _rm(request: Request):
    return request.app.state.remote_manager


def _method(method: str) -> str:
    if method not in METHODS:
        raise HTTPException(404, f"unknown remote access method: {method}")
    return method


def _redact(conn: dict[str, Any], principal) -> dict[str, Any]:
    """Peer lists, keys and control-server URLs are only shown to users who manage remote access."""
    if principal.can("remote.manage") or not conn.get("live"):
        return conn
    details = {k: v for k, v in (conn["live"].get("details") or {}).items() if k not in SENSITIVE_DETAIL_KEYS}
    return {**conn, "config": {}, "live": {**conn["live"], "details": details}}


@router.get("")
async def list_connections(request: Request, principal=Depends(require("view"))):
    return [_redact(c, principal) for c in _rm(request).connections()]


@router.get("/active", dependencies=[Depends(require("view"))])
async def active(request: Request):
    return _rm(request).active()


@router.get("/dependencies", dependencies=[Depends(require("view"))])
async def dependencies(request: Request):
    return await _rm(request).dependencies()


@router.get("/events", dependencies=[Depends(require("view"))])
async def events(request: Request, method: str | None = None, limit: int = Query(100, ge=1, le=1000)):
    if method:
        _method(method)
    return _rm(request).events(method, limit)


@router.get("/devices", dependencies=[Depends(require("remote.manage"))])
async def devices(request: Request, method: str | None = None):
    if method:
        _method(method)
    return _rm(request).devices(method)


@router.patch("/devices/{device_id}", dependencies=[Depends(require("remote.manage"))])
async def update_device(request: Request, device_id: int, body: DeviceUpdate):
    try:
        dev = _rm(request).set_device_known(device_id, body.is_known)
    except KeyError:
        raise HTTPException(404, "remote device not found") from None
    await audit_request(request, "remote.device_update", f"{dev['method']}:{dev['node_id']}", {"is_known": body.is_known})
    return dev


@router.post("/check", dependencies=[Depends(require("network.scan"))])
async def check_all(request: Request):
    states = await _rm(request).check_all()
    await audit_request(request, "remote.check", "all", states)
    return {"states": states, "active": _rm(request).active()}


@router.get("/{method}")
async def get_connection(request: Request, method: str, principal=Depends(require("view"))):
    return _redact(_rm(request).connection(_method(method)), principal)


@router.get("/{method}/guide", dependencies=[Depends(require("view"))])
async def guide(request: Request, method: str):
    a = _rm(request).adapter(_method(method))
    return {"method": method, "title": a.title, "full_network": a.full_network, "official_docs": a.official_docs,
            "steps": a.guide()}


@router.post("/{method}/check", dependencies=[Depends(require("network.scan"))])
async def check_one(request: Request, method: str):
    st = await _rm(request).check(_method(method))
    await audit_request(request, "remote.check", method, {"state": st.state})
    return st.as_dict()


@router.patch("/{method}", dependencies=[Depends(require("remote.manage"))])
async def update(request: Request, method: str, body: RemoteUpdate):
    _method(method)
    try:
        conn = _rm(request).update(method, body.enabled, body.priority, body.config)
    except RemoteConfigError as exc:
        raise HTTPException(400, str(exc)) from None
    await _rm(request).refresh_active()          # selection history follows the change immediately
    if method == "cloudflare":
        request.app.state.reload_cloudflare_policy()   # Access settings apply to the next tunnel request
        request.app.state.cloudflared.reconcile()       # start/stop the managed connector
    changed = {k: v for k, v in body.model_dump(exclude_none=True).items() if k != "config"}
    if body.config is not None:
        changed["config_keys"] = sorted(body.config)
    await audit_request(request, "remote.update", method, changed)
    return conn
