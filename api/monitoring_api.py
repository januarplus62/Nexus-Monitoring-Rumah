"""REST API for network discovery and device management."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from monitoring import device_cleanup
from monitoring.device_cleanup import CleanupError
from monitoring.device_manager import DeviceError, NotFound
from security.audit import audit_request

from security.authorization import require  # noqa: E402

router = APIRouter(prefix="/api")


class DeviceUpdate(BaseModel):
    custom_name: str | None = Field(None, max_length=64)
    category: str | None = Field(None, max_length=32, description='category name, or "auto"')
    notes: str | None = Field(None, max_length=2000)
    is_monitored: bool | None = None
    is_known: bool | None = None


class BulkIds(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=1000)


class BulkUpdate(BulkIds):
    category: str | None = Field(None, max_length=32, description='category name, or "auto"')
    is_monitored: bool | None = None
    is_known: bool | None = None


class RenameItem(BaseModel):
    id: int
    name: str = Field("", max_length=200)


class BulkRename(BaseModel):
    items: list[RenameItem] = Field(..., min_length=1, max_length=1000)


class MarkKnown(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=1000)
    known: bool = True


def _dm(request: Request):
    return request.app.state.device_manager


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _call(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except NotFound as exc:
        raise HTTPException(404, str(exc))
    except (DeviceError, CleanupError) as exc:
        raise HTTPException(400, str(exc))


# ------------------------------------------------------------------ network

@router.get("/network/interfaces", dependencies=[Depends(require("view"))])
async def interfaces(request: Request) -> list[dict[str, Any]]:
    return await _call(_dm(request).interfaces)


@router.get("/network/scan", dependencies=[Depends(require("view"))])
async def scan_status(request: Request) -> dict[str, Any]:
    sc = request.app.state.scanner
    return {"scanning": sc.scanning, "interval_s": sc.interval, "last_scan": sc.last_scan}


@router.post("/network/scan", dependencies=[Depends(require("network.scan"))])
async def scan_now(request: Request) -> dict[str, Any]:
    sc = request.app.state.scanner
    result = await sc.scan(join_running=True)
    await audit_request(request, "network.scan", detail={"observed": result.get("observed"), "joined": result.get("joined", False)})
    return result


@router.get("/network/ping", dependencies=[Depends(require("view"))])
async def ping_status(request: Request) -> dict[str, Any]:
    return request.app.state.ping_monitor.status()


@router.get("/network/ping/{ip}/history", dependencies=[Depends(require("view"))])
async def ping_history(request: Request, ip: str) -> list[dict[str, Any]]:
    return request.app.state.ping_monitor.history(ip)


# ------------------------------------------------------------------ devices

@router.get("/devices", dependencies=[Depends(require("view"))])
async def list_devices(request: Request,
                       search: str | None = Query(None, max_length=64),
                       category: str | None = Query(None, max_length=32),
                       status: Literal["online", "offline", "unknown"] | None = None,
                       new_hours: int | None = Query(None, ge=1, le=24 * 365),
                       monitored: bool | None = None,
                       known: bool | None = None,
                       named: bool | None = None,
                       page: int = Query(1, ge=1),
                       per_page: int = Query(50, ge=1, le=500),
                       sort: Literal["ip", "name", "last_seen", "first_seen", "status", "category", "latency"] = "ip",
                       order: Literal["asc", "desc"] = "asc") -> dict[str, Any]:
    new_since = time.time() - new_hours * 3600 if new_hours else None
    result = await _call(_dm(request).list_devices, search=search, category=category, status=status,
                         new_since=new_since, monitored=monitored, known=known, named=named, page=page,
                         per_page=per_page, sort=sort, order=order)
    return {**result, "known_after_days": _known_after_days(request), "server_time": time.time()}


def _known_after_days(request: Request) -> float | None:
    """Uninterrupted online days after which a device is marked known automatically (None = off)."""
    scanner = getattr(request.app.state, "scanner", None)
    after = getattr(scanner, "known_after", None)
    return round(after / 86400, 2) if after else None


@router.get("/devices/summary", dependencies=[Depends(require("view"))])
async def devices_summary(request: Request) -> dict[str, Any]:
    return await _call(_dm(request).summary)


@router.get("/devices/categories", dependencies=[Depends(require("view"))])
async def device_categories(request: Request) -> list[dict[str, Any]]:
    return await _call(_dm(request).categories)


@router.post("/devices/mark-known", dependencies=[Depends(require("devices.manage"))])
async def mark_devices_known(request: Request, body: MarkKnown) -> dict[str, Any]:
    changed = await _call(_dm(request).mark_known, body.ids, body.known)
    if changed:
        await audit_request(request, "device.mark_known", target=f"{len(changed)} device(s)",
                            detail={"ids": changed[:100], "known": body.known})
        await request.app.state.engine.events.publish("device.updated", {"ids": changed, "changes": {"is_known": body.known}})
    return {"changed": changed}


# ------------------------------------------------------------------ tidy-up (bulk)

async def _publish_deleted(request: Request, rows: list[dict[str, Any]]) -> None:
    for d in rows:
        await request.app.state.engine.events.publish("device.deleted", {"id": d["id"], "mac": d["mac"]})


@router.post("/devices/bulk-update", dependencies=[Depends(require("devices.manage"))])
async def bulk_update_devices(request: Request, body: BulkUpdate) -> dict[str, Any]:
    fields = body.model_dump(exclude_none=True, exclude={"ids"})
    changed = await _call(_dm(request).bulk_update, body.ids, **fields)
    if changed:
        await audit_request(request, "device.bulk_update", target=f"{len(changed)} device(s)",
                            detail={"ids": changed[:100], "changes": fields})
        await request.app.state.engine.events.publish("device.updated", {"ids": changed, "changes": fields})
    return {"changed": changed}


@router.post("/devices/bulk-rename", dependencies=[Depends(require("devices.manage"))])
async def bulk_rename_devices(request: Request, body: BulkRename) -> dict[str, Any]:
    names = {i.id: i.name for i in body.items}
    if len(names) != len(body.items):
        raise HTTPException(400, "duplicate device id")
    changed = await _call(_dm(request).bulk_rename, names)
    if changed:
        await audit_request(request, "device.bulk_rename", target=f"{len(changed)} device(s)", detail=changed[:100])
        await request.app.state.engine.events.publish("device.updated", {"ids": [c["id"] for c in changed],
                                                                          "changes": {"custom_name": True}})
    return {"changed": changed}


@router.post("/devices/bulk-delete", dependencies=[Depends(require("devices.manage"))])
async def bulk_delete_devices(request: Request, body: BulkIds) -> dict[str, Any]:
    deleted = await _call(_dm(request).bulk_delete, body.ids)
    if deleted:
        await audit_request(request, "device.bulk_delete", target=f"{len(deleted)} device(s)",
                            detail=[{"mac": d["mac"], "ip": d["ip"], "name": d["display_name"]} for d in deleted[:100]])
        await _publish_deleted(request, deleted)
    return {"deleted": [d["id"] for d in deleted], "skipped": len(set(body.ids)) - len(deleted)}


@router.get("/devices/cleanup/candidates", dependencies=[Depends(require("view"))])
async def cleanup_candidates(request: Request, offline_days: int = Query(7, ge=1, le=365)) -> dict[str, Any]:
    return await _call(device_cleanup.candidates, request.app.state.engine.db, offline_days)


@router.get("/devices/cleanup/names", dependencies=[Depends(require("view"))])
async def cleanup_names(request: Request, include_offline: bool = False) -> list[dict[str, Any]]:
    return await _call(device_cleanup.name_suggestions, request.app.state.engine.db, include_offline)


@router.get("/devices/cleanup/auto", dependencies=[Depends(require("view"))])
async def auto_cleanup_status(request: Request) -> dict[str, Any]:
    return await _call(request.app.state.device_janitor.status)


@router.put("/devices/cleanup/auto", dependencies=[Depends(require("devices.manage"))])
async def auto_cleanup_update(request: Request, body: dict[str, Any]) -> dict[str, Any]:
    janitor = request.app.state.device_janitor
    old = await _call(janitor.settings)
    new = await _call(janitor.update_settings, body)
    if new != old:
        await audit_request(request, "device.auto_cleanup_settings", detail={"old": old, "new": new})
    return await _call(janitor.status)


@router.post("/devices/cleanup/auto/run", dependencies=[Depends(require("devices.manage"))])
async def auto_cleanup_run(request: Request) -> dict[str, Any]:
    """Run the automatic rule once now, even while it is disabled (the admin asked for it)."""
    janitor = request.app.state.device_janitor
    r = await janitor.run(force=True)
    await audit_request(request, "device.auto_cleanup_run", detail={"deleted": len(r["deleted"])})
    return {"deleted": [d["id"] for d in r["deleted"]], "status": await _call(janitor.status)}


@router.get("/devices/{device_id}", dependencies=[Depends(require("view"))])
async def get_device(request: Request, device_id: int) -> dict[str, Any]:
    return {**await _call(_dm(request).get_device, device_id), "known_after_days": _known_after_days(request)}


@router.get("/devices/{device_id}/history", dependencies=[Depends(require("view"))])
async def device_history(request: Request, device_id: int, limit: int = Query(100, ge=1, le=1000),
                         before: float | None = None) -> list[dict[str, Any]]:
    return await _call(_dm(request).history, device_id, limit, before)


@router.patch("/devices/{device_id}", dependencies=[Depends(require("devices.manage"))])
async def update_device(request: Request, device_id: int, body: DeviceUpdate) -> dict[str, Any]:
    dev, changes = await _call(_dm(request).update_device, device_id, **body.model_dump(exclude_none=True))
    await audit_request(request, "device.update", target=f"device:{device_id}",
                            detail=changes)
    await request.app.state.engine.events.publish("device.updated", {"id": device_id, "changes": changes})
    return dev


@router.delete("/devices/{device_id}", dependencies=[Depends(require("devices.manage"))])
async def delete_device(request: Request, device_id: int) -> dict[str, Any]:
    dev = await _call(_dm(request).delete_device, device_id)
    await audit_request(request, "device.delete", target=f"device:{device_id}",
                            detail={"mac": dev["mac"], "ip": dev["ip"], "name": dev["display_name"]})
    await request.app.state.engine.events.publish("device.deleted", {"id": device_id, "mac": dev["mac"]})
    return {"deleted": device_id}


# ------------------------------------------------------------------ wifi

WIFI_RANGES = {"hour": (3600, 0), "day": (86400, 300), "week": (7 * 86400, 3600), "month": (30 * 86400, 86400)}


@router.get("/wifi/status", dependencies=[Depends(require("view"))])
async def wifi_status(request: Request) -> dict[str, Any]:
    return request.app.state.wifi_monitor.status()


@router.get("/wifi/history", dependencies=[Depends(require("view"))])
async def wifi_history(request: Request, interface: str = Query(..., max_length=32, pattern=r"^[\w.-]+$"),
                       range: Literal["hour", "day", "week", "month"] = "day") -> dict[str, Any]:
    window, bucket = WIFI_RANGES[range]
    points = await asyncio.to_thread(request.app.state.wifi_monitor.history, interface, time.time() - window, bucket)
    return {"interface": interface, "range": range, "bucket_s": bucket, "points": points}


@router.get("/wifi/networks", dependencies=[Depends(require("view"))])
async def wifi_networks(request: Request, rescan: bool = False) -> dict[str, Any]:
    principal = request.state.principal
    if rescan and not principal.can("network.scan"):
        raise HTTPException(403, "permission 'network.scan' required")
    result = await request.app.state.wifi_monitor.nearby_networks(rescan=rescan)
    if rescan:
        await audit_request(request, "wifi.rescan")
    return result


# ------------------------------------------------------------------ traffic

@router.get("/traffic/current", dependencies=[Depends(require("view"))])
async def traffic_current(request: Request) -> dict[str, Any]:
    tm = request.app.state.traffic_monitor
    return {"source": "proc_net_dev", "sample_interval_s": tm.sample_interval, "interfaces": tm.current}


@router.get("/traffic/series", dependencies=[Depends(require("view"))])
async def traffic_series(request: Request, interface: str = Query(..., max_length=32, pattern=r"^[\w.-]+$"),
                         range: Literal["realtime", "hour", "day", "week", "month"] = "realtime") -> dict[str, Any]:
    return await asyncio.to_thread(request.app.state.traffic_monitor.series, interface, range)


@router.get("/traffic/totals", dependencies=[Depends(require("view"))])
async def traffic_totals(request: Request) -> dict[str, Any]:
    return await asyncio.to_thread(request.app.state.traffic_monitor.totals)


@router.get("/traffic/interfaces", dependencies=[Depends(require("view"))])
async def traffic_interfaces(request: Request) -> list[str]:
    return await asyncio.to_thread(request.app.state.traffic_monitor.interfaces)


@router.get("/traffic/devices", dependencies=[Depends(require("view"))])
async def traffic_per_device(request: Request) -> dict[str, Any]:
    ifaces = await asyncio.to_thread(_dm(request).interfaces)
    server_ips = [cidr.split("/")[0] for i in ifaces for cidr in (i["ipv4"] or "").split(",") if cidr]
    return request.app.state.traffic_monitor.per_device_status(server_ips)
