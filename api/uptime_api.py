"""REST API: uptime history (timeline strips) for devices and cameras."""
from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request

from monitoring import uptime
from security.authorization import require

router = APIRouter(prefix="/api/uptime", dependencies=[Depends(require("view"))])
Range = Literal["24h", "7d", "30d", "90d"]


def _gap(request: Request) -> float:
    return getattr(request.app.state, "uptime_max_gap", uptime.MAX_GAP)


def _beat(request: Request) -> float:
    return getattr(request.app.state, "uptime_heartbeat_gap", uptime.MAX_GAP)


async def _call(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except uptime.NotFound as exc:
        raise HTTPException(404, str(exc))
    except uptime.UptimeError as exc:
        raise HTTPException(400, str(exc))


@router.get("/devices")
async def devices(request: Request, range: Range = "24h") -> dict[str, Any]:
    return await _call(uptime.devices_overview, request.app.state.engine.db, range, max_gap=_beat(request))


@router.get("/devices/{device_id}")
async def device(request: Request, device_id: int, range: Range = "24h") -> dict[str, Any]:
    return await _call(uptime.device_detail, request.app.state.engine.db, device_id, range, max_gap=_beat(request))


@router.get("/cameras")
async def cameras(request: Request, range: Range = "24h") -> dict[str, Any]:
    return await _call(uptime.cameras_overview, request.app.state.engine.db, range, max_gap=_gap(request))


@router.get("/cameras/{camera_id}")
async def camera(request: Request, camera_id: int, range: Range = "24h") -> dict[str, Any]:
    return await _call(uptime.camera_detail, request.app.state.engine.db, camera_id, range, max_gap=_gap(request))
