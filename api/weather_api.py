"""Live Location & Weather API.

Privacy: browser coordinates and place searches are sent in POST bodies (never in URLs, so they never reach the
access log) and are not stored. Only an administrator's explicit "save as NEXUS location" (PUT /site) stores a
location. Map tile paths are redacted from the logs (core/logging_setup.py).
Permissions: reading = `view`; saving/clearing the site location and forcing a refresh = `system.manage` (audited).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from security.audit import audit_request
from security.authorization import require
from weather import wilayah as W
from weather.providers import ProviderError
from weather.service import WeatherError

router = APIRouter(prefix="/api/weather", tags=["weather"])
log = logging.getLogger("nexus.weather")


def _svc(request: Request):
    return request.app.state.weather


async def _body(request: Request) -> dict[str, Any]:
    try:
        raw = await request.json()
    except ValueError:
        raise HTTPException(400, "body harus JSON") from None
    if not isinstance(raw, dict):
        raise HTTPException(400, "body harus objek JSON")
    return raw


def _fail(exc: Exception):
    if isinstance(exc, WeatherError):
        raise HTTPException(400, str(exc)) from None
    raise HTTPException(502, f"layanan eksternal gagal: {exc}") from None


@router.get("/summary", dependencies=[Depends(require("view"))])
async def summary(request: Request) -> dict[str, Any]:
    return await asyncio.to_thread(_svc(request).summary)


@router.get("/site", dependencies=[Depends(require("view"))])
async def site(request: Request) -> dict[str, Any]:
    return await asyncio.to_thread(_svc(request).site_bundle)


@router.put("/site", dependencies=[Depends(require("system.manage"))])
async def save_site(request: Request) -> dict[str, Any]:
    raw = await _body(request)
    user = getattr(request.state, "principal", None)
    try:
        site = await asyncio.to_thread(_svc(request).save_site, raw, getattr(user, "username", "") or "")
    except WeatherError as exc:
        await audit_request(request, "weather.site", detail={"error": str(exc)}, success=False)
        raise HTTPException(400, str(exc)) from None
    await audit_request(request, "weather.site", target=site["name"],
                        detail={"name": site["name"], "adm4": site["adm4"]})   # coordinates are not copied to the audit log
    try:
        await _svc(request).cycle(force=True)
    except Exception:  # noqa: BLE001 - the location is saved; the next scheduled refresh retries
        log.exception("weather: first refresh after saving the site location failed")
    return await asyncio.to_thread(_svc(request).site_bundle)


@router.delete("/site", dependencies=[Depends(require("system.manage"))])
async def clear_site(request: Request) -> dict[str, Any]:
    await asyncio.to_thread(_svc(request).clear_site)
    await audit_request(request, "weather.site.clear")
    return {"ok": True}


@router.post("/point", dependencies=[Depends(require("view"))])
async def point(request: Request) -> dict[str, Any]:
    raw = await _body(request)
    try:
        return await _svc(request).point_bundle(raw.get("lat"), raw.get("lon"), raw.get("adm4") or None)
    except (WeatherError, ProviderError) as exc:
        _fail(exc)


@router.post("/geocode/reverse", dependencies=[Depends(require("view"))])
async def reverse(request: Request) -> dict[str, Any]:
    raw = await _body(request)
    try:
        return await _svc(request).reverse(raw.get("lat"), raw.get("lon"))
    except (WeatherError, ProviderError) as exc:
        _fail(exc)


@router.post("/geocode/search", dependencies=[Depends(require("view"))])
async def search(request: Request) -> dict[str, Any]:
    raw = await _body(request)
    try:
        return {"items": await _svc(request).search(raw.get("q"))}
    except (WeatherError, ProviderError) as exc:
        _fail(exc)


@router.get("/wilayah", dependencies=[Depends(require("view"))])
async def wilayah(request: Request, parent: str | None = None, q: str | None = None) -> dict[str, Any]:
    db = _svc(request).db
    try:
        if q:
            return {"items": await asyncio.to_thread(W.search, db, q[:80])}
        return {"items": await asyncio.to_thread(W.children, db, parent or None)}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("/alerts", dependencies=[Depends(require("view"))])
async def alerts(request: Request) -> dict[str, Any]:
    svc = _svc(request)
    site = await asyncio.to_thread(svc.site)
    return await asyncio.to_thread(svc.alerts_for, *((site["lat"], site["lon"]) if site else (None, None)))


@router.post("/refresh", dependencies=[Depends(require("system.manage"))])
async def refresh(request: Request) -> dict[str, Any]:
    res = await _svc(request).cycle(force=True)
    await audit_request(request, "weather.refresh", detail={k: (v if v is True or isinstance(v, int) else str(v)[:120])
                                                            for k, v in res.items()})
    return {"result": res, **await asyncio.to_thread(_svc(request).site_bundle)}


@router.get("/tile/{z}/{x}/{y}.png", dependencies=[Depends(require("view"))])
async def tile(request: Request, z: int, x: int, y: int) -> Response:
    try:
        body = await _svc(request).tile(z, x, y)
    except WeatherError as exc:
        raise HTTPException(400, str(exc)) from None
    except ProviderError as exc:
        raise HTTPException(502, str(exc)) from None
    return Response(body, media_type="image/png", headers={"Cache-Control": "private, max-age=86400"})
