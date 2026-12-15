"""Core REST API routes."""
from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response

from security.authorization import require  # noqa: E402

router = APIRouter(prefix="/api")


@router.get("/health")
async def liveness(request: Request, response: Response) -> dict[str, Any]:
    """Minimal liveness probe used by systemd/health_check.sh. Exposes no host details. The random
    per-process instance id lets the recovery watchdog tell its own listener from another process."""
    engine = request.app.state.engine
    response.headers["X-Nexus-Instance"] = request.app.state.instance_id
    return {"status": "ok" if engine.running else "starting", "time": time.time()}


@router.get("/system/health", dependencies=[Depends(require("view"))])
async def system_health(request: Request) -> dict[str, Any]:
    engine = request.app.state.engine
    snap = engine.latest_health or await asyncio.to_thread(engine.health.snapshot)
    return snap


@router.get("/system/status", dependencies=[Depends(require("view"))])
async def system_status(request: Request) -> dict[str, Any]:
    engine = request.app.state.engine
    status = engine.status()
    status["websocket_clients"] = request.app.state.ws_hub.client_count
    status["database"] = await asyncio.to_thread(engine.db.stats)
    return status


@router.get("/system/events", dependencies=[Depends(require("view"))])
async def recent_events(request: Request, limit: int = Query(50, ge=1, le=200),
                        prefix: str | None = Query(None, max_length=64)) -> list[dict[str, Any]]:
    return request.app.state.engine.events.recent(limit, prefix)
