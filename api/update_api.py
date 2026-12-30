"""One-click updates API: check for new code and dependencies (`view`, any signed-in user) and start the
update (`system.manage`, administrators only). Starting only asks the root worker; see updates/checker.py.
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from security.audit import audit_request
from security.authorization import require
from updates import checker

router = APIRouter(prefix="/api/update", tags=["update"])


def _view() -> dict[str, Any]:
    return {"check": checker.check_result(), "updater": checker.updater_status()}


@router.get("/status", dependencies=[Depends(require("view"))])
async def status() -> dict[str, Any]:
    return await asyncio.to_thread(_view)


@router.post("/check", status_code=202, dependencies=[Depends(require("view"))])
async def check() -> dict[str, Any]:
    checker.start_check()
    return {"check": checker.check_result()}


@router.post("/start", status_code=202, dependencies=[Depends(require("system.manage"))])
async def start(request: Request) -> dict[str, Any]:
    result = checker.check_result()
    if result.get("state") != "done" or not result.get("update_available"):
        raise HTTPException(409, "tidak ada pembaruan yang perlu dipasang; jalankan pengecekan dulu")
    if result["code"].get("local_changes"):
        raise HTTPException(409, "ada perubahan lokal di folder NEXUS; pembaruan otomatis dibatalkan")
    try:
        await asyncio.to_thread(checker.request_update)
    except checker.UpdateRequestError as exc:
        raise HTTPException(409, str(exc)) from None
    await audit_request(request, "update.start", detail={"installed": result["code"].get("installed"),
                                                         "latest": result["code"].get("latest")})
    return {"requested": True}
