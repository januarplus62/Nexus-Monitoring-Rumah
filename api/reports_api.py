"""Reports API (spec section 19: Reports, Export PDF / CSV / Excel).

Reading needs `view`; the security section (logins, audit) additionally needs `audit.view`. Every export is audited.
Exports run in a worker thread, one at a time, so a large PDF cannot starve monitoring.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from reports.exporters import render
from reports.report_builder import MAX_SPAN_DAYS, SECTIONS, ReportBuilder, fmt_value, parse_period
from reports.report_schedule import ScheduleError
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/reports", tags=["reports"])
PREVIEW_ROWS = 200
_export_lock = asyncio.Lock()


def _sections(principal, raw: str | None) -> list[str]:
    keys = [k for k in (raw or "").split(",") if k] or [k for k, v in SECTIONS.items() if principal.can(v["perm"])]
    seen = []
    for k in keys:
        if k not in SECTIONS:
            raise HTTPException(422, f"unknown section: {k}")
        if not principal.can(SECTIONS[k]["perm"]):
            raise HTTPException(403, f"permission '{SECTIONS[k]['perm']}' required for section '{k}'")
        if k not in seen:
            seen.append(k)
    return seen


def _build(request: Request, principal, sections: str | None, period: str | None, start: str | None, end: str | None):
    keys = _sections(principal, sections)
    try:
        a, b = parse_period(period, start, end, time.time())
        return ReportBuilder(request.app.state.engine.db).build(keys, a, b, principal.username)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/sections")
async def sections(request: Request, principal=Depends(require("view"))) -> dict[str, Any]:
    return {"sections": [{"key": k, "title": v["title"], "allowed": principal.can(v["perm"])} for k, v in SECTIONS.items()],
            "retention_days": request.app.state.settings.retention_days, "max_span_days": MAX_SPAN_DAYS,
            "formats": ["pdf", "xlsx", "csv"]}


@router.get("/preview")
async def preview(request: Request, sections: str | None = None, period: str | None = None, start: str | None = None,
                  end: str | None = None, principal=Depends(require("view"))) -> dict[str, Any]:
    rep = await asyncio.to_thread(_build, request, principal, sections, period, start, end)
    out = []
    for s in rep.sections:
        out.append({
            "key": s.key, "title": s.title, "summary": s.summary, "notes": s.notes,
            "charts": [{"title": c.title, "kind": c.kind, "labels": c.labels, "unit": c.unit,
                        "series": [{"name": n, "values": v} for n, v in c.series]} for c in s.charts],
            "tables": [{"title": t.title, "note": t.note, "total": len(t.rows), "truncated": t.truncated,
                        "columns": [{"key": c.key, "label": c.label, "kind": c.kind} for c in t.columns],
                        "rows": [[fmt_value(r.get(c.key), c.kind) for c in t.columns] for r in t.rows[:PREVIEW_ROWS]]}
                       for t in s.tables]})
    return {"title": rep.title, "start": rep.start, "end": rep.end, "generated_at": rep.generated_at, "sections": out}


@router.get("/export")
async def export(request: Request, format: str = Query(..., pattern="^(pdf|xlsx|csv)$"), sections: str | None = None,
                 period: str | None = None, start: str | None = None, end: str | None = None,
                 principal=Depends(require("view"))) -> Response:
    rep = await asyncio.to_thread(_build, request, principal, sections, period, start, end)
    async with _export_lock:
        started = time.perf_counter()
        content, name, media = await asyncio.to_thread(render, rep, format)
    await audit_request(request, "report.export", target=format,
                        detail={"sections": [s.key for s in rep.sections], "start": round(rep.start), "end": round(rep.end),
                                "bytes": len(content), "seconds": round(time.perf_counter() - started, 2)})
    return Response(content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"})


# ------------------------------------------------------------------ scheduled reports -> Telegram
def _scheduler(request: Request):
    return request.app.state.report_schedule


@router.get("/schedule")
async def schedule_status(request: Request, principal=Depends(require("system.manage"))) -> dict[str, Any]:
    st = await asyncio.to_thread(_scheduler(request).status)
    notif = request.app.state.notifications
    tg = notif.settings()["channels"]["telegram"]
    st["telegram"] = {"configured": await asyncio.to_thread(notif._configured, "telegram", tg)}
    return st


@router.put("/schedule")
async def schedule_update(request: Request, body: dict[str, Any], principal=Depends(require("system.manage"))) -> dict[str, Any]:
    for k in body.get("sections") or []:
        if k in SECTIONS and not principal.can(SECTIONS[k]["perm"]):
            raise HTTPException(403, f"permission '{SECTIONS[k]['perm']}' required for section '{k}'")
    try:
        new = await asyncio.to_thread(_scheduler(request).update_settings, body)
    except ScheduleError as exc:
        raise HTTPException(422, str(exc)) from None
    await audit_request(request, "report.schedule", target=new["frequency"], detail=new)
    return await schedule_status(request, principal)


@router.post("/schedule/send")
async def schedule_send(request: Request, principal=Depends(require("system.manage"))) -> dict[str, Any]:
    entry = await _scheduler(request).send_now(principal.username)
    await audit_request(request, "report.schedule.send", target=entry["format"],
                        detail={k: entry.get(k) for k in ("trigger", "start", "end", "sections", "bytes", "detail")},
                        success=entry["ok"])
    return entry
