"""News aggregator API: headlines, ticker and source monitoring (`view`); source configuration (`system.manage`).

Headlines are served from the NEXUS database only: the browser never fetches RSS itself (no CORS problems, and
feeds are fetched once for every viewer). Changing a source and "test now" are audited.
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from news.aggregator import NewsError
from news.feeds import FeedError
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/news", tags=["news"])


def _news(request: Request):
    return request.app.state.news


@router.get("/items", dependencies=[Depends(require("view"))])
async def items(request: Request, category: str | None = Query(None, max_length=40),
                source: str | None = Query(None, max_length=32), q: str | None = Query(None, max_length=80),
                limit: int = Query(40, ge=1, le=200), before: float | None = Query(None, gt=0)) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(_news(request).list_items, category or None, source or None, q or None,
                                       limit, before)
    except NewsError as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("/ticker", dependencies=[Depends(require("view"))])
async def ticker(request: Request, limit: int = Query(30, ge=5, le=60)) -> dict[str, Any]:
    return await asyncio.to_thread(_news(request).ticker, limit)


@router.get("/status", dependencies=[Depends(require("view"))])
async def status(request: Request) -> dict[str, Any]:
    return await asyncio.to_thread(_news(request).status)


@router.get("/sources", dependencies=[Depends(require("view"))])
async def sources(request: Request) -> dict[str, Any]:
    n = _news(request)
    return {"sources": await asyncio.to_thread(n.sources), "interval_s": n.interval,
            "last_cycle": await asyncio.to_thread(n.updated_at)}


@router.put("/sources/{key}", dependencies=[Depends(require("system.manage"))])
async def update_source(request: Request, key: str) -> dict[str, Any]:
    try:
        raw = await request.json()
    except ValueError:
        raise HTTPException(400, "body must be JSON") from None
    try:
        src = await asyncio.to_thread(_news(request).update_source, key, raw)
    except KeyError:
        raise HTTPException(404, "sumber berita tidak ditemukan") from None
    except (NewsError, FeedError) as exc:
        await audit_request(request, "news.source", target=key, detail={"error": str(exc)}, success=False)
        raise HTTPException(400, str(exc)) from None
    await audit_request(request, "news.source", target=key, detail={k: raw[k] for k in ("url", "enabled") if k in raw})
    return src


@router.post("/sources/{key}/test", dependencies=[Depends(require("system.manage"))])
async def test_source(request: Request, key: str) -> dict[str, Any]:
    try:
        res = await _news(request).test_source(key)
    except KeyError:
        raise HTTPException(404, "sumber berita tidak ditemukan") from None
    except NewsError as exc:
        raise HTTPException(429 if "tunggu" in str(exc) else 400, str(exc)) from None
    await audit_request(request, "news.test", target=key,
                        detail={"ok": res["ok"], "items": res.get("items"), "error": res.get("error")}, success=res["ok"])
    return res


@router.post("/refresh", dependencies=[Depends(require("system.manage"))])
async def refresh(request: Request) -> dict[str, Any]:
    n = _news(request)
    if n._lock.locked():
        raise HTTPException(409, "pengambilan berita sedang berjalan")
    res = await n.cycle(force=True)
    await audit_request(request, "news.refresh", detail={"fetched": res["fetched"], "new": res["new"]})
    return {"fetched": res["fetched"], "new": res["new"],
            "failed": [r["key"] for r in res["results"] if not r["ok"]]}
