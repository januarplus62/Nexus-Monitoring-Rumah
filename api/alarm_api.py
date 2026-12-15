"""Person alarm API: status, settings, alarm history with photos, and a test that can send a photo to Telegram.

Reading needs `view`; photos are camera imagery and need `cameras.live`; changing settings and testing need
`cameras.manage`. Every change and test is audited.
"""
from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from cameras.person_alarm import AlarmError, DAYS
from notifications.channels import ChannelError
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/alarm", tags=["alarm"])


class TestIn(BaseModel):
    camera_id: int = Field(..., gt=0)
    send: bool = False


def _alarm(request: Request):
    return request.app.state.person_alarm


@router.get("/status", dependencies=[Depends(require("view"))])
async def status(request: Request) -> dict[str, Any]:
    st = await asyncio.to_thread(_alarm(request).status)
    tg = request.app.state.notifications.settings()["channels"]["telegram"]
    st["telegram"] = {"enabled": tg["enabled"],
                      "configured": await asyncio.to_thread(request.app.state.notifications._configured, "telegram", tg),
                      "gets_alarms": tg["enabled"] and (not tg["categories"] or "camera.person" in tg["categories"])}
    st["days"] = DAYS
    return st


@router.put("/settings", dependencies=[Depends(require("cameras.manage"))])
async def update_settings(request: Request) -> dict[str, Any]:
    try:
        raw = await request.json()
    except ValueError:
        raise HTTPException(400, "body must be JSON") from None
    try:
        new = await asyncio.to_thread(_alarm(request).update_settings, raw)
    except AlarmError as exc:
        await audit_request(request, "alarm.settings", detail={"error": str(exc)}, success=False)
        raise HTTPException(400, str(exc)) from None
    await audit_request(request, "alarm.settings", detail=new)
    return new


def _events(db, limit: int) -> list[dict[str, Any]]:
    rows = db.query("SELECT id, ts, last_ts, repeat_count, title, message, detail, is_read FROM notifications"
                    " WHERE category = 'camera.person' ORDER BY id DESC LIMIT ?", (limit,))
    out = []
    for r in rows:
        try:
            d = json.loads(r["detail"] or "{}")
        except ValueError:
            d = {}
        out.append({"id": r["id"], "ts": r["ts"], "last_ts": r["last_ts"], "repeat_count": r["repeat_count"],
                    "title": r["title"], "message": r["message"], "is_read": bool(r["is_read"]),
                    "camera_id": d.get("camera_id"), "camera": d.get("camera"), "persons": d.get("persons"),
                    "score": d.get("score"), "infrared": d.get("infrared"), "photo": d.get("photo")})
    return out


@router.get("/events", dependencies=[Depends(require("view"))])
async def events(request: Request, limit: int = 60) -> list[dict[str, Any]]:
    rows = await asyncio.to_thread(_events, request.app.state.engine.db, max(1, min(limit, 300)))
    alarm = _alarm(request)
    for r in rows:
        r["photo_available"] = alarm.photo_path(r["photo"]) is not None
    return rows


@router.get("/photo/{name}", dependencies=[Depends(require("cameras.live"))])
async def photo(request: Request, name: str) -> Response:
    path = _alarm(request).photo_path(name)
    if path is None:
        raise HTTPException(404, "photo not found (photos are kept 30 days)")
    data = await asyncio.to_thread(path.read_bytes)
    return Response(data, media_type="image/jpeg", headers={"Cache-Control": "private, max-age=86400",
                                                             "X-Content-Type-Options": "nosniff"})


@router.post("/test", dependencies=[Depends(require("cameras.manage"))])
async def test(request: Request, body: TestIn) -> dict[str, Any]:
    alarm = _alarm(request)
    try:
        cam = await asyncio.to_thread(request.app.state.camera_manager.get, body.camera_id)
    except Exception:
        raise HTTPException(404, "camera not found") from None
    started = time.perf_counter()
    try:
        img, res = await alarm.test(cam, await asyncio.to_thread(alarm.settings))
    except AlarmError as exc:
        raise HTTPException(503, str(exc)) from None
    except Exception as exc:
        await audit_request(request, "alarm.test", target=f"camera:{cam['id']}", detail={"error": str(exc)[:200]},
                            success=False)
        raise HTTPException(502, f"no picture from the camera: {type(exc).__name__}: {exc}"[:300]) from None
    out = {"camera": cam["name"], "persons": len(res["persons"]), "candidates": len(res["all"]),
           "infrared": res["infrared"], "ms": res["ms"], "seconds": round(time.perf_counter() - started, 2),
           "image": base64.b64encode(img).decode(), "telegram": None}
    if body.send:
        caption = (f"UJI alarm orang NEXUS — {cam['name']}\n{len(res['persons'])} orang terdeteksi saat ini. "
                   "Pesan ini hanya uji; alarm sungguhan dikirim otomatis pada jam aktif.")
        try:
            ch = await asyncio.to_thread(request.app.state.notifications.channel, "telegram")
            sent = await ch.send_photo(img, caption)
            out["telegram"] = {"ok": True, "detail": sent.detail}
        except ChannelError as exc:
            out["telegram"] = {"ok": False, "detail": str(exc)}
    await audit_request(request, "alarm.test", target=f"camera:{cam['id']}",
                        detail={"persons": out["persons"], "telegram": out["telegram"]})
    return out


ALBUM_GAP_S = 1.5           # pause between albums (Telegram flood limits)


def _album_chats(request: Request, notify_chat: str) -> list[str]:
    """The notification chat, then the Command Center's extra chats (the admin's own chats), without repeats."""
    chats = [str(notify_chat)]
    bot = getattr(request.app.state, "telegram_bot", None)
    if bot is not None:
        try:
            extra = bot.settings().get("extra_chat_ids") or []
        except Exception:
            extra = []
        chats += [str(c) for c in extra if str(c) not in chats]
    return chats


@router.post("/test-telegram", dependencies=[Depends(require("cameras.manage"))])
async def test_telegram(request: Request) -> dict[str, Any]:
    """Picture + person detection on every watched camera, sent to Telegram as albums of up to 10 photos
    (album 1/n, 2/n, ...). Nothing is stored and no alarm is raised."""
    alarm = _alarm(request)
    if alarm.analyze is None:
        raise HTTPException(503, "person detection is not available on this server")
    try:
        ch = await asyncio.to_thread(request.app.state.notifications.channel, "telegram")
    except ChannelError as exc:
        raise HTTPException(409, str(exc)) from None
    started = time.perf_counter()
    try:
        a = await alarm.album("UJI alarm orang NEXUS (hanya uji; alarm sungguhan dikirim otomatis pada jam aktif)")
    except AlarmError as exc:
        raise HTTPException(409, str(exc)) from None
    albums, results = a["albums"], a["results"]

    sends = []
    for chat in _album_chats(request, ch.chat_id) if albums else []:
        try:
            ok, err = await ch.for_chat(chat).send_albums(albums, gap=ALBUM_GAP_S)
        except ValueError as exc:
            ok, err = 0, str(exc)
        sends.append({"chat_id": chat, "ok": ok == len(albums), "albums": len(albums), "sent": ok,
                      "detail": err or f"{ok} album, {a['photos']} foto"})

    out = {"seconds": round(time.perf_counter() - started, 2), "skipped_over_max": a["skipped_over_max"],
           "cameras": [{k: v for k, v in r.items() if k != "jpeg"}
                       | ({"image": base64.b64encode(r["jpeg"]).decode()} if r["ok"] else {}) for r in results],
           "telegram": sends}
    await audit_request(request, "alarm.test", target="cameras:album",
                        detail={"cameras": [r["camera_id"] for r in results], "photos": a["photos"],
                                "albums": len(albums), "telegram": sends})
    return out
