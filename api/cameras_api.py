"""REST API for CCTV / IP cameras: inventory, checks, ONVIF, snapshot, live view."""
from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from cameras import onvif_manager, rtsp_manager
from cameras.camera_manager import CameraError, CameraNotFound, CameraRateLimited
from cameras.onvif_manager import OnvifAuthError, OnvifError
from cameras.stream_manager import BOUNDARY, StreamError, StreamLimitError, multipart_chunk, rtsp_input
from monitoring.network_scanner import get_interfaces, scan_networks
from security.audit import audit_request

from security.authorization import require  # noqa: E402

router = APIRouter(prefix="/api/cameras")
REMOTE_WALL_INTERVAL = 5.0


class CameraIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    ip: str = Field(..., max_length=45)
    rtsp_port: int | None = Field(None, ge=1, le=65535)
    http_port: int | None = Field(None, ge=1, le=65535)
    onvif_xaddr: str | None = Field(None, max_length=256)
    channel: int | None = Field(None, ge=1, le=256)
    main_stream_path: str | None = Field(None, max_length=256)
    sub_stream_path: str | None = Field(None, max_length=256)
    snapshot_path: str | None = Field(None, max_length=256)
    username: str | None = Field(None, max_length=64)
    password: str | None = Field(None, max_length=128)
    location: str | None = Field(None, max_length=128)
    enabled: bool | None = None
    device_id: int | None = None


class CameraPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=64)
    ip: str | None = Field(None, max_length=45)
    rtsp_port: int | None = Field(None, ge=1, le=65535)
    http_port: int | None = Field(None, ge=1, le=65535)
    onvif_xaddr: str | None = Field(None, max_length=256)
    channel: int | None = Field(None, ge=0, le=256)          # 0 = clear
    main_stream_path: str | None = Field(None, max_length=256)
    sub_stream_path: str | None = Field(None, max_length=256)
    snapshot_path: str | None = Field(None, max_length=256)
    username: str | None = Field(None, max_length=64)
    password: str | None = Field(None, max_length=128)
    clear_credentials: bool | None = None
    location: str | None = Field(None, max_length=128)
    enabled: bool | None = None


class ImportIn(BaseModel):
    ips: list[str] | None = Field(None, max_length=256)


def _cm(request: Request):
    return request.app.state.camera_manager


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _audit(request: Request, action: str, target: str | None = None, detail: Any = None) -> None:
    await audit_request(request, action, target, detail)


async def _call(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except CameraNotFound as exc:
        raise HTTPException(404, str(exc))
    except CameraError as exc:
        raise HTTPException(400, str(exc))


async def is_local_client(ip: str | None) -> bool:
    """True for loopback or an address inside one of this server's LAN subnets."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    nets = scan_networks(await get_interfaces())
    return any(addr in net for net, _ in nets)


async def _effective_quality(request: Request, quality: str) -> str:
    if quality == "main" and not await is_local_client(_client_ip(request)):
        return "sub"  # remote viewers always get the substream to save bandwidth
    return quality


# ------------------------------------------------------------------ inventory

@router.get("", dependencies=[Depends(require("view"))])
async def list_cameras(request: Request, status: Literal["online", "offline", "degraded", "unknown"] | None = None,
                       search: str | None = Query(None, max_length=64)) -> list[dict[str, Any]]:
    return await _call(_cm(request).list, status, search)


@router.get("/summary", dependencies=[Depends(require("view"))])
async def cameras_summary(request: Request) -> dict[str, Any]:
    s = await _call(_cm(request).summary)
    s["last_check"] = _cm(request).last_run
    s["streams"] = request.app.state.stream_manager.sessions()
    return s


@router.get("/streams", dependencies=[Depends(require("view"))])
async def active_streams(request: Request) -> list[dict[str, Any]]:
    return request.app.state.stream_manager.sessions()


@router.post("", status_code=201, dependencies=[Depends(require("cameras.manage"))])
async def create_camera(request: Request, body: CameraIn) -> dict[str, Any]:
    cam = await _call(_cm(request).create, body.model_dump(exclude_none=True))
    await _audit(request, "camera.create", f"camera:{cam['id']}",
                 {"name": cam["name"], "ip": cam["ip"], "credentials": cam["has_credentials"]})
    return cam


@router.post("/discover", dependencies=[Depends(require("cameras.manage"))])
async def discover(request: Request, timeout: float = Query(4.0, ge=1, le=15)) -> dict[str, Any]:
    ifaces = await get_interfaces()
    own = sorted({ip for _, ips in scan_networks(ifaces) for ip in ips})
    found = await onvif_manager.discover(own, timeout)
    updated = await asyncio.to_thread(_cm(request).apply_discovery, found)
    registered = {c["ip"] for c in await asyncio.to_thread(_cm(request).list)}
    devices = [{"ip": ip, "registered": ip in registered, **info}
               for ip, info in sorted(found.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]
    return {"found": len(found), "updated_cameras": updated, "devices": devices}


class CredentialsIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)
    ids: list[int] | None = Field(None, max_length=256)      # None = every camera
    only_missing: bool = False                               # skip cameras that already have credentials
    only_failed: bool = False                                # only cameras whose login was rejected
    verify_first: bool = False                               # one test login per camera; save only where it works
    onvif: bool = True                                       # then read stream profiles via ONVIF and re-check


async def _verify_targets(cm, targets: list[int], username: str, password: str) -> tuple[list[int], list[dict]]:
    """One login per camera (4 cameras at a time). Returns (ids that accepted the login, rejected/skipped results)."""
    sem = asyncio.Semaphore(4)

    async def one(cid: int) -> dict[str, Any]:
        async with sem:
            try:
                return await cm.test_credentials(cid, username, password)
            except CameraRateLimited as exc:
                cam = await asyncio.to_thread(cm.get, cid)
                return {"id": cid, "name": cam["name"], "ip": cam["ip"], "ok": None, "locked": False,
                        "error": str(exc)}

    tests = await asyncio.gather(*(one(c) for c in targets))
    accepted = [t["id"] for t in tests if t["ok"] is True]
    rejected = [{"id": t["id"], "name": t["name"], "ip": t["ip"], "saved": False, "tested": t["ok"],
                 "locked": t["locked"], "error": t["error"]} for t in tests if t["ok"] is not True]
    return accepted, rejected


@router.post("/credentials", dependencies=[Depends(require("cameras.manage"))])
async def set_credentials(request: Request, body: CredentialsIn) -> dict[str, Any]:
    cm = _cm(request)
    not_saved: list[dict[str, Any]] = []
    if body.verify_first:
        username = (body.username or "").strip()
        if not username or ":" in username:
            raise HTTPException(400, "invalid username")
        targets = await _call(cm.credential_targets, body.ids, body.only_missing, body.only_failed)
        accepted, not_saved = await _verify_targets(cm, targets, username, body.password)
        updated = await _call(cm.set_credentials, body.username, body.password, accepted) if accepted else []
    else:
        updated = await _call(cm.set_credentials, body.username, body.password, body.ids, body.only_missing,
                              body.only_failed)
    await _audit(request, "camera.credentials", detail={
        "cameras": updated, "username": body.username.strip(), "only_missing": body.only_missing,
        "only_failed": body.only_failed, "verify_first": body.verify_first,
        "not_saved": [r["id"] for r in not_saved]})
    if body.onvif and updated:
        # cameras imported from the device list may not know their ONVIF address yet: discover it once
        current = await asyncio.to_thread(cm.list)
        if any(c["id"] in updated and not c.get("onvif_xaddr") for c in current):
            own = sorted({ip for _, ips in scan_networks(await get_interfaces()) for ip in ips})
            await asyncio.to_thread(cm.apply_discovery, await onvif_manager.discover(own, 4.0))
    sem = asyncio.Semaphore(4)
    events = request.app.state.engine.events

    async def one(cid: int) -> dict[str, Any]:
        async with sem:
            out: dict[str, Any] = {"id": cid, "onvif": None}
            cam = await asyncio.to_thread(cm.get, cid)
            out["ip"] = cam["ip"]
            if body.onvif and cam.get("onvif_xaddr"):
                try:
                    await cm.onvif_query(cid)
                    out["onvif"] = "ok"
                except OnvifAuthError:
                    out["onvif"] = "credentials rejected"
                except (OnvifError, CameraError) as exc:
                    out["onvif"] = str(exc)[:160]
            cam = await asyncio.to_thread(cm.get, cid)
            if body.onvif and not cam.get("main_stream_path"):
                # no ONVIF (or ONVIF without profiles): try the known RTSP URL formats
                try:
                    det = await cm.detect_stream(cid, budget=20.0)
                    out["rtsp_format"] = det["detection"]["format"]
                except CameraError as exc:
                    out["rtsp_format"] = None
                    out["rtsp_detect_error"] = str(exc)[:160]
            res = await cm.check(cid)
            for topic, payload in res.pop("events"):
                await events.publish(topic, payload)
            rtsp = res.get("rtsp") or {}
            out.update(status=res["status"], rtsp_auth_ok=rtsp.get("auth_ok"), error=res.get("error"), saved=True)
            return out

    results = await asyncio.gather(*(one(c) for c in updated))
    return {"updated": len(updated), "results": results, "not_saved": not_saved,
            "auth_ok": sum(1 for r in results if r["rtsp_auth_ok"]),
            "auth_failed": sum(1 for r in results if r["rtsp_auth_ok"] is False)
                           + sum(1 for r in not_saved if r["tested"] is False)}


class CredentialTestIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str | None = Field(None, min_length=1, max_length=128)   # None = test the stored password


@router.post("/{camera_id}/credentials/test", dependencies=[Depends(require("cameras.manage"))])
async def test_camera_credentials(request: Request, camera_id: int, body: CredentialTestIn) -> dict[str, Any]:
    """One RTSP login with the given username/password. Nothing is saved; the password is never logged."""
    try:
        res = await _cm(request).test_credentials(camera_id, body.username, body.password)
    except CameraNotFound as exc:
        raise HTTPException(404, str(exc))
    except CameraRateLimited as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)})
    except CameraError as exc:
        raise HTTPException(400, str(exc))
    await _audit(request, "camera.credentials.test", f"camera:{camera_id}",
                 {"username": body.username.strip(), "stored_password": body.password is None, "ok": res["ok"],
                  "locked": res["locked"]})
    return res


@router.post("/import", dependencies=[Depends(require("cameras.manage"))])
async def import_cameras(request: Request, body: ImportIn) -> dict[str, Any]:
    if body.ips:
        for ip in body.ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise HTTPException(422, f"invalid IP: {ip}")
    ifaces = await get_interfaces()
    own = sorted({ip for _, ips in scan_networks(ifaces) for ip in ips})
    found = await onvif_manager.discover(own, 4.0)
    created = await _call(_cm(request).import_from_devices, found, body.ips)
    await _audit(request, "camera.import", detail={"created": [c["ip"] for c in created]})
    return {"created": len(created), "cameras": created}


@router.get("/wall", dependencies=[Depends(require("cameras.live"))])
async def video_wall(request: Request, ids: str = Query(..., max_length=400),
                     known: str = Query("", max_length=1200),
                     interval: float = Query(2.0, ge=1.0, le=60.0), detect: bool = False) -> dict[str, Any]:
    """All tiles of a video wall in one request. `known` = "id:seq,..." the browser already shows: unchanged
    pictures are not sent again. Pictures come from a shared server-side cache (cameras/thumbnail_service.py)."""
    try:
        wanted = list(dict.fromkeys(int(x) for x in ids.split(",") if x.strip()))
        seen = {int(a): int(b) for a, b in (x.split(":", 1) for x in known.split(",") if ":" in x)}
    except ValueError:
        raise HTTPException(422, "ids/known must be numbers")
    if not 1 <= len(wanted) <= 32:
        raise HTTPException(422, "1-32 cameras per wall")
    if not await is_local_client(_client_ip(request)):
        interval = max(interval, REMOTE_WALL_INTERVAL)   # VPN/mobile viewers: about 3x less data than LAN
    existing = {c["id"] for c in await _call(_cm(request).list)}
    wanted = [c for c in wanted if c in existing]
    svc = request.app.state.thumbnails
    detector = request.app.state.detector
    detect = detect and detector is not None and detector.available()[0]
    svc.want(wanted, interval, detect=detect)
    # audit "who watched the wall" once per user per 15 minutes, not every refresh
    principal = getattr(request.state, "principal", None)
    uid = getattr(principal, "user_id", None)
    wall_audit = _app_cache(request, "wall_audit")
    if time.time() - wall_audit.get(uid, 0.0) > 900:
        wall_audit[uid] = time.time()
        await _audit(request, "camera.wall", detail={"cameras": len(wanted), "interval": interval})
    return {"server_time": time.time(), "interval": interval, "detect": detect, "frames": svc.frames(wanted, seen)}


@router.get("/detector", dependencies=[Depends(require("view"))])
async def detector_status(request: Request) -> dict[str, Any]:
    detector = request.app.state.detector
    if detector is None:
        return {"available": False, "error": "person detection is switched off (cameras.person_detection: 0)"}
    return await asyncio.to_thread(detector.status)




def _app_cache(request: Request, name: str) -> dict:
    """Per-application state (not module globals: several apps in one process must not share it)."""
    cache = getattr(request.app.state, name, None)
    if cache is None:
        cache = {}
        setattr(request.app.state, name, cache)
    return cache

LIVE_DETECT_MIN_GAP = 0.4      # seconds; all viewers of one stream share one detection per gap


@router.get("/rtsp-formats", dependencies=[Depends(require("view"))])
async def rtsp_formats() -> list[dict[str, Any]]:
    return [{"name": n, "main": m, "sub": s} for n, m, s in rtsp_manager.RTSP_FORMATS]


@router.get("/{camera_id}", dependencies=[Depends(require("view"))])
async def get_camera(request: Request, camera_id: int) -> dict[str, Any]:
    return await _call(_cm(request).get, camera_id)


@router.patch("/{camera_id}", dependencies=[Depends(require("cameras.manage"))])
async def update_camera(request: Request, camera_id: int, body: CameraPatch) -> dict[str, Any]:
    data = body.model_dump(exclude_none=True)
    cam = await _call(_cm(request).update, camera_id, data)
    changed = sorted(k for k in data if k != "password") + (["password"] if "password" in data else [])
    await _audit(request, "camera.update", f"camera:{camera_id}", {"fields": changed})  # values never logged
    return cam


@router.delete("/{camera_id}", dependencies=[Depends(require("cameras.manage"))])
async def delete_camera(request: Request, camera_id: int) -> dict[str, Any]:
    cam = await _call(_cm(request).delete, camera_id)
    request.app.state.thumbnails.forget(camera_id)
    for quality in ("sub", "main"):
        _app_cache(request, "live_detect").pop((camera_id, quality), None)
    await _audit(request, "camera.delete", f"camera:{camera_id}", {"name": cam["name"], "ip": cam["ip"]})
    return {"deleted": camera_id}


@router.get("/{camera_id}/history", dependencies=[Depends(require("view"))])
async def camera_history(request: Request, camera_id: int, limit: int = Query(100, ge=1, le=1000)) -> list[dict]:
    return await _call(_cm(request).history, camera_id, limit)


@router.post("/{camera_id}/check", dependencies=[Depends(require("cameras.manage"))])
async def check_camera(request: Request, camera_id: int, retry_login: bool = False) -> dict[str, Any]:
    cm = _cm(request)
    try:
        if retry_login and cm.auth_pause(camera_id):
            # the user asks to try the stored password again now; counted like a password test
            await asyncio.to_thread(cm._row, camera_id)
            cm._take_test_slot(camera_id)
            cm.resume_login(camera_id)
            await _audit(request, "camera.login_retry", f"camera:{camera_id}")
        result = await cm.check(camera_id)
    except CameraNotFound as exc:
        raise HTTPException(404, str(exc))
    except CameraRateLimited as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)})
    for topic, payload in result.pop("events"):
        await request.app.state.engine.events.publish(topic, payload)
    return result


@router.post("/{camera_id}/onvif", dependencies=[Depends(require("cameras.manage"))])
async def onvif_query(request: Request, camera_id: int) -> dict[str, Any]:
    try:
        result = await _cm(request).onvif_query(camera_id)
    except CameraNotFound as exc:
        raise HTTPException(404, str(exc))
    except CameraError as exc:
        raise HTTPException(400, str(exc))
    except OnvifAuthError as exc:
        # 401 is reserved for NEXUS's own authentication; the camera rejecting its credentials is a dependency failure
        raise HTTPException(424, f"camera rejected the credentials: {exc}")
    except OnvifError as exc:
        raise HTTPException(502, str(exc))
    await _audit(request, "camera.onvif_query", f"camera:{camera_id}")
    return result


@router.post("/{camera_id}/detect-rtsp", dependencies=[Depends(require("cameras.manage"))])
async def detect_rtsp(request: Request, camera_id: int) -> dict[str, Any]:
    """Find the RTSP main/sub paths of a camera that ONVIF does not describe (known URL formats, DESCRIBE only)."""
    try:
        result = await _cm(request).detect_stream(camera_id)
    except CameraNotFound as exc:
        raise HTTPException(404, str(exc))
    except CameraError as exc:
        raise HTTPException(422, str(exc))
    det = result["detection"]
    await _audit(request, "camera.detect_rtsp", f"camera:{camera_id}",
                 {"format": det["format"], "main": det["main_path"], "sub": det["sub_path"], "tried": det["tried"]})
    return result


# ------------------------------------------------------------------ media

@router.get("/{camera_id}/snapshot", dependencies=[Depends(require("cameras.live"))])
async def camera_snapshot(request: Request, camera_id: int,
                          quality: Literal["sub", "main"] = "sub") -> Response:
    cm = _cm(request)
    cam = await _call(cm.get, camera_id)
    quality = await _effective_quality(request, quality)
    try:
        jpeg, _source = await request.app.state.snapshot_source.grab(cam, quality)
    except CameraError as exc:
        raise HTTPException(400, str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"snapshot failed: {type(exc).__name__}")
    except StreamError as exc:
        raise HTTPException(502, str(exc))
    await _audit(request, "camera.snapshot", f"camera:{camera_id}", {"quality": quality})
    return Response(jpeg, media_type="image/jpeg", headers={"Cache-Control": "no-store"})


@router.get("/{camera_id}/detect", dependencies=[Depends(require("cameras.live"))])
async def camera_detect(request: Request, camera_id: int, quality: Literal["sub", "main"] = "sub") -> dict[str, Any]:
    """Persons in the newest frame of the camera's running live stream (for the live view overlay)."""
    detector = request.app.state.detector
    if detector is None:
        raise HTTPException(503, "person detection is switched off")
    ok, err = await asyncio.to_thread(detector.available)
    if not ok:
        raise HTTPException(503, err or "person detection unavailable")
    await _call(_cm(request).get, camera_id)
    quality = await _effective_quality(request, quality)
    key = (camera_id, quality)
    results = _app_cache(request, "live_detect")
    lock = _app_cache(request, "live_detect_locks").setdefault(key, asyncio.Lock())
    async with lock:
        cached = results.get(key)
        if cached and time.time() - cached["ts"] < LIVE_DETECT_MIN_GAP:
            return cached
        latest = request.app.state.stream_manager.latest(camera_id, quality)
        if latest is None:
            raise HTTPException(409, "no live stream is running for this camera; open Live first")
        frame, seq = latest
        if cached and cached.get("frame_seq") == seq:
            return cached
        try:
            result = await detector.analyze(frame, ("live", camera_id, quality))
        except Exception as exc:                                  # noqa: BLE001
            raise HTTPException(500, f"detection failed: {type(exc).__name__}")
        result.update({"frame_seq": seq, "quality": quality})
        results[key] = result
        return result


@router.get("/{camera_id}/live", dependencies=[Depends(require("cameras.live"))])
async def camera_live(request: Request, camera_id: int, quality: Literal["sub", "main"] = "sub") -> StreamingResponse:
    proxy = getattr(request.state, "proxy", None) or {}
    if proxy.get("via") == "cloudflare" and not request.app.state.cf_policy.allow_camera_streams:
        # Cloudflare Tunnel is for the dashboard/API; video through it needs an explicit decision (terms of service)
        raise HTTPException(403, "live video is not served through Cloudflare Tunnel; use Tailscale, ZeroTier or "
                                 "WireGuard (an administrator can allow it after checking Cloudflare's terms)")
    cm = _cm(request)
    await _call(cm.get, camera_id)
    quality = await _effective_quality(request, quality)
    url = await _call(cm.stream_url, camera_id, quality)
    sm = request.app.state.stream_manager
    try:
        frames = await sm.frames(camera_id, quality, rtsp_input(url))
    except StreamLimitError as exc:
        raise HTTPException(429, str(exc))
    except StreamError as exc:
        raise HTTPException(502, str(exc))
    # wait for the first frame so a broken stream returns a real error instead of an empty 200
    try:
        first = await frames.__anext__()
    except (StreamError, StopAsyncIteration) as exc:
        await frames.aclose()
        raise HTTPException(502, f"live stream failed: {exc or 'stream ended before the first frame'}")
    await _audit(request, "camera.live_view", f"camera:{camera_id}", {"quality": quality})

    async def body():
        try:
            yield multipart_chunk(first)
            async for jpeg in frames:
                if await request.is_disconnected():
                    break
                yield multipart_chunk(jpeg)
        except StreamError:
            return
        finally:
            await frames.aclose()

    return StreamingResponse(body(), media_type=f"multipart/x-mixed-replace; boundary={BOUNDARY}",
                             headers={"Cache-Control": "no-store", "X-Stream-Quality": quality})
