"""Person alarm: watch chosen cameras during a schedule and raise a notification with an annotated photo when a person
is seen (engine module "person_alarm").

* Pictures: the video wall's cached frame when it is fresh, otherwise a snapshot (HTTP or RTSP) — no extra stream.
* Detection: the shared PersonDetector (YOLOX-tiny); its own motion reference per camera (key ("alarm", id)).
* False alarms: a hit needs score >= min_score and either movement or a strong score; it is confirmed on a second,
  freshly grabbed picture ~1.5 s later before anything is raised.
* Spam: per-camera cool-down; the notification queue adds retries and the per-channel rate limit.
* Photos are stored in <data>/alarms (newest MAX_PHOTOS, at most PHOTO_DAYS days) and sent by the Telegram channel.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from notifications.rules import Alert

log = logging.getLogger("nexus.person_alarm")

ALBUM_SIZE = 10             # Telegram albums hold at most 10 photos: more cameras -> several albums in a row
ALBUM_MAX_CAMERAS = 100     # safety cap for one album run
ALBUM_PARALLEL = 4          # cameras pictured at the same time
ALBUM_CAMERA_TIMEOUT = 25.0

SETTINGS_KEY = "person_alarm.settings"
DAYS = ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"]          # time.tm_wday order (Monday = 0)
DEFAULTS: dict[str, Any] = {
    "enabled": False, "mode": "schedule", "start": "22:00", "end": "05:00", "days": list(range(7)),
    "cameras": [], "min_score": 0.6, "interval_s": 10, "cooldown_s": 300, "confirm": True,
}
LIMITS = {"min_score": (0.35, 0.95), "interval_s": (3, 300), "cooldown_s": (30, 86400)}
STRONG = 0.75                  # a still person is accepted from this score; weaker hits must be moving
CONFIRM_DELAY = 1.5
MAX_PHOTOS = 500
PHOTO_DAYS = 30
PHOTO_RE = re.compile(r"^\d{8}-\d{6}-c\d+-[0-9a-f]{6}\.jpg$")
GREEN, MAGENTA = (20, 255, 57), (214, 43, 255)                     # BGR of #39ff14 / #ff2bd6 (live overlay colours)


class AlarmError(ValueError):
    pass


def _hhmm(value: Any, key: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", value):
        raise AlarmError(f"{key} must be HH:MM (00:00-23:59)")
    return value


def validate_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise AlarmError("settings must be an object")
    out = dict(current or DEFAULTS)
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise AlarmError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    for key in ("enabled", "confirm"):
        if key in raw:
            if not isinstance(raw[key], bool):
                raise AlarmError(f"{key} must be true/false")
            out[key] = raw[key]
    if "mode" in raw:
        if raw["mode"] not in ("schedule", "always"):
            raise AlarmError("mode must be 'schedule' or 'always'")
        out["mode"] = raw["mode"]
    for key in ("start", "end"):
        if key in raw:
            out[key] = _hhmm(raw[key], key)
    if "days" in raw:
        d = raw["days"]
        if not isinstance(d, list) or any(not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 6 for x in d):
            raise AlarmError("days must be a list of 0 (Monday) .. 6 (Sunday)")
        out["days"] = sorted(set(d))
    if "cameras" in raw:
        c = raw["cameras"]
        if not isinstance(c, list) or any(not isinstance(x, int) or isinstance(x, bool) or x <= 0 for x in c) or len(c) > 64:
            raise AlarmError("cameras must be a list of camera ids (empty = all cameras)")
        out["cameras"] = sorted(set(c))
    for key, (lo, hi) in LIMITS.items():
        if key in raw:
            v = raw[key]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
                raise AlarmError(f"{key} must be between {lo} and {hi}")
            out[key] = float(v) if key == "min_score" else int(v)
    if out["mode"] == "schedule" and out["start"] == out["end"]:
        raise AlarmError("start and end must differ (use mode 'always' for all day)")
    if out["mode"] == "schedule" and not out["days"]:
        raise AlarmError("choose at least one day")
    return out


def _minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def in_window(s: dict[str, Any], t: float) -> bool:
    """Is the alarm armed at local time t? A window past midnight (22:00-05:00) belongs to the day it starts."""
    if not s["enabled"]:
        return False
    if s["mode"] == "always":
        return True
    lt = time.localtime(t)
    now, a, b = lt.tm_hour * 60 + lt.tm_min, _minutes(s["start"]), _minutes(s["end"])
    if a < b:
        return a <= now < b and lt.tm_wday in s["days"]
    if now >= a:
        return lt.tm_wday in s["days"]
    return now < b and (lt.tm_wday - 1) % 7 in s["days"]


def qualifying(persons: list[dict[str, Any]], min_score: float) -> list[dict[str, Any]]:
    return [p for p in persons if p["score"] >= min_score and (p.get("moving") is not False or p["score"] >= STRONG)]


def annotate(jpeg: bytes, persons: list[dict[str, Any]], infrared: bool, banner: str) -> bytes:
    """Boxes like the live overlay (green / magenta for infrared) plus a banner with camera and time."""
    import cv2
    import numpy as np

    img = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("picture is not a decodable JPEG")
    h, w = img.shape[:2]
    colour = MAGENTA if infrared else GREEN
    thick = max(2, round(w / 400))
    scale = max(0.5, w / 1400)
    for p in persons:
        x0, y0 = int(p["x"] * w), int(p["y"] * h)
        x1, y1 = int((p["x"] + p["w"]) * w), int((p["y"] + p["h"]) * h)
        cv2.rectangle(img, (x0, y0), (x1, y1), colour, thick)
        label = f"orang {round(p['score'] * 100)}%"
        (tw, th), base = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, scale, max(1, thick - 1))
        ty = y0 - 4 if y0 - th - base - 4 > 0 else y0 + th + base + 4
        cv2.rectangle(img, (x0, ty - th - base), (x0 + tw + 6, ty + base // 2), colour, -1)
        cv2.putText(img, label, (x0 + 3, ty - 2), cv2.FONT_HERSHEY_SIMPLEX, scale, (0, 0, 0), max(1, thick - 1), cv2.LINE_AA)
    (tw, th), base = cv2.getTextSize(banner, cv2.FONT_HERSHEY_SIMPLEX, scale, max(1, thick - 1))
    overlay = img.copy()
    cv2.rectangle(overlay, (0, 0), (min(w, tw + 16), th + base + 12), (0, 0, 0), -1)
    img = cv2.addWeighted(overlay, 0.6, img, 0.4, 0)
    cv2.putText(img, banner, (8, th + 6), cv2.FONT_HERSHEY_SIMPLEX, scale, (255, 255, 255), max(1, thick - 1), cv2.LINE_AA)
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 85])
    if not ok:
        raise ValueError("could not encode the photo")
    return buf.tobytes()


class PersonAlarm:
    name = "person_alarm"

    def __init__(self, settings_repo, cameras: Callable[[], list[dict[str, Any]]],
                 grab: Callable[[dict[str, Any]], Awaitable[bytes]],
                 analyze: Callable[[bytes, Any], Awaitable[dict[str, Any]]] | None,
                 notify: Callable[[Alert], Awaitable[Any]], photo_dir: Path,
                 cached: Callable[[int, float], bytes | None] | None = None,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep) -> None:
        self.repo = settings_repo
        self.cameras = cameras
        self.grab = grab
        self.analyze = analyze
        self.notify = notify
        self.photo_dir = Path(photo_dir)
        self.cached = cached
        self.clock = clock
        self.sleep = sleep
        self._task: asyncio.Task | None = None
        self._last_alarm: dict[int, float] = {}
        self.errors: dict[int, dict[str, Any]] = {}
        self.stats = {"checks": 0, "hits": 0, "unconfirmed": 0, "cooldown": 0, "alarms": 0, "errors": 0,
                      "last_cycle": None, "watching": []}

    # ------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        stored = self.repo.get(SETTINGS_KEY) or {}
        try:
            return validate_settings(stored, DEFAULTS)
        except AlarmError:
            log.warning("stored person alarm settings are invalid; using defaults")
            return dict(DEFAULTS)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        new = validate_settings(raw, self.settings())
        self.repo.set(SETTINGS_KEY, new)
        return new

    def status(self) -> dict[str, Any]:
        s = self.settings()
        return {"settings": s, "armed": in_window(s, self.clock()), "detector": self.analyze is not None,
                "running": bool(self._task and not self._task.done()), "stats": dict(self.stats),
                "errors": {str(k): v for k, v in self.errors.items()}}

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.photo_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        if self.analyze is not None:
            self._task = asyncio.create_task(self._run(), name="person_alarm")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def _watch_list(self, s: dict[str, Any]) -> list[dict[str, Any]]:
        cams = [c for c in self.cameras() if c.get("enabled", 1) and c.get("status") in ("online", "degraded", "unknown")]
        if s["cameras"]:
            cams = [c for c in cams if c["id"] in s["cameras"]]
        return cams

    async def _run(self) -> None:
        last_purge = 0.0
        while True:
            try:
                s = await asyncio.to_thread(self.settings)
                if self.clock() - last_purge > 3600:
                    last_purge = self.clock()
                    await asyncio.to_thread(self.purge_photos)
                if not in_window(s, self.clock()):
                    self.stats["watching"] = []
                    await self.sleep(15)
                    continue
                cams = await asyncio.to_thread(self._watch_list, s)
                self.stats["watching"] = [c["id"] for c in cams]
                if not cams:
                    await self.sleep(15)
                    continue
                pause = max(0.5, s["interval_s"] / len(cams))
                for cam in cams:
                    await self.check(cam, s)
                    await self.sleep(pause)
                self.stats["last_cycle"] = self.clock()
            except asyncio.CancelledError:
                raise
            except Exception:                                    # never let one bad picture stop the alarm
                log.exception("person alarm cycle failed")
                await self.sleep(15)

    # ------------------------------------------------------------ one camera
    async def _picture(self, cam: dict[str, Any], s: dict[str, Any], fresh: bool) -> bytes:
        if not fresh and self.cached:
            jpeg = self.cached(cam["id"], min(s["interval_s"], 10))
            if jpeg:
                return jpeg
        return await self.grab(cam)

    async def check(self, cam: dict[str, Any], s: dict[str, Any]) -> dict[str, Any] | None:
        """Look at one camera; raise an alarm when a confirmed person is seen. Returns the alarm row, if any."""
        cid = cam["id"]
        key = ("alarm", cid)
        self.stats["checks"] += 1
        try:
            jpeg = await self._picture(cam, s, fresh=False)
            res = await self.analyze(jpeg, key)
            hits = qualifying(res["persons"], s["min_score"])
            if not hits:
                self.errors.pop(cid, None)
                return None
            self.stats["hits"] += 1
            if s["confirm"]:
                await self.sleep(CONFIRM_DELAY)
                jpeg = await self._picture(cam, s, fresh=True)
                res = await self.analyze(jpeg, key)
                hits = qualifying(res["persons"], s["min_score"])
                if not hits:
                    self.stats["unconfirmed"] += 1
                    return None
            self.errors.pop(cid, None)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stats["errors"] += 1
            self.errors[cid] = {"ts": self.clock(), "error": f"{type(exc).__name__}: {exc}"[:200]}
            return None
        now = self.clock()
        if now - self._last_alarm.get(cid, 0) < s["cooldown_s"]:
            self.stats["cooldown"] += 1
            return None
        self._last_alarm[cid] = now
        return await self._raise(cam, jpeg, hits, bool(res.get("infrared")), now)

    async def _raise(self, cam: dict[str, Any], jpeg: bytes, hits: list[dict[str, Any]], infrared: bool,
                     now: float) -> Any:
        when = time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(now))
        where = f"{cam['name']}" + (f" ({cam['location']})" if cam.get("location") else "")
        photo = None
        try:
            img = await asyncio.to_thread(annotate, jpeg, hits, infrared, f"{cam['name']}  {when}")
            photo = await asyncio.to_thread(self.save_photo, img, cam["id"], now)
        except Exception as exc:                                 # the text alarm still goes out
            log.warning("person alarm photo failed: %s", exc)
        best = max(p["score"] for p in hits)
        self.stats["alarms"] += 1
        alert = Alert(category="camera.person", severity="warning", title=f"Orang terdeteksi: {cam['name']}",
                      message=f"{len(hits)} orang di {where} pukul {when} · keyakinan {round(best * 100)}%"
                              + (" · mode inframerah (malam)" if infrared else ""),
                      source="person_alarm", dedup_key=f"person:{cam['id']}",
                      detail={"camera_id": cam["id"], "camera": cam["name"], "photo": photo, "persons": len(hits),
                              "score": best, "infrared": infrared})
        log.info("person alarm: %s (%d person(s), %.2f)", cam["name"], len(hits), best)
        return await self.notify(alert)

    # ------------------------------------------------------------ photos
    def save_photo(self, img: bytes, camera_id: int, now: float) -> str:
        name = f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}-c{camera_id}-{os.urandom(3).hex()}.jpg"
        path = self.photo_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "wb") as f:
            f.write(img)
        return name

    def photo_path(self, name: str | None) -> Path | None:
        if not name or not PHOTO_RE.match(name):
            return None
        p = self.photo_dir / name
        return p if p.is_file() else None

    def purge_photos(self) -> int:
        if not self.photo_dir.is_dir():
            return 0
        files = sorted((p for p in self.photo_dir.iterdir() if PHOTO_RE.match(p.name)), key=lambda p: p.name, reverse=True)
        cutoff = self.clock() - PHOTO_DAYS * 86400
        removed = 0
        for i, p in enumerate(files):
            if i >= MAX_PHOTOS or p.stat().st_mtime < cutoff:
                p.unlink(missing_ok=True)
                removed += 1
        return removed

    async def album(self, title: str, stamp: str = "UJI", max_cameras: int = ALBUM_MAX_CAMERAS) -> dict[str, Any]:
        """Picture + person detection on every watched camera (sorted by name), grouped into Telegram albums of
        at most ALBUM_SIZE photos. Nothing is stored and no alarm is raised.
        Returns {"results": [...per camera, jpeg on success...], "albums": [[(jpeg, caption), ...], ...],
        "photos": n, "skipped_over_max": n}. Raises AlarmError when detection is off or no camera is watched."""
        if self.analyze is None:
            raise AlarmError("person detection is not available on this server")
        s = await asyncio.to_thread(self.settings)
        cams = sorted(await asyncio.to_thread(self._watch_list, s), key=lambda c: str(c["name"]).lower())
        if not cams:
            raise AlarmError("no camera to test: no watched camera is online")
        skipped = max(0, len(cams) - max_cameras)
        cams = cams[:max_cameras]
        gate = asyncio.Semaphore(ALBUM_PARALLEL)

        async def one(cam: dict[str, Any]) -> dict[str, Any]:
            async with gate:
                try:
                    img, res = await asyncio.wait_for(self.test(cam, s, stamp), ALBUM_CAMERA_TIMEOUT)
                except Exception as exc:             # one dead camera must not spoil the album
                    msg = "timeout" if isinstance(exc, asyncio.TimeoutError) else f"{type(exc).__name__}: {exc}"
                    return {"camera_id": cam["id"], "camera": cam["name"], "ok": False, "error": msg[:200]}
                return {"camera_id": cam["id"], "camera": cam["name"], "ok": True, "persons": len(res["persons"]),
                        "infrared": bool(res["infrared"]), "jpeg": img}

        results = await asyncio.gather(*(one(c) for c in cams))
        good = [r for r in results if r["ok"]]
        when = time.strftime("%d/%m/%Y %H:%M", time.localtime(self.clock()))
        chunks = [good[i:i + ALBUM_SIZE] for i in range(0, len(good), ALBUM_SIZE)]
        albums = []
        for n, chunk in enumerate(chunks, 1):
            photos = []
            for i, r in enumerate(chunk):
                cap = f"{r['camera']}: {r['persons']} orang terdeteksi" + (" (inframerah)" if r["infrared"] else "")
                if i == 0:
                    head = f"{title} — {when}" + (f" · album {n}/{len(chunks)}" if len(chunks) > 1 else "")
                    if n == 1:
                        head += (f"\n{len(good)} kamera" + (f", {len(results) - len(good)} gagal diambil gambarnya"
                                                            if len(good) < len(results) else "") + ".")
                    cap = head + "\n\n" + cap
                photos.append((r["jpeg"], cap))
            albums.append(photos)
        return {"results": results, "albums": albums, "photos": len(good), "skipped_over_max": skipped}

    async def test(self, cam: dict[str, Any], s: dict[str, Any], stamp: str = "UJI") -> tuple[bytes, dict[str, Any]]:
        """Picture + detection right now, annotated (no confirmation, no cool-down, nothing stored)."""
        if self.analyze is None:
            raise AlarmError("person detection is not available on this server")
        jpeg = await self.grab(cam)
        res = await self.analyze(jpeg, ("alarm-test", cam["id"]))
        hits = qualifying(res["persons"], s["min_score"])
        when = time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(self.clock()))
        img = await asyncio.to_thread(annotate, jpeg, hits, bool(res.get("infrared")), f"{stamp}  {cam['name']}  {when}")
        return img, {"persons": hits, "all": res["persons"], "infrared": res.get("infrared"), "ms": res.get("ms")}
