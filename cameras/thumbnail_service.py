"""Video wall thumbnails.

The server refreshes one JPEG per camera *only while some video wall shows it*, and every wall reads the shared
cache: two walls do not double the load on the cameras, and the browser fetches all tiles in one request instead of
one request per tile (the API rate limit and the audit log stay usable).

Each camera has its own refresh loop. A camera whose picture comes through FFmpeg (no usable HTTP snapshot) is
refreshed more slowly: the next refresh waits at least three times as long as the last grab took.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

log = logging.getLogger("nexus.wall")


@dataclass
class Thumb:
    seq: int = 0
    ts: float | None = None            # when the current picture was taken
    jpeg: bytes | None = None
    source: str | None = None          # "http" | "rtsp"
    error: str | None = None
    error_ts: float | None = None
    took_s: float | None = None
    detect: dict[str, Any] | None = None   # person detection of *this* picture (same seq), when a wall asked for it


class ThumbnailService:
    name = "thumbnail_service"

    def __init__(self, grab: Callable[[int], Awaitable[tuple[bytes, str]]], interval: float = 2.0,
                 idle_after: float = 20.0, concurrency: int = 4, max_cameras: int = 32,
                 clock: Callable[[], float] = time.time,
                 analyze: Callable[[bytes, Any], Awaitable[dict[str, Any]]] | None = None,
                 detect_per_second: float = 3.0) -> None:
        self.grab = grab
        self.analyze = analyze
        self.detect_per_second = detect_per_second
        self._detect_wanted: dict[int, float] = {}
        self.interval = interval
        self.idle_after = idle_after
        self.max_cameras = max_cameras
        self.clock = clock
        self._sem = asyncio.Semaphore(concurrency)
        self._wanted: dict[int, float] = {}
        self._intervals: dict[int, dict[float, float]] = {}   # camera -> {interval: last requested}
        self._thumbs: dict[int, Thumb] = {}
        self._tasks: dict[int, asyncio.Task] = {}
        self._wake: dict[int, asyncio.Event] = {}
        self.stats = {"grabs": 0, "errors": 0}

    async def start(self, engine) -> None:
        return None

    async def stop(self) -> None:
        tasks = list(self._tasks.values())
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()

    # ------------------------------------------------------------ demand
    def want(self, ids: list[int], interval: float | None = None, detect: bool = False) -> list[int]:
        """Mark cameras as shown on a wall (keeps their refresh loop alive for idle_after seconds)."""
        now = self.clock()
        accepted = []
        for cid in ids:
            if cid not in self._tasks and len(self._tasks) >= self.max_cameras:
                continue
            self._wanted[cid] = now
            if detect:
                self._detect_wanted[cid] = now
            if interval:
                self._intervals.setdefault(cid, {})[float(interval)] = now
            if cid not in self._tasks or self._tasks[cid].done():
                self._wake[cid] = asyncio.Event()
                self._tasks[cid] = asyncio.create_task(self._run(cid), name=f"wall:{cid}")
            accepted.append(cid)
        return accepted

    def forget(self, camera_id: int) -> None:
        """Camera deleted: stop its loop and drop its picture."""
        t = self._tasks.pop(camera_id, None)
        if t:
            t.cancel()
        self._thumbs.pop(camera_id, None)
        self._wanted.pop(camera_id, None)
        self._detect_wanted.pop(camera_id, None)

    async def _run(self, cid: int) -> None:
        th = self._thumbs.setdefault(cid, Thumb())
        try:
            while self.clock() - self._wanted.get(cid, 0) < self.idle_after:
                start = time.monotonic()
                async with self._sem:
                    try:
                        jpeg, source = await asyncio.wait_for(self.grab(cid), 20)
                        taken = self.clock()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:                     # noqa: BLE001 - shown on the tile, loop keeps going
                        jpeg = None
                        th.error = f"{type(exc).__name__}: {exc}"[:200] if str(exc) else type(exc).__name__
                        th.error_ts = self.clock()
                        self.stats["errors"] += 1
                if jpeg is not None:
                    # detection runs before the picture is published, so boxes and picture always belong together
                    detect = await self._detect(cid, jpeg) if self._wants_detect(cid) else None
                    th.seq += 1
                    th.jpeg, th.source, th.ts, th.detect = jpeg, source, taken, detect
                    th.error = th.error_ts = None
                    self.stats["grabs"] += 1
                took = time.monotonic() - start
                th.took_s = round(took, 2)
                base = self._pace(cid)
                delay = max(base, 3 * took) if th.source == "rtsp" or th.error else max(base - took, 0.2)
                if th.error:
                    delay = max(delay, 5.0)                      # do not hammer a camera that is down
                elif self._wants_detect(cid):
                    # CPU budget: all detecting cameras together get at most detect_per_second analyses, so each
                    # one is refreshed every (cameras / budget) seconds; picture and boxes stay paired
                    delay = max(delay, self._detecting() / self.detect_per_second - took)
                await asyncio.sleep(delay)
        finally:
            if self._tasks.get(cid) is asyncio.current_task():
                self._tasks.pop(cid, None)

    def _detecting(self) -> int:
        now = self.clock()
        return sum(1 for cid in self._tasks if now - self._detect_wanted.get(cid, 0) < self.idle_after) or 1

    def _wants_detect(self, cid: int) -> bool:
        return self.analyze is not None and self.clock() - self._detect_wanted.get(cid, 0) < self.idle_after

    async def _detect(self, cid: int, jpeg: bytes) -> dict[str, Any]:
        try:
            return await asyncio.wait_for(self.analyze(jpeg, ("wall", cid)), 10)
        except asyncio.CancelledError:
            raise
        except Exception as exc:                                 # noqa: BLE001 - picture is still shown
            self.stats["detect_errors"] = self.stats.get("detect_errors", 0) + 1
            return {"error": f"{type(exc).__name__}: {exc}"[:200]}

    def _pace(self, cid: int) -> float:
        """The fastest interval any wall showing this camera asked for recently (default: self.interval)."""
        now = self.clock()
        recent = [iv for iv, ts in self._intervals.get(cid, {}).items() if now - ts < self.idle_after]
        return min(recent) if recent else self.interval

    # ------------------------------------------------------------ read
    def frames(self, ids: list[int], known: dict[int, int]) -> dict[int, dict[str, Any]]:
        """Current state per camera; the JPEG (base64) only when it changed since the caller's `known` seq."""
        out: dict[int, dict[str, Any]] = {}
        for cid in ids:
            th = self._thumbs.get(cid)
            if th is None:
                out[cid] = {"seq": 0, "ts": None, "jpeg": None, "error": None, "pending": True}
                continue
            changed = th.jpeg is not None and known.get(cid) != th.seq
            out[cid] = {"seq": th.seq, "ts": th.ts, "source": th.source, "error": th.error,
                        "error_ts": th.error_ts, "pending": th.seq == 0 and th.error is None,
                        "jpeg": base64.b64encode(th.jpeg).decode() if changed else None,
                        "detect": th.detect}
        return out

    def cached(self, camera_id: int, max_age: float) -> bytes | None:
        """The wall's latest picture of a camera when it is at most max_age seconds old (shared with the alarm)."""
        th = self._thumbs.get(camera_id)
        if th is None or th.jpeg is None or th.ts is None or self.clock() - th.ts > max_age:
            return None
        return th.jpeg

    def status(self) -> dict[str, Any]:
        return {"active": sorted(self._tasks), "cached": len(self._thumbs), **self.stats}
