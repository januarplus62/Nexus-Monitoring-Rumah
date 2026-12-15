"""Internet speed test of THIS server, against Cloudflare's public speed test endpoints (speed.cloudflare.com).

No extra package: plain HTTPS through the shared httpx client.
  latency   PING_COUNT tiny downloads (__down?bytes=0); the median is reported, jitter = mean change between samples
  download  STREAMS parallel downloads of DOWN_CHUNK bytes, for about `duration` seconds
  upload    STREAMS parallel uploads of UP_CHUNK bytes (__up), for about `duration` seconds
Data use is capped (MAX_DOWN / MAX_UP), so a fast line does not burn gigabytes. Only bytes that arrived count:
download speed = bytes received * 8 / elapsed time.

What it measures: the internet line of the NEXUS server (not of the phone asking). While it runs the line is busy
for ~20 s, so camera streams over the internet may stutter briefly.
"""
from __future__ import annotations

import asyncio
import statistics
import time
from typing import Any, Callable

import httpx

from core.http import client as http_client

BASE = "https://speed.cloudflare.com"
USER_AGENT = "NEXUS-Speedtest/1"
PING_COUNT = 6
STREAMS = 4
DOWN_CHUNK = 25 * 1000 * 1000
UP_CHUNK = 2 * 1000 * 1000
MAX_DOWN = 250 * 1000 * 1000
MAX_UP = 60 * 1000 * 1000
DURATION = 8.0


class SpeedtestError(Exception):
    pass


def _mbps(nbytes: int, seconds: float) -> float:
    return round(nbytes * 8 / max(seconds, 1e-6) / 1e6, 1)


async def run_speedtest(transport: httpx.AsyncBaseTransport | None = None, duration: float = DURATION,
                        clock: Callable[[], float] = time.perf_counter) -> dict[str, Any]:
    started = clock()
    headers = {"User-Agent": USER_AGENT}
    async with http_client(timeout=httpx.Timeout(20.0), transport=transport, headers=headers,
                           follow_redirects=False) as c:
        # -------- latency
        samples, colo = [], None
        for _ in range(PING_COUNT):
            t0 = clock()
            try:
                r = await c.get(f"{BASE}/__down", params={"bytes": 0})
            except httpx.HTTPError as exc:
                raise SpeedtestError(f"speed.cloudflare.com tidak terjangkau: {type(exc).__name__}") from None
            if r.status_code != 200:
                raise SpeedtestError(f"speed.cloudflare.com menjawab HTTP {r.status_code}")
            samples.append((clock() - t0) * 1000)
            ray = r.headers.get("cf-ray", "")
            colo = colo or (ray.rsplit("-", 1)[-1] if "-" in ray else None)
        ping = statistics.median(samples)
        jitter = statistics.mean(abs(a - b) for a, b in zip(samples, samples[1:])) if len(samples) > 1 else 0.0

        # -------- download
        down = {"bytes": 0}
        d0 = clock()

        async def download_worker() -> None:
            while clock() - d0 < duration and down["bytes"] < MAX_DOWN:
                async with c.stream("GET", f"{BASE}/__down", params={"bytes": DOWN_CHUNK}) as r:
                    if r.status_code != 200:
                        raise SpeedtestError(f"download: HTTP {r.status_code}")
                    async for chunk in r.aiter_bytes():
                        down["bytes"] += len(chunk)
                        if clock() - d0 >= duration or down["bytes"] >= MAX_DOWN:
                            break

        await _workers(download_worker, "download")
        d_secs = clock() - d0

        # -------- upload
        payload = bytes(UP_CHUNK)          # zeros: what is measured is the line, not compression (TLS does not compress)
        up = {"bytes": 0}
        u0 = clock()

        async def upload_worker() -> None:
            while clock() - u0 < duration and up["bytes"] < MAX_UP:
                r = await c.post(f"{BASE}/__up", content=payload,
                                 headers={"Content-Type": "application/octet-stream"})
                if r.status_code != 200:
                    raise SpeedtestError(f"upload: HTTP {r.status_code}")
                up["bytes"] += len(payload)

        await _workers(upload_worker, "upload")
        u_secs = clock() - u0

    return {"ping_ms": round(ping, 1), "jitter_ms": round(jitter, 1),
            "download_mbps": _mbps(down["bytes"], d_secs), "upload_mbps": _mbps(up["bytes"], u_secs),
            "download_bytes": down["bytes"], "upload_bytes": up["bytes"], "server": f"Cloudflare {colo}" if colo
            else "Cloudflare", "seconds": round(clock() - started, 1), "ts": time.time()}


async def _workers(fn: Callable[[], Any], phase: str) -> None:
    results = await asyncio.gather(*(fn() for _ in range(STREAMS)), return_exceptions=True)
    errors = [r for r in results if isinstance(r, BaseException)]
    if len(errors) == len(results):                   # every stream failed: no measurement
        e = errors[0]
        if isinstance(e, SpeedtestError):
            raise e
        raise SpeedtestError(f"{phase} gagal: {type(e).__name__}: {str(e)[:120]}")
