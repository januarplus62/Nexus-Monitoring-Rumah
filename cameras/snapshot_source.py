"""One place that turns a camera into a current JPEG.

Order: the camera's own HTTP snapshot URI (cheap: no FFmpeg) and, when the camera has none or it does not deliver a
*current* picture, one frame from the RTSP stream through FFmpeg.

Some recorders publish a snapshot URI that serves a stored file: the Tiandy DVR here answers
``/jpeg/trade_ftp/chN_snapex.jpg`` with the same bytes and a fixed Last-Modified minutes in the past. Such a URI is
remembered as stale and the RTSP stream is used instead, so neither the Snapshot button nor the video wall shows an
old picture as if it were live.
"""
from __future__ import annotations

import time
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from cameras.stream_manager import StreamError, rtsp_input, snapshot
from core.http import client as http_client

MAX_SNAPSHOT = 5 * 1024 * 1024
STALE_AFTER = 60.0          # a snapshot whose Last-Modified is older than this is not a live picture


class StaleSnapshot(StreamError):
    pass


async def http_snapshot(uri: str, ip: str, username: str | None, password: str | None,
                        now: float | None = None) -> bytes:
    u = urlparse(uri)
    # always talk to the camera's known IP, whatever host the camera reported
    host = f"[{ip}]" if ":" in ip else ip                     # IPv6 literals need brackets in a URL
    url = u._replace(netloc=f"{host}:{u.port}" if u.port else host).geturl()
    auth = httpx.DigestAuth(username, password or "") if username else None
    async with http_client(timeout=8, follow_redirects=False) as c:
        async with c.stream("GET", url, auth=auth) as r:
            if r.status_code == 401:
                raise StreamError("snapshot authentication failed")
            if r.status_code != 200:
                raise StreamError(f"snapshot HTTP {r.status_code}")
            modified = r.headers.get("last-modified")
            if modified:
                try:
                    age = (now or time.time()) - parsedate_to_datetime(modified).timestamp()
                except (TypeError, ValueError):
                    age = 0.0
                if age > STALE_AFTER:
                    raise StaleSnapshot(f"snapshot URI serves a stored picture ({int(age)} s old)")
            data = b""
            async for chunk in r.aiter_bytes():
                data += chunk
                if len(data) > MAX_SNAPSHOT:
                    raise StreamError("snapshot too large")
    if not data.startswith(b"\xff\xd8"):
        raise StreamError("snapshot is not a JPEG image")
    return data


class SnapshotSource:
    def __init__(self, camera_manager, rtsp_width: int = 640) -> None:
        self.cm = camera_manager
        self.rtsp_width = rtsp_width
        self._stale: set[tuple[int, str]] = set()      # (camera id, snapshot URI) that served an old picture

    def is_stale(self, camera_id: int, uri: str | None) -> bool:
        return bool(uri) and (camera_id, uri) in self._stale

    async def grab(self, cam: dict[str, Any], quality: str = "sub") -> tuple[bytes, str]:
        """Returns (jpeg, source) where source is "http" or "rtsp". Raises StreamError / CameraError / httpx errors."""
        import asyncio
        self.cm.ensure_login_allowed(cam["id"])         # never retry a rejected password from the wall/detector
        uri = cam.get("snapshot_uri")
        if uri and not self.is_stale(cam["id"], uri):
            username, password = await asyncio.to_thread(self.cm.credentials, cam["id"])
            try:
                return await http_snapshot(uri, cam["ip"], username, password), "http"
            except StaleSnapshot:
                self._stale.add((cam["id"], uri))
        url = await asyncio.to_thread(self.cm.stream_url, cam["id"], quality)
        jpeg = await snapshot(rtsp_input(url), width=None if quality == "main" else self.rtsp_width)
        return jpeg, "rtsp"
