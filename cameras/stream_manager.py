"""Snapshots and live view through FFmpeg.

Live view is delivered as MJPEG (multipart/x-mixed-replace), which every
browser including Android Chrome can show without plugins. One FFmpeg process
per (camera, quality) is shared by all viewers and stopped shortly after the
last viewer leaves. Limits: concurrent camera streams, viewers per stream and
maximum session length. Output is scaled and frame-rate limited to keep CPU
and bandwidth low; remote viewers are forced to the substream by the API.

FFmpeg stderr is redacted before it is logged or returned.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import time
from dataclasses import dataclass, field
from typing import AsyncIterator

from core.logging_setup import redact

log = logging.getLogger("nexus.stream")

SOI, EOI = b"\xff\xd8", b"\xff\xd9"
MAX_FRAME = 4 * 1024 * 1024
STDERR_TAIL = 4096
BOUNDARY = "nexusframe"


class StreamError(RuntimeError):
    pass


class StreamLimitError(StreamError):
    pass


def ffmpeg_path() -> str:
    path = shutil.which("ffmpeg")
    if not path:
        raise StreamError("ffmpeg is not installed")
    return path


def rtsp_input(url: str, timeout_s: int = 5) -> list[str]:
    return ["-rtsp_transport", "tcp", "-timeout", str(timeout_s * 1_000_000), "-i", url]


def extract_frames(buf: bytearray) -> list[bytes]:
    """Pop complete JPEG frames from buf (in place)."""
    frames = []
    while True:
        start = buf.find(SOI)
        if start < 0:
            buf.clear()
            break
        end = buf.find(EOI, start + 2)
        if end < 0:
            if start:
                del buf[:start]
            if len(buf) > MAX_FRAME:
                buf.clear()
            break
        frames.append(bytes(buf[start:end + 2]))
        del buf[:end + 2]
    return frames


async def _kill_proc(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    try:
        await asyncio.wait_for(proc.wait(), 5)
    except asyncio.TimeoutError:
        pass


async def drain_tail(reader: asyncio.StreamReader, keep: int = STDERR_TAIL) -> bytes:
    """Read a pipe until EOF, keeping only its last `keep` bytes (so a chatty process never blocks on a full pipe)."""
    tail = bytearray()
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            return bytes(tail)
        tail += chunk
        if len(tail) > keep:
            del tail[:-keep]


def multipart_chunk(jpeg: bytes) -> bytes:
    return (f"--{BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: {len(jpeg)}\r\n\r\n").encode() + jpeg + b"\r\n"


async def snapshot(input_args: list[str], timeout: float = 12.0, width: int | None = None) -> bytes:
    args = [ffmpeg_path(), "-nostdin", "-hide_banner", "-loglevel", "error", *input_args, "-frames:v", "1", "-an"]
    if width:
        args += ["-vf", f"scale={int(width)}:-2"]
    args += ["-c:v", "mjpeg", "-q:v", "4", "-f", "image2", "pipe:1"]
    proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        await _kill_proc(proc)
        raise StreamError(f"snapshot timed out after {timeout:.0f}s") from None
    except BaseException:
        # cancelled from outside (wall closed, album timeout, client gone, shutdown): never leave an orphan ffmpeg
        await asyncio.shield(_kill_proc(proc))
        raise
    if proc.returncode != 0 or not out.startswith(SOI):
        raise StreamError("snapshot failed: " + redact(err.decode(errors="replace").strip()[-300:] or f"rc={proc.returncode}"))
    return out


@dataclass
class _Stream:
    key: tuple[int, str]
    args: list[str]
    proc: asyncio.subprocess.Process | None = None
    task: asyncio.Task | None = None
    frame: bytes | None = None
    seq: int = 0
    viewers: int = 0
    started: float = field(default_factory=time.time)
    last_viewer_left: float | None = None
    error: str | None = None
    done: bool = False
    cond: asyncio.Condition = field(default_factory=asyncio.Condition)
    frames_total: int = 0
    stopping: bool = False          # NEXUS asked ffmpeg to stop (viewer left / limit): its exit code is not an error


class StreamManager:
    name = "stream_manager"

    def __init__(self, max_streams: int = 4, max_viewers: int = 5, idle_timeout: float = 10.0,
                 max_session_seconds: int = 1800, fps: int = 5, width: int = 640) -> None:
        self.max_streams = max_streams
        self.max_viewers = max_viewers
        self.idle_timeout = idle_timeout
        self.max_session_seconds = max_session_seconds
        self.fps, self.width = fps, width
        self._streams: dict[tuple[int, str], _Stream] = {}
        self._lock = asyncio.Lock()
        self._reaper: asyncio.Task | None = None

    async def start(self, engine) -> None:
        self._reaper = asyncio.create_task(self._reap_loop(), name="stream-reaper")

    async def stop(self) -> None:
        if self._reaper:
            self._reaper.cancel()
            await asyncio.gather(self._reaper, return_exceptions=True)
        for s in list(self._streams.values()):
            await self._kill(s)
        self._streams.clear()

    def sessions(self) -> list[dict]:
        return [{"camera_id": k[0], "quality": k[1], "viewers": s.viewers, "started": s.started,
                 "frames": s.frames_total, "error": s.error, "running": not s.done}
                for k, s in self._streams.items()]

    async def _spawn(self, s: _Stream) -> None:
        vf = f"fps={self.fps},scale='min({self.width},iw)':-2"
        args = [ffmpeg_path(), "-nostdin", "-hide_banner", "-loglevel", "error", *s.args, "-an",
                "-vf", vf, "-c:v", "mjpeg", "-q:v", "7", "-f", "image2pipe", "pipe:1"]
        s.proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                                                      stderr=asyncio.subprocess.PIPE)
        s.task = asyncio.create_task(self._pump(s), name=f"stream:{s.key}")

    async def _pump(self, s: _Stream) -> None:
        assert s.proc and s.proc.stdout and s.proc.stderr
        buf = bytearray()
        # stderr is read the whole time: a stream that keeps logging decode errors would otherwise fill the pipe
        # and block ffmpeg (frozen live view)
        stderr_task = asyncio.create_task(drain_tail(s.proc.stderr))
        try:
            while True:
                chunk = await s.proc.stdout.read(65536)
                if not chunk:
                    break
                buf += chunk
                frames = extract_frames(buf)
                if frames:
                    async with s.cond:
                        s.frame = frames[-1]
                        s.seq += 1
                        s.frames_total += len(frames)
                        s.cond.notify_all()
            await s.proc.wait()
            err = (await stderr_task).decode(errors="replace").strip()
            if s.stopping:
                # ffmpeg exits 255 after a SIGTERM it handled itself: a normal stop, not a camera error
                log.info("stream %s stopped after %d frames", s.key, s.frames_total)
            elif s.proc.returncode not in (0, -9, -15):
                s.error = redact(err[-300:]) or f"ffmpeg exited with {s.proc.returncode}"
                log.warning("stream %s ended: %s (%d frames)", s.key, s.error, s.frames_total)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            s.error = f"{type(exc).__name__}: {exc}"
        finally:
            if not stderr_task.done():
                stderr_task.cancel()
            await asyncio.gather(stderr_task, return_exceptions=True)
            s.done = True
            async with s.cond:
                s.cond.notify_all()

    async def _kill(self, s: _Stream) -> None:
        s.stopping = True
        if s.proc and s.proc.returncode is None:
            s.proc.terminate()
            try:
                await asyncio.wait_for(s.proc.wait(), 3)
            except asyncio.TimeoutError:
                s.proc.kill()
                await s.proc.wait()
        if s.task:
            await asyncio.gather(s.task, return_exceptions=True)

    async def _reap_loop(self) -> None:
        while True:
            await asyncio.sleep(2)
            await self.reap()

    async def reap(self) -> None:
        now = time.time()
        async with self._lock:
            for key, s in list(self._streams.items()):
                idle = s.viewers == 0 and s.last_viewer_left is not None and now - s.last_viewer_left >= self.idle_timeout
                if idle or (s.done and s.viewers == 0):
                    await self._kill(s)
                    del self._streams[key]

    def latest(self, camera_id: int, quality: str) -> tuple[bytes, int] | None:
        """The newest frame of a running live stream and its sequence number (None when no stream is running)."""
        s = self._streams.get((camera_id, quality))
        if s is None or s.done or s.frame is None:
            return None
        return s.frame, s.seq

    async def frames(self, camera_id: int, quality: str, input_args: list[str]) -> AsyncIterator[bytes]:
        """Yield JPEG frames for one viewer. Raises StreamLimitError if limits are reached."""
        key = (camera_id, quality)
        async with self._lock:
            s = self._streams.get(key)
            if s and s.done and s.viewers == 0:
                await self._kill(s)
                del self._streams[key]
                s = None
            if s is None:
                if len([x for x in self._streams.values() if not x.done]) >= self.max_streams:
                    raise StreamLimitError(f"maximum of {self.max_streams} concurrent camera streams reached")
                s = _Stream(key, input_args)
                await self._spawn(s)
                self._streams[key] = s
            if s.viewers >= self.max_viewers:
                raise StreamLimitError(f"maximum of {self.max_viewers} viewers for this stream reached")
            s.viewers += 1
        return self._viewer(s)

    async def _viewer(self, s: _Stream) -> AsyncIterator[bytes]:
        deadline = time.time() + self.max_session_seconds
        last = 0
        try:
            while time.time() < deadline:
                async with s.cond:
                    if s.seq == last and not s.done:
                        try:
                            await asyncio.wait_for(s.cond.wait(), 15)
                        except asyncio.TimeoutError:
                            raise StreamError("no video frames received for 15 s")
                    if s.seq == last and s.done:
                        if s.error:
                            raise StreamError(s.error)
                        return
                    frame, last = s.frame, s.seq
                if frame:
                    yield frame
        finally:
            s.viewers -= 1
            if s.viewers == 0:
                s.last_viewer_left = time.time()
