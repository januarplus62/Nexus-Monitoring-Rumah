"""Cloudflare Tunnel connector managed by NEXUS (Tahap 10).

NEXUS can run `cloudflared` itself, as the NEXUS user (no root, no system
service): a remotely-managed tunnel started from a tunnel token.

* The token lives only in the encrypted SecretStore. It reaches cloudflared via
  the TUNNEL_TOKEN environment variable of the child (not argv, so it is not
  visible in `ps`) and is never logged or returned by the API.
* Auto restart with exponential backoff; stopped with NEXUS.
* Diagnostics through the Cloudflare management service are disabled
  (--management-diagnostics=false); metrics listen on loopback only.
* cloudflared's JSON log is kept in a small ring buffer (no token is ever in it).
  The ingress rules pushed from the Cloudflare dashboard are parsed from it to
  verify that only the NEXUS origin listener is published (never RTSP, SSH or
  the database).
Starting the connector is an explicit administrator action (config `managed`).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import collections
import json
import logging
import os
import re
import signal
import time
import uuid
from typing import Any, Callable

log = logging.getLogger("nexus.remote.cloudflare")

TOKEN_SECRET = "cloudflare.tunnel_token"
METRICS_ADDR = "127.0.0.1:20241"
BACKOFF_MIN, BACKOFF_MAX, STABLE_AFTER = 5.0, 300.0, 600.0


class TunnelTokenError(ValueError):
    pass


def parse_token(token: str) -> dict[str, str]:
    """A tunnel token is base64(JSON {"a": account tag, "t": tunnel id, "s": secret}). Returns the public
    parts only (account tag, tunnel id)."""
    token = (token or "").strip()
    if not 40 <= len(token) <= 4096 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", token):
        raise TunnelTokenError("not a Cloudflare tunnel token")
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_" if "-" in token or "_" in token else None)
        data = json.loads(raw)
    except (binascii.Error, ValueError) as exc:
        raise TunnelTokenError("not a Cloudflare tunnel token (expected base64 JSON)") from exc
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and data[k] for k in ("a", "t", "s")):
        raise TunnelTokenError("tunnel token is missing the account, tunnel id or secret")
    try:
        tunnel = str(uuid.UUID(data["t"]))
    except ValueError as exc:
        raise TunnelTokenError("tunnel token has an invalid tunnel id") from exc
    if not re.fullmatch(r"[0-9a-f]{32}", data["a"]):
        raise TunnelTokenError("tunnel token has an invalid account tag")
    return {"account_tag": data["a"], "tunnel_id": tunnel}


def parse_ingress(message_json: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Extract ingress rules from cloudflared's 'Updated to new configuration' log record."""
    cfg = message_json.get("config")
    if isinstance(cfg, str):
        try:
            cfg = json.loads(cfg)
        except ValueError:
            return None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("ingress"), list):
        return None
    return [{"hostname": r.get("hostname"), "path": r.get("path"), "service": r.get("service")}
            for r in cfg["ingress"] if isinstance(r, dict)]


def check_ingress(rules: list[dict[str, Any]], origin: str) -> list[str]:
    """Problems with the published services: everything except the NEXUS origin listener and the
    catch-all http_status rule is refused (RTSP, SSH, database, other local services)."""
    problems = []
    for r in rules:
        svc = str(r.get("service") or "")
        if svc.startswith("http_status:"):
            continue
        if svc.rstrip("/") != origin:
            problems.append(f"{r.get('hostname') or '*'} -> {svc} (only {origin} may be published)")
    if not any(str(r.get("service") or "").rstrip("/") == origin for r in rules):
        problems.append(f"no public hostname points to the NEXUS origin {origin}")
    return problems


class CloudflaredSupervisor:
    """Engine module running one cloudflared connector while enabled."""
    name = "cloudflared"

    def __init__(self, token_provider: Callable[[], str | None], enabled_provider: Callable[[], bool],
                 binary: str = "cloudflared", metrics: str = METRICS_ADDR, origin: str | None = None) -> None:
        self.token_provider = token_provider
        self.enabled_provider = enabled_provider
        self.binary = binary
        self.metrics = metrics
        self.origin = origin
        self.proc: asyncio.subprocess.Process | None = None
        self.logs: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self.ingress: list[dict[str, Any]] | None = None
        self.restarts = 0
        self.started_at: float | None = None
        self.last_exit: dict[str, Any] | None = None
        self.last_error: str | None = None
        self.next_start: float | None = None
        self._task: asyncio.Task | None = None
        self._wake = asyncio.Event()
        self._stopping = False

    # ------------------------------------------------------------ engine lifecycle
    async def start(self, engine=None) -> None:
        self._stopping = False
        self._task = asyncio.create_task(self._loop(), name="cloudflared-supervisor")

    async def stop(self) -> None:
        self._stopping = True
        self._wake.set()
        await self._terminate()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None

    def reconcile(self) -> None:
        """Call after the token or the `managed` flag changed."""
        self.next_start = None
        self._wake.set()

    # ------------------------------------------------------------ status
    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    def status(self) -> dict[str, Any]:
        return {"managed": bool(self.enabled_provider()), "running": self.running,
                "pid": self.proc.pid if self.running else None, "started_at": self.started_at if self.running else None,
                "restarts": self.restarts, "last_exit": self.last_exit, "last_error": self.last_error,
                "next_start": self.next_start, "metrics": f"http://{self.metrics}", "ingress": self.ingress,
                "log": list(self.logs)[-40:]}

    # ------------------------------------------------------------ supervision
    async def _loop(self) -> None:
        backoff = BACKOFF_MIN
        while not self._stopping:
            want = bool(self.enabled_provider())
            token = self.token_provider() if want else None
            if want and token and not self.running:
                if self.next_start and time.time() < self.next_start:
                    await self._sleep(self.next_start - time.time())
                    continue
                ok = await self._spawn(token)
                if not ok:
                    self.next_start = time.time() + backoff
                    backoff = min(backoff * 2, BACKOFF_MAX)
                    continue
                if self.restarts == 0:
                    backoff = BACKOFF_MIN
                self.next_start = None
                rc = await self._wait_exit()
                if self._stopping:
                    break
                uptime = time.time() - (self.started_at or time.time())
                if not self.enabled_provider():
                    continue
                if uptime >= STABLE_AFTER:          # it ran fine for a while: restart quickly again
                    backoff = BACKOFF_MIN
                self.restarts += 1
                self.next_start = time.time() + backoff
                log.warning("cloudflared exited (rc=%s after %.0fs); restart %d in %.0fs", rc, uptime, self.restarts, backoff)
                backoff = min(backoff * 2, BACKOFF_MAX)
            elif self.running and not (want and token):
                await self._terminate()
                log.info("cloudflared stopped (tunnel management disabled or token removed)")
            else:
                if want and not token:
                    self.last_error = "no tunnel token stored"
                await self._sleep(30)

    async def _sleep(self, seconds: float) -> None:
        self._wake.clear()
        try:
            await asyncio.wait_for(self._wake.wait(), max(0.05, seconds))
        except asyncio.TimeoutError:
            pass

    async def _spawn(self, token: str) -> bool:
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
               "TUNNEL_TOKEN": token}
        args = [self.binary, "tunnel", "--no-autoupdate", "--output", "json", "--management-diagnostics=false",
                "--metrics", self.metrics, "run"]
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *args, env=env, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE, start_new_session=True)
        except (FileNotFoundError, PermissionError) as exc:
            self.last_error = f"cannot start cloudflared: {exc.strerror or exc}"
            log.error("%s", self.last_error)
            return False
        self.started_at = time.time()
        self.last_error = None
        self.ingress = None
        log.info("cloudflared started (pid %d)", self.proc.pid)
        return True

    async def _wait_exit(self) -> int | None:
        proc = self.proc
        assert proc is not None and proc.stderr is not None
        reader = asyncio.create_task(self._read_log(proc.stderr))
        waiter = asyncio.create_task(proc.wait())
        wake = asyncio.create_task(self._wake_while_running())
        try:
            await asyncio.wait({waiter, wake}, return_when=asyncio.FIRST_COMPLETED)
            if not waiter.done():
                await self._terminate()
            rc = await waiter
        finally:
            wake.cancel()
            await asyncio.gather(reader, return_exceptions=True)
        self.last_exit = {"ts": time.time(), "returncode": rc}
        return rc

    async def _wake_while_running(self) -> None:
        """Returns when the connector should stop (disabled / token removed / NEXUS stopping)."""
        while True:
            self._wake.clear()
            await self._wake.wait()
            if self._stopping or not self.enabled_provider() or not self.token_provider():
                return

    async def _read_log(self, stream: asyncio.StreamReader) -> None:
        while True:
            line = await stream.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").strip()
            if not text:
                continue
            try:
                rec = json.loads(text)
            except ValueError:
                rec = {"level": "info", "message": text}
            if not isinstance(rec, dict):
                continue
            msg = str(rec.get("message", ""))[:300]
            if "Updated to new configuration" in msg:
                rules = parse_ingress(rec)
                if rules is not None:
                    self.ingress = rules
            entry = {"time": rec.get("time"), "level": rec.get("level"), "message": msg}
            for k in ("error", "connIndex", "location", "ip", "event"):
                if k in rec:
                    entry[k] = str(rec[k])[:200]
            self.logs.append(entry)
            if rec.get("level") in ("error", "fatal"):
                self.last_error = (entry.get("error") or msg)[:300]

    async def _terminate(self) -> None:
        proc = self.proc
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.send_signal(signal.SIGTERM)
            await asyncio.wait_for(proc.wait(), 10)
        except ProcessLookupError:
            pass
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
