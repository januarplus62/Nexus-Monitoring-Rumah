"""Reachability probes (ICMP via the system `ping`, TCP connect) and a
periodic monitor for the gateway and configurable targets.

No root is required: Ubuntu's `ping` has cap_net_raw, and TCP probes use a
normal connect(). A refused TCP connection still proves the host is alive.
"""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import re
import shutil
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable

log = logging.getLogger("nexus.ping")

_RTT_RE = re.compile(r"time[=<]([\d.]+)\s*ms")
_TTL_RE = re.compile(r"ttl=(\d+)", re.I)


@dataclass
class PingResult:
    ip: str
    alive: bool
    rtt_ms: float | None = None
    ttl: int | None = None
    error: str | None = None


def _validate_ip(ip: str) -> str:
    return str(ipaddress.ip_address(ip))  # raises ValueError on bad input


def parse_ping_output(ip: str, returncode: int, output: str) -> PingResult:
    rtt = _RTT_RE.search(output)
    ttl = _TTL_RE.search(output)
    if returncode == 0 and rtt:
        return PingResult(ip, True, float(rtt.group(1)), int(ttl.group(1)) if ttl else None)
    return PingResult(ip, False, error="no reply" if returncode == 1 else output.strip()[-200:] or f"rc={returncode}")


async def ping(ip: str, timeout: float = 1.0) -> PingResult:
    ip = _validate_ip(ip)
    binary = shutil.which("ping")
    if not binary:
        return PingResult(ip, False, error="ping not installed")
    args = [binary, "-n", "-c", "1", "-W", str(max(1, int(round(timeout))))]
    if ipaddress.ip_address(ip).version == 6:
        args.insert(1, "-6")
    proc = await asyncio.create_subprocess_exec(*args, ip, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout + 2)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return PingResult(ip, False, error="ping timeout")
    return parse_ping_output(ip, proc.returncode or 0, out.decode(errors="replace"))


async def tcp_probe(ip: str, port: int, timeout: float = 0.7) -> tuple[bool, bool, float | None]:
    """Return (host_alive, port_open, connect_ms)."""
    ip = _validate_ip(ip)
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except ConnectionRefusedError:
        return True, False, round((time.monotonic() - start) * 1000, 2)
    except (asyncio.TimeoutError, OSError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ECONNREFUSED:
            return True, False, round((time.monotonic() - start) * 1000, 2)
        return False, False, None
    ms = round((time.monotonic() - start) * 1000, 2)
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return True, True, ms


async def scan_ports(ip: str, ports: Iterable[int], timeout: float = 0.7, concurrency: int = 16) -> tuple[bool, list[int]]:
    sem = asyncio.Semaphore(concurrency)

    async def one(port: int) -> tuple[int, bool, bool]:
        async with sem:
            alive, open_, _ = await tcp_probe(ip, port, timeout)
            return port, alive, open_

    results = await asyncio.gather(*(one(p) for p in ports))
    return any(a for _, a, _ in results), sorted(p for p, _, o in results if o)


async def ping_many(ips: Iterable[str], timeout: float = 1.0, concurrency: int = 32) -> dict[str, PingResult]:
    sem = asyncio.Semaphore(concurrency)

    async def one(ip: str) -> PingResult:
        async with sem:
            try:
                return await ping(ip, timeout)
            except Exception as exc:  # keep the batch going
                return PingResult(ip, False, error=f"{type(exc).__name__}: {exc}")

    return {r.ip: r for r in await asyncio.gather(*(one(i) for i in set(ips)))}


def guess_os_from_ttl(ttl: int | None) -> str | None:
    """Initial TTL heuristic. Only a hint; labelled as such."""
    if ttl is None:
        return None
    if ttl <= 64:
        return "Linux/Android/iOS/embedded (TTL≤64)"
    if ttl <= 128:
        return "Windows (TTL≤128)"
    return "Network device / RTOS (TTL≤255)"


class PingMonitor:
    """Periodically pings the default gateway and configured targets."""

    name = "ping_monitor"

    def __init__(self, targets: list[str] | None = None, interval: float = 10.0, history: int = 360,
                 down_after: int = 3) -> None:
        self.extra_targets = [_validate_ip(t) for t in (targets or [])]
        self.interval = interval
        self.down_after = down_after
        self._history: dict[str, deque[dict[str, Any]]] = {}
        self._fails: dict[str, int] = {}
        self._state: dict[str, str] = {}
        self._roles: dict[str, str] = {}      # targets of the latest check: ip -> "gateway" | "target"
        self._history_size = history
        self.engine = None

    def targets(self) -> dict[str, str]:
        from monitoring.network_scanner import default_gateway
        out = {}
        gw = default_gateway()
        if gw:
            out[gw] = "gateway"
        for t in self.extra_targets:
            out.setdefault(t, "target")
        return out

    async def check(self) -> dict[str, Any]:
        targets = self.targets()
        results = await ping_many(targets.keys(), timeout=1.0)
        now = time.time()
        self._roles = targets
        for ip, role in targets.items():
            r = results[ip]
            self._history.setdefault(ip, deque(maxlen=self._history_size)).append(
                {"ts": now, "alive": r.alive, "rtt_ms": r.rtt_ms})
            self._fails[ip] = 0 if r.alive else self._fails.get(ip, 0) + 1
            prev = self._state.get(ip)
            if r.alive:
                new = "up"
            elif self._fails[ip] >= self.down_after:
                new = "down"
            else:
                new = prev or "unknown"
            self._state[ip] = new
            if self.engine and prev is not None and new != prev and new in ("up", "down"):
                await self.engine.events.publish(f"network.{role}_{new}", {"ip": ip, "role": role})
        return self.status()

    def status(self) -> dict[str, Any]:
        out = {}
        for ip, hist in self._history.items():
            samples = [h for h in hist if h["rtt_ms"] is not None]
            last = hist[-1] if hist else None
            out[ip] = {
                "role": self._roles.get(ip),      # None = no longer checked (e.g. an earlier gateway)
                "state": self._state.get(ip, "unknown"),
                "last": last,
                "loss_percent": round(100 * (1 - len(samples) / len(hist)), 1) if hist else None,
                "avg_rtt_ms": round(sum(h["rtt_ms"] for h in samples) / len(samples), 2) if samples else None,
                "samples": len(hist),
            }
        return out

    def history(self, ip: str) -> list[dict[str, Any]]:
        return list(self._history.get(ip, []))

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("ping_monitor"):
            engine.scheduler.add_job("ping_monitor", self.check, self.interval, timeout=self.interval + 5)

    async def stop(self) -> None:
        self.engine = None
