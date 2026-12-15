"""Real host metrics read from /proc and the filesystem (no simulated values)."""
from __future__ import annotations

import os
import shutil
import socket
import time
from pathlib import Path
from typing import Any

PROC = Path("/proc")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def cpu_times(proc: Path = PROC) -> tuple[int, int]:
    """Return (idle, total) jiffies from the aggregate cpu line."""
    first = _read(proc / "stat").splitlines()[0].split()
    if first[0] != "cpu":
        raise ValueError("unexpected /proc/stat format")
    values = [int(v) for v in first[1:]]
    idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
    # guest/guest_nice are already included in user/nice
    total = sum(values[:8]) if len(values) >= 8 else sum(values)
    return idle, total


def memory(proc: Path = PROC) -> dict[str, int]:
    info: dict[str, int] = {}
    for line in _read(proc / "meminfo").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts:
            info[key] = int(parts[0]) * 1024
    total = info.get("MemTotal", 0)
    available = info.get("MemAvailable", info.get("MemFree", 0))
    return {
        "total": total,
        "available": available,
        "used": max(total - available, 0),
        "percent": round((total - available) / total * 100, 1) if total else 0.0,
        "swap_total": info.get("SwapTotal", 0),
        "swap_free": info.get("SwapFree", 0),
    }


def process_rss(proc: Path = PROC) -> int:
    for line in _read(proc / "self" / "status").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024
    return 0


def uptime(proc: Path = PROC) -> float:
    return float(_read(proc / "uptime").split()[0])


class SystemHealth:
    def __init__(self, data_path: Path, proc: Path = PROC) -> None:
        self.data_path = data_path
        self.proc = proc
        self._prev_cpu: tuple[int, int] | None = None
        self._started = time.time()

    def cpu_percent(self) -> float | None:
        """CPU usage since the previous call; None on the first sample."""
        current = cpu_times(self.proc)
        prev, self._prev_cpu = self._prev_cpu, current
        if prev is None:
            return None
        d_idle = current[0] - prev[0]
        d_total = current[1] - prev[1]
        if d_total <= 0:
            return 0.0
        return round(max(0.0, min(100.0, (1 - d_idle / d_total) * 100)), 1)

    def snapshot(self) -> dict[str, Any]:
        disk = shutil.disk_usage(self.data_path)
        load1, load5, load15 = os.getloadavg()
        return {
            "hostname": socket.gethostname(),
            "timestamp": time.time(),
            "cpu_percent": self.cpu_percent(),
            "cpu_count": os.cpu_count(),
            "load": {"1m": round(load1, 2), "5m": round(load5, 2), "15m": round(load15, 2)},
            "memory": memory(self.proc),
            "disk": {
                "path": str(self.data_path),
                "total": disk.total,
                "used": disk.used,
                "free": disk.free,
                "percent": round(disk.used / disk.total * 100, 1) if disk.total else 0.0,
            },
            "host_uptime": uptime(self.proc),
            "nexus_uptime": round(time.time() - self._started, 1),
            "nexus_rss": process_rss(self.proc),
        }
