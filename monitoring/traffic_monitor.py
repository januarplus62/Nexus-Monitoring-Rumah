"""Bandwidth monitoring from the server's own interface counters (/proc/net/dev).

What is measured: bytes sent/received by THIS server on each interface.
What is NOT measured: per-device usage of other LAN devices. That traffic flows
through the router, not through this server, so it is reported as unavailable
unless a real data source (router SNMP/NetFlow, or this server being the gateway)
is configured.

Storage: one traffic_history row per interface per persist interval with the
bytes transferred *during that interval* (rx_bytes/tx_bytes) and the average
rate in bits/s. Counter resets (reboot, interface re-created) and 32-bit wraps
are handled.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from pathlib import Path
from typing import Any

from database.database import Database
from monitoring.network_scanner import default_gateway

log = logging.getLogger("nexus.traffic")

PROC_NET_DEV = Path("/proc/net/dev")
SOURCE = "proc_net_dev"
EXCLUDED = {"lo"}
RANGES = {
    # name: (window seconds, bucket seconds, local-day buckets)
    "hour": (3600, 60, False),
    "day": (86400, 300, False),
    "week": (7 * 86400, 3600, False),
    "month": (30 * 86400, 86400, True),
}


def parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    out = {}
    for line in text.splitlines()[2:]:
        name, sep, rest = line.partition(":")
        if not sep:
            continue
        f = rest.split()
        if len(f) < 16:
            continue
        out[name.strip()] = {"rx_bytes": int(f[0]), "rx_packets": int(f[1]), "rx_errors": int(f[2]),
                             "rx_drop": int(f[3]), "tx_bytes": int(f[8]), "tx_packets": int(f[9]),
                             "tx_errors": int(f[10]), "tx_drop": int(f[11])}
    return out


def counter_delta(prev: int, cur: int) -> int:
    """Bytes since prev. Handles 32-bit wrap and resets (cur < prev -> counter restarted at 0)."""
    if cur >= prev:
        return cur - prev
    if prev < 2**32 and prev - cur > 2**31:  # plausible 32-bit wrap
        return cur + 2**32 - prev
    return cur  # reset: everything counted since the reset


class TrafficMonitor:
    name = "traffic_monitor"

    def __init__(self, db: Database, sample_interval: float = 5.0, persist_interval: float = 60.0,
                 realtime_points: int = 120, proc_path: Path = PROC_NET_DEV) -> None:
        self.db = db
        self.sample_interval = sample_interval
        self.persist_interval = persist_interval
        self.proc_path = proc_path
        self.engine = None
        self._last: dict[str, dict[str, int]] | None = None
        self._last_ts: float | None = None
        self._acc: dict[str, dict[str, float]] = {}
        self._acc_since: float | None = None
        self.realtime: dict[str, deque[dict[str, Any]]] = {}
        self._rt_points = realtime_points
        self.current: dict[str, dict[str, Any]] = {}

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("traffic_sample"):
            engine.scheduler.add_job("traffic_sample", self.sample, self.sample_interval, timeout=10)

    async def stop(self) -> None:
        # flush what has been accumulated so far so a restart loses at most one sample
        if self._acc:
            await asyncio.to_thread(self._flush, time.time())
        self.engine = None

    def read_counters(self) -> dict[str, dict[str, int]]:
        data = parse_proc_net_dev(self.proc_path.read_text())
        return {k: v for k, v in data.items() if k not in EXCLUDED}

    async def sample(self, now: float | None = None) -> dict[str, Any]:
        now = now or time.time()
        counters = self.read_counters()
        if self._last is None or self._last_ts is None:
            self._last, self._last_ts, self._acc_since = counters, now, now
            return {}
        dt = now - self._last_ts
        if dt <= 0:
            return {}
        rates = {}
        for iface, c in counters.items():
            prev = self._last.get(iface)
            if prev is None:  # new interface: start counting from here
                continue
            rx = counter_delta(prev["rx_bytes"], c["rx_bytes"])
            tx = counter_delta(prev["tx_bytes"], c["tx_bytes"])
            acc = self._acc.setdefault(iface, {"rx": 0, "tx": 0})
            acc["rx"] += rx
            acc["tx"] += tx
            point = {"ts": now, "rx_bps": round(rx * 8 / dt, 1), "tx_bps": round(tx * 8 / dt, 1)}
            self.realtime.setdefault(iface, deque(maxlen=self._rt_points)).append(point)
            self.current[iface] = {**point, "rx_total": c["rx_bytes"], "tx_total": c["tx_bytes"],
                                   "rx_errors": c["rx_errors"], "tx_errors": c["tx_errors"],
                                   "rx_drop": c["rx_drop"], "tx_drop": c["tx_drop"]}
            rates[iface] = point
        for gone in set(self.current) - set(counters):
            self.current.pop(gone, None)
        self._last, self._last_ts = counters, now
        if now - (self._acc_since or now) >= self.persist_interval:
            await asyncio.to_thread(self._flush, now)
        if self.engine and rates:
            await self.engine.events.publish("traffic.realtime", {"ts": now, "interfaces": rates})
        return rates

    def _flush(self, now: float) -> None:
        since = self._acc_since or now
        span = max(now - since, 1e-6)
        rows = [(now, iface, a["rx"], a["tx"], round(a["rx"] * 8 / span, 1), round(a["tx"] * 8 / span, 1))
                for iface, a in self._acc.items()]
        if rows:
            with self.db.transaction() as conn:
                conn.executemany(
                    "INSERT INTO traffic_history(ts, scope, interface, source, rx_bytes, tx_bytes, rx_rate_bps,"
                    " tx_rate_bps) VALUES (?, 'interface', ?, '" + SOURCE + "', ?, ?, ?, ?)", rows)
        self._acc = {}
        self._acc_since = now

    # ------------------------------------------------------------ queries
    def interfaces(self) -> list[str]:
        known = {r["interface"] for r in self.db.query(
            "SELECT DISTINCT interface FROM traffic_history WHERE scope = 'interface'")}
        return sorted(known | set(self.current))

    def series(self, interface: str, range_: str, now: float | None = None) -> dict[str, Any]:
        if range_ == "realtime":
            return {"interface": interface, "range": "realtime", "bucket_s": self.sample_interval,
                    "unit": "bits/s", "source": SOURCE, "points": list(self.realtime.get(interface, []))}
        if range_ not in RANGES:
            raise ValueError(f"invalid range: {range_}")
        window, bucket, local_day = RANGES[range_]
        now = now or time.time()
        since = now - window
        if local_day:
            sql = ("SELECT date(ts, 'unixepoch', 'localtime') AS label, MIN(ts) AS ts, SUM(rx_bytes) AS rx_bytes,"
                   " SUM(tx_bytes) AS tx_bytes FROM traffic_history WHERE scope='interface' AND interface = ?"
                   " AND ts >= ? GROUP BY label ORDER BY label")
            rows = self.db.query(sql, (interface, since))
        else:
            # rate = mean of the measured per-row rates, so partial buckets and gaps
            # (server down) are not shown as artificially low throughput
            sql = ("SELECT CAST(ts / :b AS INTEGER) * :b AS ts, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes,"
                   " ROUND(AVG(rx_rate_bps), 1) AS rx_bps, ROUND(AVG(tx_rate_bps), 1) AS tx_bps,"
                   " MAX(rx_rate_bps) AS rx_bps_peak, MAX(tx_rate_bps) AS tx_bps_peak, COUNT(*) AS samples"
                   " FROM traffic_history WHERE scope='interface' AND interface = :i AND ts >= :s"
                   " GROUP BY CAST(ts / :b AS INTEGER) ORDER BY ts")
            rows = self.db.query(sql, {"b": bucket, "i": interface, "s": since})
        return {"interface": interface, "range": range_, "bucket_s": bucket, "unit": "bytes", "source": SOURCE,
                "points": rows}

    def totals(self, now: float | None = None) -> dict[str, Any]:
        """Today / last 7 days / this calendar month per interface (local time)."""
        now = now or time.time()
        lt = time.localtime(now)
        start_today = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        start_month = time.mktime((lt.tm_year, lt.tm_mon, 1, 0, 0, 0, 0, 0, -1))
        periods = {"today": start_today, "last_7_days": now - 7 * 86400, "this_month": start_month}
        out: dict[str, Any] = {}
        for name, since in periods.items():
            for r in self.db.query("SELECT interface, SUM(rx_bytes) rx, SUM(tx_bytes) tx FROM traffic_history"
                                   " WHERE scope='interface' AND ts >= ? GROUP BY interface", (since,)):
                out.setdefault(r["interface"], {})[name] = {"rx_bytes": r["rx"], "tx_bytes": r["tx"],
                                                            "total_bytes": r["rx"] + r["tx"]}
        for per in out.values():                 # a period without rows yet (e.g. just after midnight) is 0, not absent
            for name in periods:
                per.setdefault(name, {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0})
        # include bytes accumulated but not yet persisted
        for iface, a in self._acc.items():
            for name in periods:
                d = out.setdefault(iface, {}).setdefault(name, {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0})
                d["rx_bytes"] += int(a["rx"])
                d["tx_bytes"] += int(a["tx"])
                d["total_bytes"] += int(a["rx"] + a["tx"])
        return {"periods": {k: v for k, v in periods.items()}, "interfaces": out, "source": SOURCE}

    @staticmethod
    def per_device_status(server_ips: list[str]) -> dict[str, Any]:
        gw = default_gateway()
        is_gateway = gw is not None and gw in server_ips
        return {
            "available": False,
            "reason": ("Per-device bandwidth is not measured. This server is not the network gateway "
                       f"(gateway is {gw}); other devices' traffic passes through the router, not this server. "
                       "A real source is required: router SNMP/NetFlow/sFlow export, or routing LAN traffic "
                       "through this server with nftables accounting.")
            if not is_gateway else
            ("This server is the gateway, but per-device accounting rules (nftables counters) are not "
             "enabled. They are managed by the firewall module and require administrator approval."),
            "measured": "Only this server's own interface traffic (/proc/net/dev) is measured.",
            "gateway": gw,
        }
