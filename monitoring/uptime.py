"""Uptime timelines for devices and cameras, computed only from what NEXUS really recorded.

Devices: device_history holds the status *changes* (new/online/offline) found by the periodic scan; a
state lasts until the next change. Cameras: camera_history holds one row per health check (about every
60 s); a check result lasts until the next check, at most `max_gap` seconds.

Time in which NEXUS itself was not monitoring is reported as "unknown", never as online: for devices it
is derived from the gaps in the server's own once-a-minute traffic samples (traffic_history,
scope='interface'), for cameras from gaps between health checks. Uptime percentages are computed over
the known time only, and the coverage (known / total) is reported next to them.

All functions are synchronous (sqlite3); call them via asyncio.to_thread.
"""
from __future__ import annotations

import json
import math
import time
from typing import Any

STATES = ("online", "degraded", "offline", "unknown")
# range -> (bucket seconds, bucket count)
RANGES: dict[str, tuple[int, int]] = {"24h": (1800, 48), "7d": (7200, 84), "30d": (28800, 90), "90d": (86400, 90)}
MAX_GAP = 300.0            # a camera check / server heartbeat older than this no longer proves anything
MAX_OUTAGES = 500

Segment = tuple[float, float, str]


class UptimeError(ValueError):
    pass


class NotFound(LookupError):
    pass


# ------------------------------------------------------------------ window

def window(range_: str, now: float | None = None) -> dict[str, Any]:
    """Bucket grid for a range, aligned to local-time boundaries (so 30-minute / daily buckets start on
    the half hour / at local midnight). The last bucket contains `now`; time after `now` is not counted."""
    if range_ not in RANGES:
        raise UptimeError(f"range must be one of {', '.join(RANGES)}")
    now = time.time() if now is None else now
    size, count = RANGES[range_]
    off = time.localtime(now).tm_gmtoff
    end = math.floor((now + off) / size) * size + size - off
    start = end - size * count
    return {"range": range_, "start": start, "end": end, "now": now, "bucket": size, "count": count}


# ------------------------------------------------------------------ segment helpers

def _merge(segs: list[Segment]) -> list[Segment]:
    out: list[Segment] = []
    for a, b, s in segs:
        if b <= a:
            continue
        if out and out[-1][2] == s and abs(out[-1][1] - a) < 1e-6:
            out[-1] = (out[-1][0], b, s)
        else:
            out.append((a, b, s))
    return out


def _overlay_unknown(segs: list[Segment], gaps: list[tuple[float, float]]) -> list[Segment]:
    """Replace the parts of segs that fall into gaps with 'unknown'."""
    if not gaps:
        return _merge(segs)
    out: list[Segment] = []
    for a, b, s in segs:
        cur = a
        for ga, gb in gaps:
            if gb <= cur or ga >= b:
                continue
            if ga > cur:
                out.append((cur, ga, s))
            out.append((max(cur, ga), min(b, gb), "unknown"))
            cur = min(b, gb)
            if cur >= b:
                break
        if cur < b:
            out.append((cur, b, s))
    return _merge(out)


def _buckets(segs: list[Segment], w: dict[str, Any]) -> list[list[float]]:
    """Seconds per state [online, degraded, offline, unknown] for every bucket (time after now excluded)."""
    size, start, count = w["bucket"], w["start"], w["count"]
    out = [[0.0, 0.0, 0.0, 0.0] for _ in range(count)]
    idx = {s: i for i, s in enumerate(STATES)}
    for a, b, s in segs:
        i = max(0, int((a - start) // size))
        while i < count:
            ba, bb = start + i * size, start + (i + 1) * size
            if ba >= b:
                break
            ov = min(b, bb) - max(a, ba)
            if ov > 0:
                out[i][idx[s]] += ov
            i += 1
    return out


def _stats(segs: list[Segment], start: float) -> dict[str, Any]:
    """Totals per state. incidents = offline runs that *began* inside the window (an outage already going on
    at the window start counts in its time, not as a new incident)."""
    tot = {s: 0.0 for s in STATES}
    incidents, longest = 0, 0.0
    for a, b, s in segs:
        tot[s] += b - a
        if s == "offline":
            incidents += a > start + 1e-6
            longest = max(longest, b - a)
    known = tot["online"] + tot["degraded"] + tot["offline"]
    total = known + tot["unknown"]
    return {"online_s": round(tot["online"]), "degraded_s": round(tot["degraded"]), "offline_s": round(tot["offline"]),
            "unknown_s": round(tot["unknown"]),
            "uptime": round(100.0 * (tot["online"] + tot["degraded"]) / known, 3) if known > 0 else None,
            "coverage": round(100.0 * known / total, 1) if total > 0 else None,
            "incidents": incidents, "longest_outage_s": round(longest)}


def _compact(buckets: list[list[float]], w: dict[str, Any]) -> list[list[float]]:
    """Seconds -> fractions of each bucket's elapsed length (3 decimals) to keep responses small."""
    out = []
    for i, b in enumerate(buckets):
        ba = w["start"] + i * w["bucket"]
        length = max(0.0, min(w["now"], ba + w["bucket"]) - ba)
        out.append([round(x / length, 3) if length else 0 for x in b])
    return out


# ------------------------------------------------------------------ server heartbeat (devices)

def monitor_gaps(db, start: float, end: float, max_gap: float = MAX_GAP) -> list[tuple[float, float]]:
    """Periods inside [start, end) in which NEXUS was not running (no traffic sample for > max_gap).
    Before the first sample ever recorded there is no evidence either way, so no gap is reported there."""
    first = db.query_one("SELECT MIN(ts) t FROM traffic_history WHERE scope = 'interface'")["t"]
    if first is None:
        return []
    lo = max(start, first)
    if lo >= end:
        return []
    rows = [r["ts"] for r in db.query("SELECT DISTINCT ts FROM traffic_history WHERE scope = 'interface'"
                                      " AND ts >= ? AND ts < ? ORDER BY ts", (lo - max_gap, end))]
    gaps: list[tuple[float, float]] = []
    prev = lo if not rows or rows[0] > lo else rows[0]
    for t in rows:
        if t - prev > max_gap:
            gaps.append((max(prev, lo), t))
        prev = max(prev, t)
    if end - prev > max_gap:
        gaps.append((max(prev, lo), end))
    return [(a, b) for a, b in gaps if b > a]


# ------------------------------------------------------------------ devices

def _device_segments(dev: dict[str, Any], before: str | None, events: list[tuple[float, str]],
                     start: float, end: float) -> list[Segment]:
    """Status segments of one device over [start, end) from its recorded status changes."""
    def as_state(ev: str) -> str:
        return "offline" if ev == "offline" else "online"
    if before is not None:
        state = as_state(before)
    elif events:
        first = events[0][1]
        # history older than the window was purged: the first change in the window tells the earlier state
        state = "unknown" if first == "new" else ("online" if first == "offline" else "offline")
    else:
        state = "online" if dev["status"] == "online" else ("offline" if dev["status"] == "offline" else "unknown")
    first_seen = dev["first_seen"] or start
    segs: list[Segment] = []
    t = start
    if first_seen > start:
        segs.append((start, min(first_seen, end), "unknown"))
        t = min(first_seen, end)
        if state != "unknown" and before is None:
            state = "online" if not events else state
    for ts, ev in events:
        ts = min(max(ts, t), end)
        segs.append((t, ts, state))
        state, t = as_state(ev), ts
    segs.append((t, end, state))
    return _merge(segs)


def _device_rows(db, device_id: int | None = None, include_unmonitored: bool = False) -> list[dict[str, Any]]:
    where, params = [], []
    if device_id is not None:
        where.append("d.id = ?")
        params.append(device_id)
    elif not include_unmonitored:
        where.append("d.is_monitored = 1")
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    return [dict(r) for r in db.query(
        "SELECT d.id, d.ip, d.mac, d.status, d.first_seen, d.last_seen, d.is_monitored, d.is_self, d.custom_name,"
        " c.name AS category, COALESCE(d.custom_name, d.hostname, d.ip, d.mac) AS display_name"
        " FROM devices d LEFT JOIN device_categories c ON c.id = d.category_id" + clause, tuple(params))]


def _device_events(db, ids: list[int], start: float, end: float) -> tuple[dict[int, str], dict[int, list]]:
    if not ids:
        return {}, {}
    marks = ",".join("?" * len(ids))
    before = {r["device_id"]: r["event"] for r in db.query(
        "SELECT h.device_id, h.event FROM device_history h JOIN ("
        f" SELECT device_id, MAX(ts) AS ts FROM device_history WHERE ts < ? AND device_id IN ({marks})"
        " AND event IN ('new','online','offline') GROUP BY device_id) last"
        " ON last.device_id = h.device_id AND last.ts = h.ts WHERE h.event IN ('new','online','offline')",
        (start, *ids))}
    events: dict[int, list] = {}
    for r in db.query(f"SELECT device_id, ts, event FROM device_history WHERE ts >= ? AND ts < ? AND device_id IN ({marks})"
                      " AND event IN ('new','online','offline') ORDER BY ts, id", (start, end, *ids)):
        events.setdefault(r["device_id"], []).append((r["ts"], r["event"]))
    return before, events


def _device_info(d: dict[str, Any]) -> dict[str, Any]:
    return {"id": d["id"], "name": d["display_name"], "ip": d["ip"], "mac": d["mac"], "category": d["category"],
            "status": d["status"], "is_self": bool(d["is_self"]), "is_monitored": bool(d["is_monitored"])}


def devices_overview(db, range_: str = "24h", now: float | None = None, max_gap: float = MAX_GAP) -> dict[str, Any]:
    w = window(range_, now)
    stop = min(w["end"], w["now"])
    devs = _device_rows(db)
    before, events = _device_events(db, [d["id"] for d in devs], w["start"], stop)
    gaps = monitor_gaps(db, w["start"], stop, max_gap)
    items = []
    for d in devs:
        segs = _overlay_unknown(_device_segments(d, before.get(d["id"]), events.get(d["id"], []), w["start"], stop), gaps)
        items.append({**_device_info(d), **_stats(segs, w["start"]), "buckets": _compact(_buckets(segs, w), w)})
    return {**w, "kind": "devices", "monitor_gaps": len(gaps), "items": items}


def device_detail(db, device_id: int, range_: str = "24h", now: float | None = None,
                  max_gap: float = MAX_GAP) -> dict[str, Any]:
    w = window(range_, now)
    stop = min(w["end"], w["now"])
    rows = _device_rows(db, device_id)
    if not rows:
        raise NotFound(f"device {device_id} not found")
    d = rows[0]
    before, events = _device_events(db, [device_id], w["start"], stop)
    gaps = monitor_gaps(db, w["start"], stop, max_gap)
    segs = _overlay_unknown(_device_segments(d, before.get(device_id), events.get(device_id, []), w["start"], stop), gaps)
    outages = [{"start": a, "end": b if b < stop else None, "duration_s": round(b - a), "cause": None}
               for a, b, s in segs if s == "offline"]
    return {**w, "kind": "device", "item": {**_device_info(d), **_stats(segs, w["start"])},
            "buckets": _compact(_buckets(segs, w), w),
            "segments": [[a, b, s] for a, b, s in segs], "outages": outages[-MAX_OUTAGES:][::-1],
            "monitor_gaps": [[a, b] for a, b in gaps]}


# ------------------------------------------------------------------ cameras

def _camera_info(c: dict[str, Any]) -> dict[str, Any]:
    return {"id": c["id"], "name": c["name"], "ip": c["ip"], "channel": c["channel"], "location": c["location"],
            "status": c["status"], "enabled": bool(c["enabled"])}


def _cam_state(status: str) -> str:
    return status if status in ("online", "degraded", "offline") else "unknown"


SLOT = 1800                 # camera_uptime_slots granularity (UTC-aligned); every range's bucket is a multiple
SLOTS_KEY = "uptime.camera_slots_until"


def _camera_agg(db, a: float, b: float, grid_start: float, size: float, max_gap: float) -> list[dict[str, Any]]:
    """Seconds per (camera, bucket, status) over [a, b) on the grid grid_start + k*size, plus the offline runs that
    *start* in [a, b). A check result lasts until the next check, at most max_gap (< size), so it spans at most two
    buckets: it is split there. Checks just before a are read too, so the state at a and run starts are right."""
    return db.query(
        "WITH s AS (SELECT camera_id, ts, status,"
        "  LEAD(ts) OVER (PARTITION BY camera_id ORDER BY ts, id) AS nxt,"
        "  LAG(ts) OVER (PARTITION BY camera_id ORDER BY ts, id) AS pts,"
        "  LAG(status) OVER (PARTITION BY camera_id ORDER BY ts, id) AS prv"
        "  FROM camera_history WHERE ts >= :lo AND ts < :b),"
        " seg AS (SELECT camera_id, status,"
        "  CASE WHEN status = 'offline' AND ts >= :a AND (prv IS NULL OR prv != 'offline' OR ts - pts > :gap)"
        "   THEN 1 ELSE 0 END AS starts,"
        "  MAX(ts, :a) AS a, MIN(COALESCE(nxt, :b), ts + :gap, :b) AS b FROM s),"
        " cut AS (SELECT *, CAST((a - :g) / :size AS INTEGER) AS bucket,"
        "  :g + (CAST((a - :g) / :size AS INTEGER) + 1) * :size AS be FROM seg WHERE b > a)"
        " SELECT camera_id, bucket, status, SUM(MIN(b, be) - a) AS dur, SUM(starts) AS starts FROM cut"
        "  GROUP BY camera_id, bucket, status"
        " UNION ALL"
        " SELECT camera_id, bucket + 1, status, SUM(b - be), 0 FROM cut WHERE b > be GROUP BY camera_id, bucket, status",
        {"lo": a - max_gap, "a": a, "b": b, "gap": max_gap, "g": grid_start, "size": size})


def rollup_until(db) -> float | None:
    r = db.query_one("SELECT value FROM system_settings WHERE key = ?", (SLOTS_KEY,))
    return float(r["value"]) if r else None


def rollup_cameras(db, now: float | None = None, max_gap: float = MAX_GAP, max_chunks: int | None = None,
                   chunk: float = 86400.0, settle: float = 120.0) -> dict[str, Any]:
    """Store camera_uptime_slots for every completed slot not stored yet (one chunk of at most a day per call
    when max_chunks=1). Slots end at least `settle` seconds in the past so no running check is missed.
    Returns {"until": ..., "chunks": n, "done": bool}."""
    now = time.time() if now is None else now
    target = math.floor((now - settle) / SLOT) * SLOT
    until = rollup_until(db)
    if until is None:
        first = db.query_one("SELECT MIN(ts) t FROM camera_history")["t"]
        until = math.floor(first / SLOT) * SLOT if first is not None else target
    n = 0
    while until < target and (max_chunks is None or n < max_chunks):
        a, b = until, min(until + chunk, target)
        rows = _camera_agg(db, a, b, a, SLOT, max_gap)
        slots: dict[tuple[int, int], list[float]] = {}
        for r in rows:
            k = (r["camera_id"], r["bucket"])
            x = slots.setdefault(k, [0.0, 0.0, 0.0, 0])
            st = _cam_state(r["status"])
            if st in ("online", "degraded", "offline"):
                x[("online", "degraded", "offline").index(st)] += r["dur"]
            x[3] += r["starts"]
        with db.transaction() as conn:
            conn.execute("DELETE FROM camera_uptime_slots WHERE slot >= ? AND slot < ?", (a, b))
            conn.executemany(
                "INSERT INTO camera_uptime_slots(camera_id, slot, online_s, degraded_s, offline_s, starts)"
                " SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM cameras WHERE id = ?)",
                [(cid, a + k * SLOT, x[0], x[1], x[2], x[3], cid) for (cid, k), x in slots.items() if a + k * SLOT < b])
            conn.execute("INSERT INTO system_settings(key, value, updated_at) VALUES (?, ?, ?)"
                         " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                         (SLOTS_KEY, json.dumps(b), time.time()))
        until, n = b, n + 1
    return {"until": until, "chunks": n, "done": until >= target}


def cameras_overview(db, range_: str = "24h", now: float | None = None, max_gap: float = MAX_GAP) -> dict[str, Any]:
    """Stored 30-minute slots for the completed past, raw checks only for what is not rolled up yet (the last
    minutes, or everything while the first roll-up is still running)."""
    w = window(range_, now)
    stop = min(w["end"], w["now"])
    cams = [dict(r) for r in db.query("SELECT id, name, ip, channel, location, status, enabled FROM cameras")]
    agg: dict[int, list[list[float]]] = {}
    inc: dict[int, int] = {}
    idx = {s: i for i, s in enumerate(STATES)}

    def grid(cid: int) -> list[list[float]]:
        return agg.setdefault(cid, [[0.0, 0.0, 0.0, 0.0] for _ in range(w["count"])])

    s0 = math.ceil(w["start"] / SLOT) * SLOT
    until = rollup_until(db)
    cached_end = min(until, stop) if until is not None and until > s0 else s0
    live = [(w["start"], min(s0, stop)), (cached_end, stop)] if cached_end > s0 else [(w["start"], stop)]
    if cached_end > s0:
        for r in db.query(
                "SELECT camera_id, CAST((slot - :g) / :size AS INTEGER) AS bucket, SUM(online_s) AS on_s,"
                " SUM(degraded_s) AS dg_s, SUM(offline_s) AS off_s, SUM(starts) AS starts FROM camera_uptime_slots"
                " WHERE slot >= :a AND slot < :b GROUP BY camera_id, bucket",
                {"g": w["start"], "size": w["bucket"], "a": s0, "b": cached_end}):
            if 0 <= r["bucket"] < w["count"]:
                x = grid(r["camera_id"])[r["bucket"]]
                x[0] += r["on_s"]
                x[1] += r["dg_s"]
                x[2] += r["off_s"]
            inc[r["camera_id"]] = inc.get(r["camera_id"], 0) + r["starts"]
    for a, b in live:
        if b <= a:
            continue
        for r in _camera_agg(db, a, b, w["start"], w["bucket"], max_gap):
            if 0 <= r["bucket"] < w["count"]:
                grid(r["camera_id"])[r["bucket"]][idx[_cam_state(r["status"])]] += r["dur"]
            inc[r["camera_id"]] = inc.get(r["camera_id"], 0) + r["starts"]
    items = []
    for c in cams:
        b = agg.get(c["id"], [[0.0, 0.0, 0.0, 0.0] for _ in range(w["count"])])
        for i, x in enumerate(b):            # whatever no check covers is unknown
            ba = w["start"] + i * w["bucket"]
            length = max(0.0, min(stop, ba + w["bucket"]) - ba)
            x[3] = max(0.0, length - x[0] - x[1] - x[2])
        on, dg, off, unk = (sum(x[k] for x in b) for k in range(4))
        known = on + dg + off
        items.append({**_camera_info(c), "online_s": round(on), "degraded_s": round(dg), "offline_s": round(off),
                      "unknown_s": round(unk), "uptime": round(100.0 * (on + dg) / known, 3) if known > 0 else None,
                      "coverage": round(100.0 * known / (known + unk), 1) if known + unk > 0 else None,
                      "incidents": inc.get(c["id"], 0), "buckets": _compact(b, w)})
    return {**w, "kind": "cameras", "rolled_up_until": until, "items": items}


def camera_detail(db, camera_id: int, range_: str = "24h", now: float | None = None,
                  max_gap: float = MAX_GAP) -> dict[str, Any]:
    w = window(range_, now)
    stop = min(w["end"], w["now"])
    c = db.query_one("SELECT id, name, ip, channel, location, status, enabled FROM cameras WHERE id = ?", (camera_id,))
    if not c:
        raise NotFound(f"camera {camera_id} not found")
    rows = db.query("SELECT ts, status, error FROM camera_history WHERE camera_id = ? AND ts >= ? AND ts < ?"
                    " ORDER BY ts, id", (camera_id, w["start"] - max_gap, stop))
    segs: list[Segment] = []
    offline_rows: list[tuple[float, str | None]] = []       # (effective start, error) of offline checks
    t = w["start"]
    for i, r in enumerate(rows):
        nxt = rows[i + 1]["ts"] if i + 1 < len(rows) else stop
        a, b = max(r["ts"], w["start"]), min(nxt, r["ts"] + max_gap, stop)
        if b <= a:
            continue
        if a > t:
            segs.append((t, a, "unknown"))
        state = _cam_state(r["status"])
        segs.append((a, b, state))
        if state == "offline":
            offline_rows.append((a, r["error"]))
        t = b
    if t < stop:
        segs.append((t, stop, "unknown"))
    segs = _merge(segs)

    def cause(a: float, b: float) -> str | None:
        return next((e for ts, e in offline_rows if a <= ts < b and e), None)
    outages = [{"start": a, "end": b if b < stop - 1e-6 else None, "duration_s": round(b - a), "cause": cause(a, b)}
               for a, b, s in segs if s == "offline"]
    return {**w, "kind": "camera", "item": {**_camera_info(dict(c)), **_stats(segs, w["start"])},
            "buckets": _compact(_buckets(segs, w), w),
            "segments": [[a, b, s] for a, b, s in segs], "outages": outages[-MAX_OUTAGES:][::-1]}


class UptimeRollup:
    """Engine module: keeps camera_uptime_slots up to date. The first run back-fills the whole retained
    history one day at a time, pausing between days so the (busy) host stays responsive."""
    name = "uptime_rollup"

    def __init__(self, db, max_gap: float = MAX_GAP, interval: float = 300.0, pause: float = 0.5) -> None:
        self.db = db
        self.max_gap = max_gap
        self.interval = interval
        self.pause = pause
        self.engine = None
        self.last: dict[str, Any] | None = None

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("uptime_rollup"):
            engine.scheduler.add_job("uptime_rollup", self.run, self.interval, timeout=1800)

    async def stop(self) -> None:
        self.engine = None

    async def run(self) -> dict[str, Any]:
        import asyncio
        chunks = 0
        while True:
            r = await asyncio.to_thread(rollup_cameras, self.db, None, self.max_gap, 1)
            chunks += r["chunks"]
            if r["done"] or not r["chunks"] or self.engine is None:
                break
            await asyncio.sleep(self.pause)
        self.last = {"until": r["until"], "chunks": chunks, "ts": time.time()}
        return self.last
