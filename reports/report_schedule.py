"""Scheduled reports: build a report on a fixed schedule and send it to Telegram as a document.

Periods are whole local calendar days, so every run covers exactly the same span as the matching manual export:
  daily   -> yesterday 00:00 .. today 00:00
  weekly  -> the 7 days before the run day
  monthly -> the previous calendar month
A run is due when its slot (the configured time on the configured day) has passed and was not sent yet. A slot that
was missed while NEXUS was stopped is still sent if NEXUS comes back within CATCH_UP_S; older slots are skipped and
recorded as missed (never sent days late with a surprising period). Failed sends are retried RETRY_S apart, at most
MAX_ATTEMPTS times per slot. Nothing is sent until an administrator enables the schedule.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import time
from typing import Any, Awaitable, Callable

from reports.exporters import render
from reports.report_builder import SECTIONS, ReportBuilder, fmt_ts

log = logging.getLogger("nexus.report_schedule")

SETTINGS_KEY = "reports.schedule"
STATE_KEY = "reports.schedule.state"
FREQUENCIES = ("daily", "weekly", "monthly")
FORMATS = ("pdf", "xlsx")
DEFAULTS: dict[str, Any] = {"enabled": False, "frequency": "daily", "time": "07:00", "weekday": 0, "monthday": 1,
                            "sections": ["overview", "devices", "cctv", "notifications"], "format": "pdf"}
CATCH_UP_S = 6 * 3600
RETRY_S = 600
MAX_ATTEMPTS = 3
HISTORY = 30
CHECK_S = 30
FREQ_LABEL = {"daily": "harian", "weekly": "mingguan", "monthly": "bulanan"}
DAY_NAMES = ["Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu"]


class ScheduleError(ValueError):
    pass


def validate_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ScheduleError("settings must be an object")
    out = dict(current or DEFAULTS)
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise ScheduleError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    out.update(raw)
    if not isinstance(out["enabled"], bool):
        raise ScheduleError("enabled must be true or false")
    if out["frequency"] not in FREQUENCIES:
        raise ScheduleError("frequency must be daily, weekly or monthly")
    t = out["time"]
    if not isinstance(t, str) or len(t) != 5 or t[2] != ":" or not (t[:2].isdigit() and t[3:].isdigit()) \
            or int(t[:2]) > 23 or int(t[3:]) > 59:
        raise ScheduleError("time must be HH:MM (00:00-23:59)")
    for key, lo, hi in (("weekday", 0, 6), ("monthday", 1, 28)):
        v = out[key]
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise ScheduleError(f"{key} must be a whole number {lo}-{hi}")
    secs = out["sections"]
    if not isinstance(secs, list) or not secs:
        raise ScheduleError("choose at least one report section")
    if any(s not in SECTIONS for s in secs):
        raise ScheduleError("unknown report section")
    out["sections"] = [k for k in SECTIONS if k in secs]          # canonical order, no duplicates
    if out["format"] not in FORMATS:
        raise ScheduleError("format must be pdf or xlsx")
    return out


def _midnight(ts: float) -> float:
    lt = time.localtime(ts)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))


def _add_days(midnight: float, days: int) -> float:
    """Local midnight `days` calendar days later (safe across DST)."""
    lt = time.localtime(midnight + days * 86400 + 12 * 3600)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))


def _month_start(year: int, month: int) -> float:
    while month < 1:
        month, year = month + 12, year - 1
    while month > 12:
        month, year = month - 12, year + 1
    return time.mktime((year, month, 1, 0, 0, 0, 0, 0, -1))


def _at(midnight: float, hhmm: str) -> float:
    lt = time.localtime(midnight)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, int(hhmm[:2]), int(hhmm[3:]), 0, 0, 0, -1))


def last_slot(s: dict[str, Any], now: float) -> float:
    """The most recent scheduled moment at or before `now`."""
    day = _midnight(now)
    if s["frequency"] == "daily":
        for back in range(0, 3):
            slot = _at(_add_days(day, -back), s["time"])
            if slot <= now:
                return slot
    elif s["frequency"] == "weekly":
        for back in range(0, 15):
            d = _add_days(day, -back)
            if time.localtime(d).tm_wday == s["weekday"]:
                slot = _at(d, s["time"])
                if slot <= now:
                    return slot
    else:
        lt = time.localtime(now)
        for back in range(0, 3):
            d = _month_start(lt.tm_year, lt.tm_mon - back)
            d = _add_days(d, s["monthday"] - 1)
            slot = _at(d, s["time"])
            if slot <= now:
                return slot
    raise AssertionError("no slot found")       # unreachable for validated settings


def next_slot(s: dict[str, Any], now: float) -> float:
    """The first scheduled moment strictly after `now`."""
    day = _midnight(now)
    if s["frequency"] == "monthly":
        lt = time.localtime(now)
        for ahead in range(0, 3):
            slot = _at(_add_days(_month_start(lt.tm_year, lt.tm_mon + ahead), s["monthday"] - 1), s["time"])
            if slot > now:
                return slot
    else:
        for ahead in range(0, 9):
            d = _add_days(day, ahead)
            if s["frequency"] == "weekly" and time.localtime(d).tm_wday != s["weekday"]:
                continue
            slot = _at(d, s["time"])
            if slot > now:
                return slot
    raise AssertionError("no next slot found")


def period_for(s: dict[str, Any], slot: float) -> tuple[float, float]:
    """The report span for a slot: whole local days before the slot's day."""
    end = _midnight(slot)
    if s["frequency"] == "daily":
        return _add_days(end, -1), end
    if s["frequency"] == "weekly":
        return _add_days(end, -7), end
    lt = time.localtime(slot)
    return _month_start(lt.tm_year, lt.tm_mon - 1), _month_start(lt.tm_year, lt.tm_mon)


def caption(report, s: dict[str, Any], hostname: str) -> str:
    """Short Telegram caption: title, period, and the overview numbers (all from the report itself)."""
    lines = [f"Laporan NEXUS {FREQ_LABEL[s['frequency']]} — {hostname}",
             f"Periode: {fmt_ts(report.start)} s/d {fmt_ts(report.end)}"]
    for sec in report.sections:
        if sec.summary:
            lines.append("")
            lines.append(sec.title)
            lines.extend(f"• {k}: {v}" for k, v in sec.summary[:6])
        if sum(len(x) + 1 for x in lines) > 900:
            break
    text = "\n".join(lines)
    return text if len(text) <= 1000 else text[:997] + "…"


class ReportScheduler:
    name = "report_schedule"

    def __init__(self, db, settings_repo, channel: Callable[[], Any], audit: Callable[..., Any] | None = None,
                 hostname: str | None = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep) -> None:
        self.db = db
        self.repo = settings_repo
        self.channel = channel              # () -> TelegramChannel (raises ChannelError if not configured)
        self.audit = audit
        self.hostname = hostname or socket.gethostname()
        self.clock = clock
        self.sleep = sleep
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------ settings / state
    def settings(self) -> dict[str, Any]:
        try:
            return validate_settings(self.repo.get(SETTINGS_KEY) or {}, DEFAULTS)
        except ScheduleError:
            log.warning("stored report schedule is invalid; using defaults (disabled)")
            return dict(DEFAULTS)

    def state(self) -> dict[str, Any]:
        st = self.repo.get(STATE_KEY) or {}
        return {"last_slot": st.get("last_slot"), "attempts": int(st.get("attempts") or 0),
                "next_try": st.get("next_try"), "history": list(st.get("history") or [])}

    def _save_state(self, st: dict[str, Any]) -> None:
        st["history"] = st["history"][:HISTORY]
        self.repo.set(STATE_KEY, st)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        old = self.settings()
        new = validate_settings(raw, old)
        self.repo.set(SETTINGS_KEY, new)
        timing = ("enabled", "frequency", "time", "weekday", "monthday")
        if any(old[k] != new[k] for k in timing):
            # a slot that already passed when the schedule was (re)set is not sent retroactively
            st = self.state()
            st.update(last_slot=last_slot(new, self.clock()), attempts=0, next_try=None)
            self._save_state(st)
        return new

    def status(self) -> dict[str, Any]:
        s, st, now = self.settings(), self.state(), self.clock()
        nxt = next_slot(s, now) if s["enabled"] else None
        upcoming = period_for(s, nxt or next_slot(s, now))
        return {"settings": s, "running": bool(self._task and not self._task.done()),
                "next_run": nxt, "next_period": {"start": upcoming[0], "end": upcoming[1]},
                "manual_period": dict(zip(("start", "end"), period_for(s, now))),
                "retry": {"attempts": st["attempts"], "next_try": st["next_try"]} if st["attempts"] else None,
                "history": st["history"]}

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self._task = asyncio.create_task(self._run(), name="report_schedule")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def _run(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:                       # never let the loop die
                log.exception("report schedule tick failed")
            await self.sleep(CHECK_S)

    async def tick(self) -> dict[str, Any] | None:
        """Send the current slot's report if it is due. Returns the history entry when something happened."""
        s = await asyncio.to_thread(self.settings)
        if not s["enabled"]:
            return None
        now = self.clock()
        slot = last_slot(s, now)
        st = await asyncio.to_thread(self.state)
        if st["last_slot"] is not None and st["last_slot"] >= slot:
            return None
        if st["next_try"] and now < st["next_try"]:
            return None
        if now - slot > CATCH_UP_S:
            entry = {"ts": now, "slot": slot, "ok": False, "trigger": "schedule",
                     "detail": "terlewat: NEXUS tidak berjalan pada jadwal ini", "missed": True}
            st.update(last_slot=slot, attempts=0, next_try=None)
            st["history"].insert(0, entry)
            await asyncio.to_thread(self._save_state, st)
            log.warning("scheduled report for %s skipped: more than %d h late", fmt_ts(slot), CATCH_UP_S // 3600)
            return entry
        entry = await self.send(s, slot, trigger="schedule")
        st = await asyncio.to_thread(self.state)
        if entry["ok"] or st["attempts"] + 1 >= MAX_ATTEMPTS:
            st.update(last_slot=slot, attempts=0, next_try=None)
        else:
            st.update(attempts=st["attempts"] + 1, next_try=now + RETRY_S)
        st["history"].insert(0, entry)
        await asyncio.to_thread(self._save_state, st)
        return entry

    async def send_now(self, by: str) -> dict[str, Any]:
        """Manual send of the most recent complete period (e.g. daily: yesterday), using the saved settings."""
        s = await asyncio.to_thread(self.settings)
        entry = await self.send(s, self.clock(), trigger="manual", by=by)
        st = await asyncio.to_thread(self.state)
        st["history"].insert(0, entry)
        await asyncio.to_thread(self._save_state, st)
        return entry

    async def send_daily_to(self, ch, which: str = "yesterday", fmt: str | None = None,
                            by: str = "") -> dict[str, Any]:
        """A daily report for one chat (Telegram /laporan): yesterday (whole day) or today so far, using the saved
        sections and format. Recorded in the schedule history with trigger 'telegram'."""
        s = await asyncio.to_thread(self.settings)
        if fmt is not None and fmt not in FORMATS:
            raise ScheduleError("format must be pdf or xlsx")
        now = self.clock()
        today = _midnight(now)
        period = (today, now) if which == "today" else (_add_days(today, -1), today)
        entry = await self.send({**s, "frequency": "daily", "format": fmt or s["format"]}, now, trigger="telegram",
                                by=by, channel=ch, period=period)
        st = await asyncio.to_thread(self.state)
        st["history"].insert(0, entry)
        await asyncio.to_thread(self._save_state, st)
        return entry

    async def send(self, s: dict[str, Any], slot: float, trigger: str, by: str = "", channel=None,
                   period: tuple[float, float] | None = None) -> dict[str, Any]:
        start, end = period or period_for(s, slot)
        entry: dict[str, Any] = {"ts": self.clock(), "slot": slot, "start": start, "end": end, "trigger": trigger,
                                 "format": s["format"], "sections": s["sections"], "ok": False}
        if by:
            entry["by"] = by
        async with self._lock:
            t0 = time.perf_counter()
            try:
                ch = channel or await asyncio.to_thread(self.channel)
                rep = await asyncio.to_thread(ReportBuilder(self.db, clock=self.clock).build, s["sections"], start, end,
                                              "jadwal otomatis" if trigger == "schedule" else by)
                content, filename, media = await asyncio.to_thread(render, rep, s["format"])
                res = await ch.send_document(content, filename, caption(rep, s, self.hostname), media)
                entry.update(ok=True, detail=res.detail, file=filename, bytes=len(content))
            except Exception as exc:                  # ChannelError, report errors: recorded, never raised
                entry["detail"] = f"{type(exc).__name__}: {exc}"[:300]
            entry["seconds"] = round(time.perf_counter() - t0, 2)
        (log.info if entry["ok"] else log.warning)("report %s (%s, %s – %s): %s", "sent" if entry["ok"] else "failed",
                                                   trigger, fmt_ts(start), fmt_ts(end), entry["detail"])
        if self.audit and trigger == "schedule":   # manual sends are audited by the API with the user's IP
            try:
                await asyncio.to_thread(self.audit, "report.schedule.send", target=s["format"],
                                        detail={k: entry.get(k) for k in ("trigger", "start", "end", "sections",
                                                                          "bytes", "detail")},
                                        username="(jadwal)", success=entry["ok"])
            except Exception:
                log.exception("could not audit scheduled report")
        return entry
