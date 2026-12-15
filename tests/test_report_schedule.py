"""Scheduled reports -> Telegram: validation, slot/period maths, due/retry/missed logic, sendDocument payload, API."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from database.models import SettingsRepo
from reports import report_schedule as rs
from tests.conftest import login
from tests.test_notifications import CHAT, TOKEN, _enable_telegram, _nm, _telegram_mock


def _local(y, mo, d, hh=0, mm=0):
    return time.mktime((y, mo, d, hh, mm, 0, 0, 0, -1))


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def test_settings_validation():
    s = rs.validate_settings({"enabled": True, "sections": ["cctv", "overview", "cctv"], "time": "06:30"})
    assert s["sections"] == ["overview", "cctv"] and s["time"] == "06:30" and s["format"] == "pdf"
    for bad in ({"frequency": "hourly"}, {"time": "7:00"}, {"time": "24:00"}, {"time": "07:60"}, {"weekday": 7},
                {"monthday": 29}, {"monthday": True}, {"sections": []}, {"sections": ["bogus"]}, {"format": "csv"},
                {"enabled": "yes"}, {"bogus": 1}):
        with pytest.raises(rs.ScheduleError):
            rs.validate_settings(bad)


def test_slots_and_periods():
    # 2026-12-15 is a Tuesday (tm_wday 1)
    daily = rs.validate_settings({"frequency": "daily", "time": "07:00"})
    now = _local(2026, 12, 15, 6, 59)
    assert rs.last_slot(daily, now) == _local(2026, 12, 14, 7)
    assert rs.next_slot(daily, now) == _local(2026, 12, 15, 7)
    assert rs.last_slot(daily, _local(2026, 12, 15, 7)) == _local(2026, 12, 15, 7)         # inclusive
    assert rs.next_slot(daily, _local(2026, 12, 15, 7)) == _local(2026, 12, 16, 7)         # strictly after
    assert rs.period_for(daily, _local(2026, 12, 15, 7)) == (_local(2026, 12, 14), _local(2026, 12, 15))

    weekly = rs.validate_settings({"frequency": "weekly", "weekday": 0, "time": "08:00"})       # Mondays
    assert rs.last_slot(weekly, _local(2026, 12, 15, 12)) == _local(2026, 12, 14, 8)
    assert rs.next_slot(weekly, _local(2026, 12, 15, 12)) == _local(2026, 12, 21, 8)
    assert rs.last_slot(weekly, _local(2026, 12, 14, 7, 59)) == _local(2026, 12, 7, 8)
    assert rs.period_for(weekly, _local(2026, 12, 14, 8)) == (_local(2026, 12, 7), _local(2026, 12, 14))

    monthly = rs.validate_settings({"frequency": "monthly", "monthday": 1, "time": "06:00"})
    assert rs.last_slot(monthly, _local(2026, 12, 15)) == _local(2026, 12, 1, 6)
    assert rs.next_slot(monthly, _local(2026, 12, 15)) == _local(2027, 1, 1, 6)             # across the year
    assert rs.last_slot(monthly, _local(2027, 1, 1, 5)) == _local(2026, 12, 1, 6)
    assert rs.period_for(monthly, _local(2027, 1, 1, 6)) == (_local(2026, 12, 1), _local(2027, 1, 1))
    assert rs.period_for(monthly, _local(2026, 3, 1, 6)) == (_local(2026, 2, 1), _local(2026, 3, 1))
    m28 = rs.validate_settings({"frequency": "monthly", "monthday": 28, "time": "23:59"})
    assert rs.next_slot(m28, _local(2026, 2, 28, 23, 59)) == _local(2026, 3, 28, 23, 59)


def _scheduler(tmp_path, responses, seen, t, audit=None):
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock(responses, seen))
    _enable_telegram(nm, secrets)
    clock = Clock(t)
    sch = rs.ReportScheduler(db, SettingsRepo(db), channel=lambda: nm.channel("telegram"), audit=audit,
                             hostname="nexus-test", clock=clock)
    return sch, clock, db


def test_due_send_payload_and_no_duplicates(tmp_path):
    seen, audits = [], []
    sch, clock, db = _scheduler(tmp_path, [], seen, _local(2026, 12, 15, 6), audit=lambda *a, **k: audits.append((a, k)))
    sch.update_settings({"enabled": True, "time": "07:00", "sections": ["overview", "devices"]})
    assert asyncio.run(sch.tick()) is None and not seen                       # enabling never sends retroactively
    assert sch.status()["next_run"] == _local(2026, 12, 15, 7)

    clock.t = _local(2026, 12, 15, 7, 0)
    entry = asyncio.run(sch.tick())
    assert entry["ok"] and entry["file"] == "nexus-laporan-20261214-20261214.pdf" and entry["bytes"] > 1000
    assert (entry["start"], entry["end"]) == (_local(2026, 12, 14), _local(2026, 12, 15))
    assert [r.url.path for r in seen] == [f"/bot{TOKEN}/sendDocument"]
    body = seen[0].content
    assert CHAT.encode() in body and b"%PDF-" in body and b'filename="nexus-laporan-20261214-20261214.pdf"' in body
    assert "Laporan NEXUS harian — nexus-test".encode() in body and "Periode: 14/12/2026 00:00".encode() in body
    assert TOKEN.encode() not in body

    clock.t += 60
    assert asyncio.run(sch.tick()) is None and len(seen) == 1                # same slot is never sent twice
    assert audits and audits[0][0][0] == "report.schedule.send" and audits[0][1]["success"] is True
    hist = sch.status()["history"]
    assert len(hist) == 1 and hist[0]["trigger"] == "schedule"


def test_retry_then_give_up_and_missed_slot(tmp_path):
    seen = []
    fail = (500, {"ok": False, "description": "Internal Server Error"})
    sch, clock, db = _scheduler(tmp_path, [fail] * 5, seen, _local(2026, 12, 15, 6))
    sch.update_settings({"enabled": True, "time": "07:00", "format": "xlsx", "sections": ["overview"]})
    clock.t = _local(2026, 12, 15, 7, 1)
    e1 = asyncio.run(sch.tick())
    assert e1["ok"] is False and "Internal Server Error" in e1["detail"] and TOKEN not in e1["detail"]
    st = sch.status()
    assert st["retry"]["attempts"] == 1 and st["retry"]["next_try"] == clock.t + rs.RETRY_S
    clock.t += 60
    assert asyncio.run(sch.tick()) is None                                    # waits for next_try
    for _ in range(rs.MAX_ATTEMPTS - 1):
        clock.t += rs.RETRY_S
        assert asyncio.run(sch.tick())["ok"] is False
    assert len(seen) == rs.MAX_ATTEMPTS and sch.status()["retry"] is None      # gave up on this slot
    clock.t += rs.RETRY_S
    assert asyncio.run(sch.tick()) is None and len(seen) == rs.MAX_ATTEMPTS
    assert b"spreadsheetml" in seen[0].content                                 # xlsx media type

    # NEXUS was down for the whole next slot window: recorded as missed, nothing sent days late
    clock.t = _local(2026, 12, 16, 7) + rs.CATCH_UP_S + 60
    e = asyncio.run(sch.tick())
    assert e["missed"] and e["ok"] is False and len(seen) == rs.MAX_ATTEMPTS


def test_catch_up_within_window(tmp_path):
    seen = []
    sch, clock, db = _scheduler(tmp_path, [], seen, _local(2026, 12, 15, 6))
    sch.update_settings({"enabled": True, "time": "07:00", "sections": ["overview"]})
    clock.t = _local(2026, 12, 15, 9, 30)                                     # NEXUS restarted 2.5 h late
    assert asyncio.run(sch.tick())["ok"] and len(seen) == 1


def test_disabled_and_unconfigured(tmp_path):
    seen = []
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([], seen))
    clock = Clock(_local(2026, 12, 15, 6))
    sch = rs.ReportScheduler(db, SettingsRepo(db), channel=lambda: nm.channel("telegram"), clock=clock)
    clock.t = _local(2026, 12, 15, 8)
    assert asyncio.run(sch.tick()) is None                                    # disabled by default
    e = asyncio.run(sch.send_now("admin"))
    assert e["ok"] is False and "not configured" in e["detail"] and e["by"] == "admin" and not seen


def test_schedule_api(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)
        st = client.get("/api/reports/schedule").json()
        assert st["settings"]["enabled"] is False and st["telegram"]["configured"] is False and st["history"] == []
        assert client.put("/api/reports/schedule", json={"time": "25:00"}).status_code == 422
        assert client.put("/api/reports/schedule", json={"bogus": 1}).status_code == 422
        r = client.put("/api/reports/schedule", json={"enabled": True, "frequency": "weekly", "weekday": 4,
                                                      "time": "06:15", "sections": ["overview", "security"]})
        assert r.status_code == 200
        body = r.json()
        assert body["settings"]["weekday"] == 4 and body["next_run"] > time.time()
        assert time.localtime(body["next_run"]).tm_wday == 4 and time.strftime("%H:%M", time.localtime(body["next_run"])) == "06:15"
        e = client.post("/api/reports/schedule/send").json()
        assert e["ok"] is False and "not configured" in e["detail"] and e["trigger"] == "manual"
        assert client.get("/api/reports/schedule").json()["history"][0]["trigger"] == "manual"
        assert client.put("/api/reports/schedule", json={"enabled": False}).status_code == 200
        actions = [a["action"] for a in app.state.engine.db.query("SELECT action FROM audit_logs WHERE action LIKE 'report.schedule%'")]
        assert actions.count("report.schedule") == 2 and actions.count("report.schedule.send") == 1

    with TestClient(app) as viewer:
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/reports/schedule").status_code == 403
        assert viewer.put("/api/reports/schedule", json={"enabled": True}).status_code == 403
        assert viewer.post("/api/reports/schedule/send").status_code == 403
    with TestClient(app) as anon:
        assert anon.get("/api/reports/schedule").status_code == 401


def test_manual_send_covers_last_complete_period(tmp_path):
    seen = []
    sch, clock, db = _scheduler(tmp_path, [], seen, _local(2026, 12, 15, 4))
    sch.update_settings({"time": "07:00", "sections": ["overview"]})          # schedule disabled: manual still works
    e = asyncio.run(sch.send_now("admin"))
    assert e["ok"] and (e["start"], e["end"]) == (_local(2026, 12, 14), _local(2026, 12, 15))
    assert sch.status()["manual_period"] == {"start": _local(2026, 12, 14), "end": _local(2026, 12, 15)}
    assert len(seen) == 1 and asyncio.run(sch.tick()) is None
