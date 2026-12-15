"""Person alarm: schedule, confirmation, cool-down, photos, Telegram sendPhoto delivery, API and permissions."""
import asyncio
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from cameras import person_alarm as pa
from database.database import Database
from database.models import SettingsRepo
from tests.conftest import login
from tests.test_notifications import CHAT, TOKEN, _enable_telegram, _nm, _telegram_mock

cv2 = pytest.importorskip("cv2")
np = pytest.importorskip("numpy")


def _jpeg(seed: int = 1) -> bytes:
    rng = np.random.default_rng(seed)
    img = rng.integers(0, 255, (240, 320, 3), dtype=np.uint8)
    return cv2.imencode(".jpg", img)[1].tobytes()


def _local(y, mo, d, hh, mm):
    return time.mktime((y, mo, d, hh, mm, 0, 0, 0, -1))


PERSON = {"x": 0.3, "y": 0.2, "w": 0.2, "h": 0.6, "score": 0.82, "moving": True}


def test_settings_validation():
    s = pa.validate_settings({"enabled": True, "start": "21:30", "end": "06:00", "days": [4, 0, 0], "cameras": [3, 1]})
    assert s["days"] == [0, 4] and s["cameras"] == [1, 3] and s["enabled"] is True
    for bad in ({"start": "25:00"}, {"start": "7:00"}, {"days": [7]}, {"days": [True]}, {"min_score": 0.1},
                {"interval_s": 1}, {"cooldown_s": True}, {"mode": "night"}, {"cameras": [0]}, {"bogus": 1},
                {"start": "22:00", "end": "22:00"}, {"days": []}):
        with pytest.raises(pa.AlarmError):
            pa.validate_settings(bad)
    assert pa.validate_settings({"mode": "always", "days": []})["mode"] == "always"


def test_schedule_window_crosses_midnight():
    # 2026-12-14 is a Monday (tm_wday 0)
    s = pa.validate_settings({"enabled": True, "start": "22:00", "end": "05:00", "days": [0]})
    assert pa.in_window(s, _local(2026, 12, 14, 23, 0))            # Monday night
    assert pa.in_window(s, _local(2026, 12, 15, 2, 0))             # Tuesday early morning belongs to Monday
    assert not pa.in_window(s, _local(2026, 12, 15, 5, 0))         # end is exclusive
    assert not pa.in_window(s, _local(2026, 12, 15, 23, 0))        # Tuesday night not chosen
    assert not pa.in_window(s, _local(2026, 12, 14, 12, 0))
    day = pa.validate_settings({"enabled": True, "start": "08:00", "end": "17:00", "days": [0]})
    assert pa.in_window(day, _local(2026, 12, 14, 8, 0)) and not pa.in_window(day, _local(2026, 12, 14, 17, 0))
    assert pa.in_window({**s, "mode": "always"}, _local(2026, 12, 16, 12, 0))
    assert not pa.in_window({**s, "enabled": False, "mode": "always"}, _local(2026, 12, 14, 23, 0))


def test_qualifying_needs_score_and_movement_or_strength():
    persons = [{"score": 0.55, "moving": False}, {"score": 0.55, "moving": True}, {"score": 0.8, "moving": False},
               {"score": 0.4, "moving": True}, {"score": 0.62, "moving": None}]
    assert [p["score"] for p in pa.qualifying(persons, 0.5)] == [0.55, 0.8, 0.62]


class Fake:
    def __init__(self, results):
        self.results = list(results)
        self.grabs = 0
        self.alerts = []
        self.t = _local(2026, 12, 14, 23, 0)

    async def grab(self, cam):
        self.grabs += 1
        if isinstance(self.results[0], Exception):
            raise self.results.pop(0)
        return _jpeg(self.grabs)

    async def analyze(self, jpeg, key):
        return self.results.pop(0)

    async def notify(self, alert):
        self.alerts.append(alert)
        return {"id": len(self.alerts)}

    async def sleep(self, s):
        self.t += s


def _alarm(tmp_path, fake, db=None):
    db = db or Database(tmp_path / "n.db")
    db.migrate()
    a = pa.PersonAlarm(SettingsRepo(db), cameras=lambda: [], grab=fake.grab, analyze=fake.analyze, notify=fake.notify,
                       photo_dir=tmp_path / "alarms", clock=lambda: fake.t, sleep=fake.sleep)
    (tmp_path / "alarms").mkdir(exist_ok=True)
    return a


CAM = {"id": 7, "name": "GERBANG", "location": "Depan", "status": "online"}


def test_confirmation_cooldown_photo_and_errors(tmp_path):
    hit = {"persons": [PERSON], "infrared": True}
    miss = {"persons": [], "infrared": False}
    fake = Fake([hit, miss,                    # seen once, gone on the second picture -> no alarm
                 hit, hit,                     # confirmed -> alarm with photo
                 hit, hit,                     # inside the cool-down -> nothing
                 OSError("no route")])         # camera error is recorded, not raised
    a = _alarm(tmp_path, fake)
    s = pa.validate_settings({"enabled": True, "mode": "always", "cooldown_s": 300})
    assert asyncio.run(a.check(CAM, s)) is None and a.stats["unconfirmed"] == 1 and not fake.alerts
    assert asyncio.run(a.check(CAM, s)) == {"id": 1}
    alert = fake.alerts[0]
    assert alert.category == "camera.person" and alert.title == "Orang terdeteksi: GERBANG"
    assert "1 orang di GERBANG (Depan)" in alert.message and "82%" in alert.message and "inframerah" in alert.message
    photo = a.photo_path(alert.detail["photo"])
    assert photo and photo.read_bytes()[:2] == b"\xff\xd8" and oct(photo.stat().st_mode & 0o777) == "0o640"
    img = cv2.imdecode(np.frombuffer(photo.read_bytes(), np.uint8), cv2.IMREAD_COLOR)
    x0, y0 = int(0.3 * 320), int(0.2 * 240) + 40                   # the box edge is drawn in magenta (infrared)
    b, g, r = (int(v) for v in img[y0, x0])
    assert r > 150 and b > 150 and g < 120, (b, g, r)
    fake.t += 60
    assert asyncio.run(a.check(CAM, s)) is None and a.stats["cooldown"] == 1 and len(fake.alerts) == 1
    assert asyncio.run(a.check(CAM, s)) is None and "no route" in a.errors[7]["error"]
    assert a.photo_path("../n.db") is None and a.photo_path("x.jpg") is None


def test_wall_cache_is_used_and_confirmation_grabs_fresh(tmp_path):
    fake = Fake([{"persons": [PERSON]}, {"persons": [PERSON]}])
    a = _alarm(tmp_path, fake)
    a.cached = lambda cid, age: _jpeg(99)
    s = pa.validate_settings({"enabled": True, "mode": "always"})
    asyncio.run(a.check(CAM, s))
    assert fake.grabs == 1 and len(fake.alerts) == 1               # first picture from the wall, second fresh


def test_photo_purge(tmp_path):
    a = _alarm(tmp_path, Fake([]))
    now = time.time()
    a.clock = lambda: now
    names = [a.save_photo(b"\xff\xd8x", 1, now - i) for i in range(5)]
    old = tmp_path / "alarms" / names[-1]
    import os
    os.utime(old, (now - 40 * 86400, now - 40 * 86400))
    (tmp_path / "alarms" / "keep-me.txt").write_text("not ours")
    assert a.purge_photos() == 1 and not old.exists() and (tmp_path / "alarms" / "keep-me.txt").exists()


def test_alarm_photo_is_sent_with_sendphoto(tmp_path):
    seen = []
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([], seen))
    _enable_telegram(nm, secrets)
    (tmp_path / "alarms").mkdir()
    (tmp_path / "alarms" / "20261214-230000-c7-abcdef.jpg").write_bytes(b"\xff\xd8JPEGDATA")
    nm.photo_resolver = lambda n: tmp_path / "alarms" / n if n == "20261214-230000-c7-abcdef.jpg" else None
    from notifications.rules import Alert, rule_for
    alert = Alert("camera.person", "warning", "Orang terdeteksi: GERBANG", "1 orang di GERBANG", "person_alarm",
                  "person:7", {"camera_id": 7, "photo": "20261214-230000-c7-abcdef.jpg"})
    asyncio.run(nm.notify(alert))
    for ip in ("192.168.1.1", "192.168.1.2", "192.168.1.3"):           # three ordinary alerts -> one digest
        asyncio.run(nm.notify(rule_for("network.gateway_down", {"ip": ip})))
    res = asyncio.run(nm.deliver_due())
    assert res["sent"] == 4
    paths = [r.url.path for r in seen]
    assert paths == [f"/bot{TOKEN}/sendPhoto", f"/bot{TOKEN}/sendMessage"]
    body = seen[0].content
    assert b'name="chat_id"' in body and CHAT.encode() in body and b"JPEGDATA" in body
    assert "Orang terdeteksi: GERBANG".encode() in body

    # photo gone (purged): falls back to the text message instead of failing
    seen.clear()
    asyncio.run(nm.notify(Alert("camera.person", "warning", "Orang terdeteksi: GUDANG", "x", "person_alarm", "person:8",
                                {"camera_id": 8, "photo": "20261214-230001-c8-abcdef.jpg"})))
    asyncio.run(nm.deliver_due())
    assert [r.url.path for r in seen] == [f"/bot{TOKEN}/sendMessage"]


def test_alarm_api(settings, monkeypatch):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)
        st = client.get("/api/alarm/status").json()
        assert st["settings"]["enabled"] is False and st["telegram"]["configured"] is False and len(st["days"]) == 7
        assert client.put("/api/alarm/settings", json={"start": "99:00"}).status_code == 400
        r = client.put("/api/alarm/settings", json={"enabled": True, "start": "21:00", "end": "05:30", "days": [0, 1]})
        assert r.status_code == 200 and r.json()["start"] == "21:00"
        assert client.get("/api/alarm/status").json()["settings"]["end"] == "05:30"
        # disarm before adding a camera: the background loop must never reach a real camera from the tests
        assert client.put("/api/alarm/settings", json={"enabled": False}).status_code == 200

        cam = client.post("/api/cameras", json={"name": "GERBANG", "ip": "192.168.1.23"}).json()
        alarm = app.state.person_alarm

        async def grab(c):
            return _jpeg(5)

        async def analyze(j, key):
            return {"persons": [PERSON], "infrared": False, "ms": 12.0}
        monkeypatch.setattr(alarm, "grab", grab)
        monkeypatch.setattr(alarm, "analyze", analyze)
        out = client.post("/api/alarm/test", json={"camera_id": cam["id"]}).json()
        assert out["persons"] == 1 and out["telegram"] is None and out["image"].startswith("/9j/")
        out = client.post("/api/alarm/test", json={"camera_id": cam["id"], "send": True}).json()
        assert out["telegram"]["ok"] is False and "not configured" in out["telegram"]["detail"]
        assert client.post("/api/alarm/test", json={"camera_id": 9999}).status_code == 404

        # a real alarm through the running app: notification + photo served to cameras.live users
        row = client.portal.call(alarm._raise, {**cam, "location": ""}, _jpeg(6), [PERSON], False, time.time())
        ev = client.get("/api/alarm/events").json()
        assert ev[0]["id"] == row["id"] and ev[0]["photo_available"] and ev[0]["camera"] == "GERBANG"
        ph = client.get(f"/api/alarm/photo/{ev[0]['photo']}")
        assert ph.status_code == 200 and ph.headers["content-type"] == "image/jpeg"
        assert client.get("/api/alarm/photo/..%2Fnexus.db").status_code == 404
        actions = [a["action"] for a in app.state.engine.db.query("SELECT action FROM audit_logs WHERE action LIKE 'alarm.%'")]
        assert actions.count("alarm.settings") == 3 and actions.count("alarm.test") == 2

    with TestClient(app) as viewer:
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/alarm/status").status_code == 200
        assert viewer.get("/api/alarm/events").status_code == 200
        assert viewer.put("/api/alarm/settings", json={"enabled": False}).status_code == 403
        assert viewer.post("/api/alarm/test", json={"camera_id": 1}).status_code == 403
        assert viewer.get(f"/api/alarm/photo/{ev[0]['photo']}").status_code == 200      # viewers have cameras.live
    with TestClient(app) as anon:
        assert anon.get("/api/alarm/status").status_code == 401
        assert anon.get(f"/api/alarm/photo/{ev[0]['photo']}").status_code == 401


def test_alarm_album_to_telegram(settings, monkeypatch):
    """'Uji & kirim ke Telegram': every watched camera, albums of 10 to the notification chat + extra chats."""
    from app import create_app
    from notifications.telegram_bot import SETTINGS_KEY
    from notifications import channels as ch
    import api.alarm_api as alarm_api
    monkeypatch.setattr(alarm_api, "ALBUM_GAP_S", 0)
    app = create_app(settings)
    seen = []
    with TestClient(app) as client:
        login(client, app)
        nm = app.state.notifications
        nm.transport = _telegram_mock([], seen)
        assert client.post("/api/alarm/test-telegram").status_code in (409, 503)   # nothing set up yet
        ids = [client.post("/api/cameras", json={"name": f"CAM {i:02d}", "ip": f"192.168.77.{i + 1}"}).json()["id"]
               for i in range(13)]
        alarm = app.state.person_alarm

        async def grab(c):
            if c["name"] == "CAM 03":
                raise OSError("camera unreachable")
            return _jpeg(c["id"])

        async def analyze(j, key):
            return {"persons": [PERSON], "infrared": False, "ms": 5.0}
        monkeypatch.setattr(alarm, "grab", grab)
        monkeypatch.setattr(alarm, "analyze", analyze)
        r = client.post("/api/alarm/test-telegram")
        assert r.status_code == 409 and "not configured" in r.json()["detail"]

        nm.secrets.set(ch.SECRET_NAMES["telegram"], TOKEN)
        nm.update_settings({"channels": {"telegram": {"enabled": True, "chat_id": CHAT}}})
        app.state.telegram_bot.repo.set(SETTINGS_KEY, {"enabled": False, "extra_chat_ids": ["1000000001", CHAT]})
        out = client.post("/api/alarm/test-telegram").json()
        assert [c["camera"] for c in out["cameras"]] == [f"CAM {i:02d}" for i in range(13)]
        assert out["skipped_over_max"] == 0
        bad = [c for c in out["cameras"] if not c["ok"]]
        assert len(bad) == 1 and bad[0]["camera"] == "CAM 03" and "unreachable" in bad[0]["error"]
        assert all(c["image"].startswith("/9j/") and c["persons"] == 1 for c in out["cameras"] if c["ok"])
        assert [t["chat_id"] for t in out["telegram"]] == [CHAT, "1000000001"] and all(t["ok"] for t in out["telegram"])
        assert all(t["albums"] == 2 and t["sent"] == 2 for t in out["telegram"])
        assert [q.url.path for q in seen] == [f"/bot{TOKEN}/sendMediaGroup"] * 4      # 12 photos = 10 + 2, two chats

        def media(req):
            return json.loads(req.content.split(b'name="media"\r\n\r\n')[1].split(b"\r\n--")[0])
        assert b"1000000001" in seen[2].content and seen[2].content.count(b"image/jpeg") == 10
        first, second = media(seen[0]), media(seen[1])
        assert len(first) == 10 and len(second) == 2 and first[0]["media"] == "attach://p0"
        assert first[0]["caption"].startswith("UJI alarm orang") and "album 1/2" in first[0]["caption"]
        assert "12 kamera, 1 gagal" in first[0]["caption"] and first[1]["caption"] == "CAM 01: 1 orang terdeteksi"
        assert "album 2/2" in second[0]["caption"] and second[0]["caption"].endswith("CAM 11: 1 orang terdeteksi")
        assert app.state.engine.db.query("SELECT COUNT(*) n FROM notifications WHERE category='camera.person'")[0]["n"] == 0

        # a Telegram refusal is reported per chat, not as a failed request
        seen.clear()
        nm.transport = _telegram_mock([(400, {"ok": False, "description": "Bad Request: chat not found"})], seen)
        out = client.post("/api/alarm/test-telegram").json()
        assert [t["ok"] for t in out["telegram"]] == [False, True] and "chat not found" in out["telegram"][0]["detail"]
        assert out["telegram"][0]["sent"] == 0 and len(seen) == 3          # the bad chat is not tried again for album 2

        # flood limit on album 2: waits retry_after once, then succeeds
        seen.clear()
        nm.transport = _telegram_mock([(200, {"ok": True, "result": []}),
                                       (429, {"ok": False, "description": "Too Many Requests", "parameters": {"retry_after": 0}})], seen)
        out = client.post("/api/alarm/test-telegram").json()
        assert all(t["ok"] for t in out["telegram"]) and len(seen) == 5
        assert TOKEN not in json.dumps(out)
        assert ids
    with TestClient(app) as viewer:
        login(viewer, app, username="viewer2", role="viewer")
        assert viewer.post("/api/alarm/test-telegram").status_code == 403


def test_send_album_single_photo_and_limits():
    from notifications.channels import ChannelError, TelegramChannel
    seen = []
    tc = TelegramChannel(TOKEN, CHAT, transport=_telegram_mock([], seen))
    asyncio.run(tc.send_album([(b"\xff\xd8A", "satu")]))
    assert seen[0].url.path.endswith("/sendPhoto")
    with pytest.raises(ChannelError):
        asyncio.run(tc.send_album([]))
    with pytest.raises(ChannelError):
        asyncio.run(tc.send_album([(b"x", "c")] * 11))


def test_bot_alarm_command_switches_the_real_alarm(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app):
        bot, alarm = app.state.telegram_bot, app.state.person_alarm
        assert alarm.settings()["enabled"] is False
        out = asyncio.run(bot.cmd_alarm("1001", "on"))
        assert out.startswith("✅ Alarm orang dinyalakan") and alarm.settings()["enabled"] is True
        assert asyncio.run(bot.cmd_alarm("1001", "off")).startswith("✅ Alarm orang dimatikan")
        assert alarm.settings()["enabled"] is False
        row = app.state.engine.db.query_one("SELECT username, success FROM audit_logs WHERE action = 'alarm.settings'"
                                            " ORDER BY id DESC LIMIT 1")
        assert row["username"] == "telegram:1001" and row["success"]


def test_bot_laporan_sends_a_real_report(settings):
    """/laporan through the real ReportScheduler: a daily PDF to the asking chat, recorded in the history."""
    from app import create_app
    from notifications import channels as ch
    app = create_app(settings)
    seen = []
    with TestClient(app):
        nm = app.state.notifications
        nm.transport = _telegram_mock([], seen)
        nm.secrets.set(ch.SECRET_NAMES["telegram"], TOKEN)
        nm.update_settings({"channels": {"telegram": {"enabled": False, "chat_id": CHAT}}})
        target = ch.TelegramChannel(TOKEN, "1000000001", transport=nm.transport)
        entry = asyncio.run(app.state.report_schedule.send_daily_to(target, "today", None, "telegram:1000000001"))
        assert entry["ok"], entry
        assert [r.url.path for r in seen] == [f"/bot{TOKEN}/sendDocument"]
        assert b"1000000001" in seen[0].content and b"%PDF" in seen[0].content
        hist = app.state.report_schedule.status()["history"][0]
        assert hist["trigger"] == "telegram" and hist["by"] == "telegram:1000000001"
        assert hist["end"] - hist["start"] < 86400 + 3600
        entry = asyncio.run(app.state.report_schedule.send_daily_to(target, "yesterday", "xlsx"))
        assert entry["ok"] and entry["file"].endswith(".xlsx") and entry["end"] - entry["start"] >= 82800
