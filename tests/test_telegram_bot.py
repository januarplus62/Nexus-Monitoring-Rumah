"""Telegram Command Center: authorisation, read-only commands, photos, stale/rate limits, daily briefing, API."""
import asyncio
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from notifications.channels import SECRET_NAMES
from notifications.telegram_bot import (STATE_KEY, BotError, Sources, TelegramBot, parse_commands,
                                        validate_settings)
from tests.conftest import login

TOKEN = "123456:" + "A" * 35
OWNER = "1001"


class Repo:
    def __init__(self):
        self.data = {}

    def get(self, key, default=None):
        return json.loads(json.dumps(self.data[key])) if key in self.data else default

    def set(self, key, value):
        self.data[key] = json.loads(json.dumps(value))


class Secrets:
    def get(self, name):
        return TOKEN if name == SECRET_NAMES["telegram"] else None


class FakeTelegram:
    """api.telegram.org stand-in: records every call; getUpdates serves queued updates once."""

    def __init__(self):
        self.calls = []
        self.queue = []
        self.next_id = 1

    def push(self, chat_id, text, age=0.0, chat_type="private", now=None):
        self.queue.append({"update_id": self.next_id, "message": {
            "message_id": self.next_id, "date": (now or time.time()) - age, "text": text,
            "chat": {"id": int(chat_id), "type": chat_type, "first_name": "Tester"}}})
        self.next_id += 1

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        if method in ("sendPhoto", "sendMediaGroup", "sendDocument"):
            body = {"chat_id": request.content.split(b'name="chat_id"\r\n\r\n')[1].split(b"\r\n")[0].decode()}
            if method == "sendMediaGroup":
                body["media"] = json.loads(request.content.split(b'name="media"\r\n\r\n')[1].split(b"\r\n--")[0])
        else:
            body = json.loads(request.content or b"{}")
        self.calls.append((method, body))
        if method == "getMe":
            return httpx.Response(200, json={"ok": True, "result": {"username": "nexus_test_bot"}})
        if method == "getUpdates":
            off = body.get("offset") or 0
            res = [u for u in self.queue if u["update_id"] >= off]
            return httpx.Response(200, json={"ok": True, "result": res})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    def sent(self, method="sendMessage"):
        return [b for m, b in self.calls if m == method]


class NM:
    def __init__(self, transport, chat=OWNER):
        self.secrets = Secrets()
        self.transport = transport
        self.chat = chat

    def settings(self):
        return {"channels": {"telegram": {"chat_id": self.chat}}}


def sources(photo_calls):
    now = time.time()
    cams = [{"id": 1, "name": "Gudang", "ip": "192.168.1.11", "status": "online", "enabled": 1, "last_online": now},
            {"id": 2, "name": "Gerbang", "ip": "192.168.1.12", "status": "offline", "enabled": 1, "last_online": now - 7200},
            {"id": 3, "name": "Dapur", "ip": "192.168.1.13", "status": "online", "enabled": 1, "last_online": now}]

    async def photo(cam):
        photo_calls.append(cam["id"])
        if cam["id"] == 3:
            raise TimeoutError("no answer")
        return b"\xff\xd8jpeg\xff\xd9"

    def devices(**kw):
        if kw.get("known") is False:
            return {"total": 2, "items": [{"ip": "192.168.1.77", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Xiaomi",
                                          "status": "online", "first_seen": now - 600},
                                         {"ip": "192.168.1.38", "mac": "00:11:22:33:44:55", "is_self": True,
                                          "status": "online", "first_seen": now - 600}]}
        return {"total": 1, "items": [{"ip": "192.168.1.77", "mac": "aa:bb:cc:dd:ee:ff", "status": "online",
                                       "first_seen": now - 600}]}
    return Sources(
        health=lambda: {"hostname": "nexus", "cpu_percent": 12.0, "cpu_count": 4, "memory": {"percent": 40.0, "used": 2 << 30, "total": 8 << 30},
                        "disk": {"percent": 55.0, "free": 50 << 30}, "load": {"1m": 0.5, "5m": 0.4, "15m": 0.3},
                        "host_uptime": 90000, "nexus_uptime": 3600, "nexus_rss": 300 << 20},
        ping=lambda: {"192.168.1.1": {"state": "online", "avg_rtt_ms": 1.2, "loss_percent": 0.0}},
        ping_labels=lambda: {"192.168.1.1": "gateway"},
        cameras=lambda: cams,
        device_summary=lambda: {"total": 40, "by_status": {"online": 30, "offline": 10}, "by_category": {"CCTV": 20},
                                "new_24h": 1, "unknown": 3},
        devices=devices,
        remote=lambda: {"method": "tailscale", "title": "Tailscale", "status": "CONNECTED", "urls": [],
                        "internet": {"status": "PASS", "actual": "3/3 reachable, best 12 ms", "ts": now}},
        alerts=lambda: [{"severity": "critical", "title": "Kamera offline", "message": "Gerbang", "ts": now - 60}],
        photo=photo)


@pytest.fixture
def env():
    tg = FakeTelegram()
    repo = Repo()
    audit = []
    photos = []
    bot = TelegramBot(repo, NM(httpx.MockTransport(tg.handler)), sources(photos),
                      audit=lambda action, **kw: audit.append((action, kw)), poll_timeout=0)
    repo.set("telegram_bot.settings", {"enabled": True})
    return bot, tg, repo, audit, photos


def run(coro):
    return asyncio.run(coro)


def test_settings_validation():
    assert validate_settings({})["enabled"] is False
    assert validate_settings({"extra_chat_ids": [" 42 ", "42", "-1009"]})["extra_chat_ids"] == ["42", "-1009"]
    for bad in ({"enabled": "yes"}, {"extra_chat_ids": ["@name"]}, {"extra_chat_ids": ["x"]},
                {"daily_summary": "25:00"}, {"evil": 1}, {"extra_chat_ids": [str(i) for i in range(11)]}):
        with pytest.raises(BotError):
            validate_settings(bad)


def test_disabled_or_unconfigured_does_not_poll(env):
    bot, tg, repo, _, _ = env
    repo.set("telegram_bot.settings", {"enabled": False})
    assert run(bot.cycle()) is False and tg.calls == []
    repo.set("telegram_bot.settings", {"enabled": True})
    bot.nm.chat = None
    assert run(bot.cycle()) is False and tg.calls == []


def test_owner_commands_answered_read_only(env):
    bot, tg, repo, audit, _ = env
    for cmd in ("/start", "/status", "/kamera", "/perangkat", "/baru", "/internet", "/server", "/peringatan",
                "/remote", "/status@nexus_test_bot", "/tidakada"):
        tg.push(OWNER, cmd)
    assert run(bot.cycle()) is True
    methods = [m for m, _ in tg.calls]
    assert methods[:2] == ["getMe", "setMyCommands"] and "getUpdates" in methods
    # only reading calls and replies: nothing else is ever sent to Telegram
    assert set(methods) <= {"getMe", "setMyCommands", "getUpdates", "sendMessage"}
    replies = [b["text"] for b in tg.sent()]
    assert len(replies) == 11 and all(b["chat_id"] == OWNER for b in tg.sent())
    status = replies[1]
    assert "CCTV: 2 online · 0 degraded · 1 offline (dari 3)" in status and "Gerbang" in status
    assert "1 belum dikenal online" in status and "Tailscale CONNECTED" in status and "1 kritis" in status
    assert "Internet: tersambung" in status
    assert "2. Gerbang" in replies[2] and replies[2].index("Gerbang") < replies[2].index("Gudang")   # offline first
    assert "192.168.1.77" in replies[3] and "192.168.1.77" in replies[4]
    assert "192.168.1.38" not in replies[3] and "(1):" in replies[3]          # the server itself is never "unknown"
    assert "gateway 192.168.1.1: online" in replies[5]
    assert "RAM 40%" in replies[6] and "Kamera offline" in replies[7]
    assert "tidak dikenal" in replies[10]
    assert tg.sent()[0].get("reply_markup")                       # quick buttons in a private chat
    assert [a for a, _ in audit].count("telegram.command") == 11
    assert repo.get(STATE_KEY)["offset"] == 12                     # acknowledged: never processed twice
    tg.calls.clear()
    run(bot.cycle())
    assert tg.sent() == []


def test_strangers_get_no_answer_and_are_audited_once(env):
    bot, tg, repo, audit, _ = env
    tg.push("666", "/status")
    tg.push("666", "/foto 1")
    tg.push("-100777", "/status", chat_type="group")
    run(bot.cycle())
    assert tg.sent() == [] and tg.sent("sendPhoto") == []
    denied = [kw for a, kw in audit if a == "telegram.denied"]
    assert len(denied) == 2 and {d["username"] for d in denied} == {"telegram:666", "telegram:-100777"}
    assert {c["chat_id"] for c in bot.recent_chats()} == {"666", "-100777"}     # for finding a chat id
    # an extra chat id the administrator adds is answered
    repo.set("telegram_bot.settings", {"enabled": True, "extra_chat_ids": ["666"]})
    tg.push("666", "/server")
    run(bot.cycle())
    assert [b["chat_id"] for b in tg.sent()] == ["666"]


def test_stale_and_group_and_rate_limits(env):
    bot, tg, repo, audit, _ = env
    tg.push(OWNER, "/status", age=600)                             # queued while NEXUS was down
    tg.push(OWNER, "halo apa kabar")                                # plain text
    tg.push(OWNER, "/status@other_bot")                             # meant for another bot
    run(bot.cycle())
    assert bot.state["stale"] == 1
    assert [b["text"][:30] for b in tg.sent()] == ["Saya hanya mengerti perintah, "]   # plain text: a hint only
    tg.calls.clear()
    bot._rate.clear()
    for _ in range(25):
        tg.push(OWNER, "/server")
    run(bot.cycle())
    assert len(tg.sent()) == 20                                     # 20 commands a minute per chat
    tg.calls.clear()
    tg.push(OWNER, "/status", chat_type="group")
    bot.nm.chat = OWNER
    bot._rate.clear()
    run(bot.cycle())
    assert tg.sent() and "reply_markup" not in tg.sent()[0]          # no keyboard in groups


def test_foto(env):
    bot, tg, repo, audit, photos = env
    tg.push(OWNER, "/foto")
    tg.push(OWNER, "/foto 1")            # sorted by name: Dapur, Gerbang, Gudang -> 1 = Dapur (fails)
    tg.push(OWNER, "/foto gudang")
    tg.push(OWNER, "/foto g")            # ambiguous
    tg.push(OWNER, "/foto kantor")
    run(bot.cycle())
    texts = [b["text"] for b in tg.sent()]
    assert "Kamera mana?" in texts[0]
    assert "Dapur tidak bisa diambil: TimeoutError" in texts[1]
    assert len(tg.sent("sendPhoto")) == 1 and photos == [3, 1]
    assert "Lebih dari satu kamera" in texts[2] and "tidak ditemukan" in texts[3]
    # photos switched off by the administrator
    repo.set("telegram_bot.settings", {"enabled": True, "photos": False})
    tg.push(OWNER, "/foto 3")
    run(bot.cycle())
    assert "dimatikan administrator" in tg.sent()[-1]["text"] and photos == [3, 1]
    # photo rate limit
    repo.set("telegram_bot.settings", {"enabled": True})
    for _ in range(8):
        tg.push(OWNER, "/foto gudang")
    run(bot.cycle())
    # 6 pictures a minute: 2 were already asked for above (one failed), so 4 of these 8 are sent
    assert len(tg.sent("sendPhoto")) == 1 + 4 and "Terlalu banyak" in tg.sent()[-1]["text"]


def test_daily_briefing_once_a_day(env):
    bot, tg, repo, audit, _ = env
    lt = time.localtime()
    repo.set("telegram_bot.settings", {"enabled": True, "daily_summary": "00:00"})
    run(bot.cycle())
    run(bot.cycle())
    daily = [b for b in tg.sent() if b["text"].startswith("☀️ Laporan harian")]
    assert len(daily) == 1 and daily[0]["chat_id"] == OWNER
    assert repo.get(STATE_KEY)["daily_sent"] == time.strftime("%Y-%m-%d", lt)
    # a time later today is not sent yet
    if (lt.tm_hour, lt.tm_min) < (23, 59):
        repo.set(STATE_KEY, {})
        tg.calls.clear()
        repo.set("telegram_bot.settings", {"enabled": True, "daily_summary": "23:59"})
        run(bot.cycle())
        assert not [b for b in tg.sent() if b["text"].startswith("☀️")]


def test_telegram_errors_are_reported_not_raised_forever(env):
    bot, tg, repo, audit, _ = env

    def broken(request):
        return httpx.Response(409, json={"ok": False, "description": "Conflict: terminated by other getUpdates request"})
    bot.nm.transport = httpx.MockTransport(broken)
    from notifications.channels import ChannelError
    with pytest.raises(ChannelError):
        run(bot.cycle())

    async def one_loop():
        sleeps = []

        async def fake_sleep(s):
            sleeps.append(s)
            raise asyncio.CancelledError
        bot.sleep = fake_sleep
        with pytest.raises(asyncio.CancelledError):
            await bot._run()
        return sleeps
    assert run(one_loop()) == [5.0]
    assert "Conflict" in bot.state["last_error"] and bot.state["polling"] is False


def test_bot_api_permissions_and_audit(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app, "op1", "operator")
        assert client.get("/api/notifications/bot").status_code == 403
        client.post("/api/auth/logout")
        login(client, app)
        st = client.get("/api/notifications/bot").json()
        assert st["settings"]["enabled"] is False and st["configured"] is False and len(st["commands"]) == 15
        r = client.put("/api/notifications/bot", json={"enabled": True, "extra_chat_ids": ["42"], "daily_summary": "07:00"})
        assert r.status_code == 200 and r.json()["settings"]["extra_chat_ids"] == ["42"]
        assert client.put("/api/notifications/bot", json={"daily_summary": "7"}).status_code == 400
        assert client.put("/api/notifications/bot", json={"evil": True}).status_code == 422
        assert "notifications.bot" in [a["action"] for a in app.state.audit.query()]
        assert app.state.telegram_bot.settings()["daily_summary"] == "07:00"


def test_parse_commands():
    assert parse_commands("/kamera, /internet, /perangkat, /peringatan") == [
        ("kamera", None, ""), ("internet", None, ""), ("perangkat", None, ""), ("peringatan", None, "")]
    assert parse_commands("/foto 3, /kamera.") == [("foto", None, "3"), ("kamera", None, "")]
    assert parse_commands("/Foto gudang depan") == [("foto", None, "gudang depan")]
    assert parse_commands("/status@nexus_test_bot") == [("status", "nexus_test_bot", "")]
    assert parse_commands("Kamera") == [("kamera", None, "")]
    assert parse_commands("foto 2") == [("foto", None, "2")]
    assert parse_commands("status.") == [("status", None, "")]
    assert parse_commands("halo apa kabar") == [] and parse_commands("") == []
    assert len(parse_commands(" ".join(["/status"] * 9))) == 5


def test_several_commands_in_one_message_all_answered(env):
    bot, tg, repo, audit, _ = env
    tg.push(OWNER, "/kamera, /internet, /perangkat, /peringatan")
    tg.push(OWNER, "server")
    run(bot.cycle())
    texts = [b["text"] for b in tg.sent()]
    assert len(texts) == 5
    assert texts[0].startswith("📹 CCTV") and texts[1].startswith("🌐 Koneksi")
    assert texts[2].startswith("🖧 Perangkat") and texts[3].startswith("🔔 Peringatan") and texts[4].startswith("🖥 Server")


def test_one_failed_reply_does_not_drop_the_rest(env):
    bot, tg, repo, audit, _ = env
    inner = tg.handler
    state = {"n": 0}

    def flaky(request):
        if request.url.path.endswith("/sendMessage"):
            state["n"] += 1
            if state["n"] == 1:
                return httpx.Response(400, json={"ok": False, "description": "Bad Request: something"})
        return inner(request)
    bot.nm.transport = httpx.MockTransport(flaky)
    tg.push(OWNER, "/kamera /internet")
    run(bot.cycle())
    assert state["n"] == 2 and "Bad Request" in bot.state["last_error"]


def _album_source(calls, fail=None, photos=12):
    async def album(title, stamp):
        calls.append((title, stamp))
        await asyncio.sleep(0.05)                   # a run takes a while: other commands are answered meanwhile
        if fail:
            raise fail
        res = [{"camera_id": i, "camera": f"CAM {i:02d}", "ok": True, "persons": 0, "infrared": False,
                "jpeg": b"\xff\xd8x"} for i in range(photos)]
        good = [(r["jpeg"], f"{r['camera']}: 0 orang terdeteksi") for r in res]
        albums = [good[i:i + 10] for i in range(0, len(good), 10)]
        return {"results": res, "albums": albums, "photos": len(good), "skipped_over_max": 0}
    return album


def test_album_all_cameras(env, monkeypatch):
    import notifications.telegram_bot as tb
    monkeypatch.setattr(tb, "ALBUM_GAP_S", 0)
    bot, tg, repo, audit, _ = env
    calls = []
    bot.src.album = _album_source(calls)

    async def go(*texts):
        for t in texts:
            tg.push(OWNER, t)
        await bot.cycle()
        if bot._album_task:
            await bot._album_task

    run(go("/album", "/status"))
    texts = [b["text"] for b in tg.sent()]
    assert texts[0].startswith("⏳ Mengambil foto semua kamera") and "CCTV:" in texts[1]
    methods = [m for m, _ in tg.calls]
    assert methods.index("sendMediaGroup") > [i for i, m in enumerate(methods) if m == "sendMessage"][1]  # /status not blocked
    groups = tg.sent("sendMediaGroup")
    assert [len(g["media"]) for g in groups] == [10, 2] and all(g["chat_id"] == OWNER for g in groups)
    assert calls == [("📷 Foto semua kamera NEXUS", "NEXUS")]
    assert ("telegram.command", {"target": "album", "detail": None, "username": f"telegram:{OWNER}", "success": True}) in audit
    assert "album" in [c["command"] for c in tg.calls[1][1]["commands"]]          # in Telegram's command menu

    # rate limit: once per 2 minutes per chat
    run(go("/album"))
    assert "2 menit" in tg.sent()[-1]["text"] and len(calls) == 1

    # photos switched off by the administrator
    bot._rate.clear()
    repo.set("telegram_bot.settings", {"enabled": True, "photos": False})
    run(go("/album"))
    assert "dimatikan administrator" in tg.sent()[-1]["text"] and len(calls) == 1


def test_album_errors_are_answered(env, monkeypatch):
    import notifications.telegram_bot as tb
    from cameras.person_alarm import AlarmError
    monkeypatch.setattr(tb, "ALBUM_GAP_S", 0)
    bot, tg, repo, audit, _ = env
    bot.src.album = _album_source([], fail=AlarmError("person detection is not available on this server"))

    async def go():
        tg.push(OWNER, "/album")
        await bot.cycle()
        await bot._album_task
    run(go())
    assert "Album gagal dibuat: person detection is not available" in tg.sent()[-1]["text"]
    bot.src.album = None
    bot._rate.clear()
    tg.push(OWNER, "foto_semua")
    run(bot.cycle())
    assert "tidak tersedia" in tg.sent()[-1]["text"]


class FakeAlarm:
    def __init__(self):
        self.s = {"enabled": False, "mode": "schedule", "start": "21:00", "end": "05:30", "days": [0, 1, 2, 3, 4, 5, 6],
                  "cameras": []}

    def status(self):
        return {"settings": dict(self.s), "armed": self.s["enabled"] and self.s["mode"] == "always", "detector": True}

    def update(self, raw):
        from cameras.person_alarm import AlarmError
        if raw.get("mode") == "schedule" and self.s["start"] == self.s["end"]:
            raise AlarmError("start and end must differ (use mode 'always' for all day)")
        self.s.update(raw)
        return dict(self.s)


def test_alarm_switch_from_telegram(env):
    bot, tg, repo, audit, _ = env
    fa = FakeAlarm()
    bot.src.alarm_status, bot.src.alarm_set = fa.status, fa.update
    for t in ("/alarm", "/alarm on", "/alarm 24jam", "/alarm off", "/alarm jadwal", "/alarm terbang", "alarm mati"):
        tg.push(OWNER, t)
    run(bot.cycle())
    r = [b["text"] for b in tg.sent()]
    assert "Alarm orang: MATI" in r[0] and "/alarm on" in r[0] and "jadwal 21:00–05:30, setiap hari" in r[0]
    assert r[1].startswith("✅ Alarm orang dinyalakan") and "menunggu jadwal" in r[1]
    assert "AKTIF sekarang — memantau semua kamera" in r[2] and "24 jam" in r[2]
    assert r[3].startswith("✅ Alarm orang dimatikan") and "MATI" in r[3]
    assert "menunggu jadwal" in r[4] and fa.s["mode"] == "schedule"
    assert "tidak dikenal" in r[5] and r[6].startswith("✅ Alarm orang dimatikan")
    changes = [kw["detail"]["change"] for a, kw in audit if a == "alarm.settings"]
    assert changes == [{"enabled": True}, {"enabled": True, "mode": "always"}, {"enabled": False},
                       {"enabled": True, "mode": "schedule"}, {"enabled": False}]
    first = next(kw for a, kw in audit if a == "alarm.settings")
    assert first["username"] == f"telegram:{OWNER}" and first["detail"]["before"] == {"enabled": False}
    assert first["detail"]["via"] == "telegram"
    # only enabled/mode can ever be changed from Telegram
    assert fa.s["start"] == "21:00" and fa.s["cameras"] == [] and len(fa.s["days"]) == 7

    # a refused change is reported and audited as failed
    fa.s.update(start="22:00", end="22:00")
    tg.push(OWNER, "/alarm jadwal")
    run(bot.cycle())
    assert "tidak bisa diubah" in tg.sent()[-1]["text"]
    assert audit[-1][0] == "alarm.settings" and audit[-1][1]["success"] is False

    # strangers can never switch the alarm
    before = dict(fa.s)
    tg.push("999", "/alarm on")
    run(bot.cycle())
    assert fa.s == before and all(b["chat_id"] != "999" for b in tg.sent())


def test_alarm_unavailable(env):
    bot, tg, repo, audit, _ = env
    tg.push(OWNER, "/alarm on")
    run(bot.cycle())
    assert "tidak tersedia" in tg.sent()[-1]["text"]
    assert not [a for a, _ in audit if a == "alarm.settings"]


def test_laporan(env):
    bot, tg, repo, audit, _ = env
    calls = []

    async def report(ch, which, fmt, by):
        calls.append((ch.chat_id, which, fmt, by))
        await asyncio.sleep(0.02)
        if fmt == "xlsx":
            return {"ok": False, "detail": "ChannelError: HTTP 413: Request Entity Too Large"}
        await ch.send_document(b"%PDF-1.4", "laporan.pdf", "Laporan NEXUS harian", "application/pdf")
        return {"ok": True, "file": "laporan.pdf", "bytes": 8}
    bot.src.report = report

    async def go(text):
        tg.push(OWNER, text)
        await bot.cycle()
        if bot._report_task:
            await bot._report_task

    run(go("/laporan"))
    assert tg.sent()[-1]["text"].startswith("⏳ Menyusun laporan harian (kemarin)")
    assert tg.sent("sendDocument")[0]["chat_id"] == OWNER
    run(go("/laporan hari ini"))
    run(go("laporan excel"))
    assert "gagal" in tg.sent()[-1]["text"] and "413" in tg.sent()[-1]["text"]
    assert calls == [(OWNER, "yesterday", None, f"telegram:{OWNER}"), (OWNER, "today", None, f"telegram:{OWNER}"),
                     (OWNER, "yesterday", "xlsx", f"telegram:{OWNER}")]
    run(go("/laporan"))                                   # 4th in 10 minutes: refused
    assert "Terlalu banyak" in tg.sent()[-1]["text"] and len(calls) == 3
    bot._rate.clear()
    run(go("/laporan bulan lalu"))
    assert "Pilihan tidak dikenal" in tg.sent()[-1]["text"] and len(calls) == 3


def test_restart_needs_confirmation_cooldown_and_reports_back(env):
    bot, tg, repo, audit, _ = env
    asked = []
    bot.src.restart = lambda: asked.append(1) or True

    tg.push(OWNER, "/restart ya")                     # no /restart before: refused
    tg.push(OWNER, "/restart")
    tg.push(OWNER, "/restart nanti")
    run(bot.cycle())
    r = [b["text"] for b in tg.sent()]
    assert "belum diminta" in r[0] and r[1].startswith("⚠️ Restart NEXUS?") and "/restart ya" in r[2]
    assert asked == []

    tg.push(OWNER, "/restart ya")
    run(bot.cycle())
    assert asked == [1] and "sedang direstart" in tg.sent()[-1]["text"]
    assert [kw["username"] for a, kw in audit if a == "system.restart"] == [f"telegram:{OWNER}"]
    assert repo.get(STATE_KEY)["restart_notify"] == OWNER

    # NEXUS comes back: a new bot on the same settings tells the chat once
    tg2 = FakeTelegram()
    tg2.next_id = tg.next_id                           # Telegram's update ids keep counting across the restart
    bot2 = TelegramBot(repo, NM(httpx.MockTransport(tg2.handler)), bot.src, audit=bot.audit, poll_timeout=0)
    run(bot2.cycle())
    run(bot2.cycle())
    back = [b for b in tg2.sent() if b["text"].startswith("✅ NEXUS sudah berjalan lagi")]
    assert len(back) == 1 and back[0]["chat_id"] == OWNER and "restart_notify" not in repo.get(STATE_KEY)

    # at most once per 10 minutes, even across the restart
    tg2.push(OWNER, "/restart")
    tg2.push(OWNER, "/restart ya")
    run(bot2.cycle())
    assert "baru saja direstart" in tg2.sent()[-1]["text"] and asked == [1]

    # confirmation expires after 60 s
    st = repo.get(STATE_KEY); st["last_restart"] = time.time() - 3600; repo.set(STATE_KEY, st)
    bot2._restart_pending[OWNER] = time.time() - 61
    tg2.push(OWNER, "/restart ya")
    run(bot2.cycle())
    assert "kedaluwarsa" in tg2.sent()[-1]["text"] and asked == [1]


def test_restart_refused_when_not_under_systemd_and_for_strangers(env):
    bot, tg, repo, audit, _ = env
    bot.src.restart = lambda: False
    tg.push(OWNER, "/restart")
    tg.push(OWNER, "/restart ya")
    run(bot.cycle())
    assert "tidak berjalan sebagai service systemd" in tg.sent()[-1]["text"]
    st = repo.get(STATE_KEY)
    assert "restart_notify" not in st and st.get("last_restart") is None      # no cooldown for a refused restart
    assert [kw["success"] for a, kw in audit if a == "system.restart"] == [False]

    asked = []
    bot.src.restart = lambda: asked.append(1) or True
    tg.push("999", "/restart")
    tg.push("999", "/restart ya")
    run(bot.cycle())
    assert asked == [] and all(b["chat_id"] != "999" for b in tg.sent())

    bot.src.restart = None
    tg.push(OWNER, "/restart")
    run(bot.cycle())
    assert "tidak tersedia" in tg.sent()[-1]["text"]


def test_request_restart(monkeypatch):
    import app as appmod

    class Server:
        should_exit = False

    class State:
        pass

    class App:
        state = State()
    a = App()
    assert appmod.request_restart(a) is False                     # no uvicorn server (tests, other runners)
    a.state.uvicorn_server = Server()
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    assert appmod.request_restart(a) is False                     # not under systemd: nothing would start it again
    assert a.state.uvicorn_server.should_exit is False
    monkeypatch.setenv("INVOCATION_ID", "test")

    async def go():
        assert appmod.request_restart(a, delay=0.05) is True
        assert a.state.uvicorn_server.should_exit is False        # the reply goes out first
        await asyncio.sleep(0.1)
        return a.state.uvicorn_server.should_exit
    assert run(go()) is True and a.state.restart_requested is True
    assert appmod.RESTART_EXIT_CODE == 75


def test_wifi(env, tmp_path, monkeypatch):
    bot, tg, repo, audit, _ = env
    from database.database import Database
    from monitoring import wifi_monitor as wm
    db = Database(tmp_path / "w.db")
    db.migrate()
    mon = wm.WifiMonitor(db)
    now = time.time()
    mon._store([{"ts": now - 3600 * h, "interface": "wlan0", "status": "connected" if h else "disconnected",
                 "ssid": "KANTOR", "signal_dbm": -60 - h} for h in range(4)])
    sample = {"interface": "wlan0", "status": "connected", "ssid": "KANTOR", "bssid": "aa:bb:cc:dd:ee:ff",
              "signal_dbm": -72, "link_quality": 54.0, "channel": 6, "band": "2.4 GHz", "security": "WPA2",
              "rx_bitrate": 65.0, "tx_bitrate": 72.2}
    bot.src.wifi_status = lambda: {"status": "AVAILABLE", "interfaces": [sample]}
    bot.src.wifi_history = mon.history

    async def nearby():
        return {"status": "AVAILABLE", "networks": [
            {"in_use": True, "ssid": "KANTOR", "channel": 6, "band": "2.4 GHz", "signal_percent": 70, "security": "WPA2"},
            {"in_use": False, "ssid": None, "channel": 36, "band": "5 GHz", "signal_percent": 20, "security": "open"}]}
    bot.src.wifi_nearby = nearby
    for t in ("/wifi", "/wifi sekitar", "/wifi hapus"):
        tg.push(OWNER, t)
    run(bot.cycle())
    r = [b["text"] for b in tg.sent()]
    assert "🟡 KANTOR — tersambung (wlan0)" in r[0] and "-72 dBm · kualitas 54% · LEMAH" in r[0]
    assert "Kanal 6 (2.4 GHz) · WPA2" in r[0] and "↓ 65.0 / ↑ 72.2" in r[0]
    assert "24 jam: tersambung 75.0% · sinyal rata-rata -61.5 dBm (terlemah -63.0)" in r[0]
    assert "⭐ 🟢 KANTOR · 70%" in r[1] and "(tersembunyi) · 20% · kanal 36 (5 GHz) · open" in r[1]
    assert "Pilihan tidak dikenal" in r[2]

    bot.src.wifi_status = lambda: {"status": "NOT AVAILABLE", "reason": "no wireless adapter detected", "interfaces": []}
    tg.push(OWNER, "wifi")
    run(bot.cycle())
    assert "tidak ada adaptor Wi-Fi" in tg.sent()[-1]["text"]
    bot.src.wifi_status = lambda: {"status": "AVAILABLE", "interfaces": [{"interface": "wlan0", "status": "disconnected"}]}
    tg.push(OWNER, "/wlan")
    run(bot.cycle())
    assert "🔴 wlan0: TIDAK tersambung" in tg.sent()[-1]["text"]
