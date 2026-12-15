"""Tahap 12: Notification engine, external channels (Telegram / webhook) and auto recovery."""
import asyncio
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from core.engine import NexusEngine
from core.event_manager import Event, EventManager
from core.recovery import RecoveryManager, sd_notify
from core.scheduler import Scheduler
from database.database import Database
from notifications import channels as ch
from notifications.notification_manager import (NotificationError, NotificationManager, validate_settings)
from notifications.rules import Alert, rule_for
from security.encryption import Cipher
from security.secrets import SecretStore
from tests.conftest import ADMIN_PASSWORD, login
from tests.test_security import _app as _security_app

TOKEN = "123456789:AAH" + "x" * 32
CHAT = "-1001234567"


class Clock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _db(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    return db


def _nm(tmp_path, transport=None, clock=None):
    db = _db(tmp_path)
    secrets = SecretStore(db, Cipher(os.urandom(32)))
    return NotificationManager(db, secrets, hostname="nexus-test", transport=transport, clock=clock or Clock()), db, secrets


def _notify(nm, alert):
    return asyncio.run(nm.notify(alert))


def _all(db):
    return db.query("SELECT * FROM notifications ORDER BY id")


# ------------------------------------------------------------------ rules

def test_rules_map_real_events():
    a = rule_for("device.new", {"id": 3, "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.50", "vendor": "Hikvision",
                                "category": "CCTV", "hostname": None})
    assert a.category == "device.new" and a.severity == "warning" and "192.168.1.50" in a.message
    assert a.dedup_key == "device:aa:bb:cc:dd:ee:ff:new"

    off = rule_for("camera.offline", {"id": 1, "name": "Gerbang", "ip": "192.168.1.20", "previous": "online",
                                      "error": "RTSP timeout"})
    assert (off.category, off.severity, off.title) == ("camera.offline", "critical", "CCTV offline")
    assert "Gerbang (192.168.1.20): RTSP timeout" in off.message
    # first successful check of a new camera is not a "kembali online"
    assert rule_for("camera.online", {"id": 1, "name": "x", "ip": "1.2.3.4", "previous": "unknown"}) is None
    back = rule_for("camera.online", {"id": 1, "name": "Gerbang", "ip": "192.168.1.20", "previous": "offline"})
    assert back.title == "CCTV online kembali" and back.severity == "info"

    gw = rule_for("network.gateway_down", {"ip": "192.168.1.1", "role": "gateway"})
    assert gw.title == "Router tidak terjangkau" and gw.severity == "critical" and gw.category == "network.router"
    assert rule_for("network.gateway_up", {"ip": "192.168.1.1"}).severity == "info"
    assert rule_for("network.target_down", {"ip": "8.8.8.8"}).category == "network.target"


@pytest.mark.parametrize("topic,frm,to,expect", [
    ("remote.disconnected", "CONNECTED", "DISCONNECTED", ("critical", "Tailscale terputus")),
    ("remote.disconnected", "DEGRADED", "ERROR", ("critical", "Tailscale terputus")),
    ("remote.degraded", "CONNECTED", "DEGRADED", ("warning", "Tailscale terganggu (degraded)")),
    ("remote.connected", "DISCONNECTED", "CONNECTED", ("info", "Tailscale tersambung kembali")),
    ("remote.disconnected", "NOT CONFIGURED", "DISCONNECTED", None),   # admin is still setting it up
    ("remote.connected", "NOT CONFIGURED", "CONNECTED", None),
    ("remote.not_configured", "CONNECTED", "NOT CONFIGURED", None),
])
def test_remote_rules(topic, frm, to, expect):
    a = rule_for(topic, {"method": "tailscale", "from": frm, "status": to, "error": "x"})
    assert (a and (a.severity, a.title)) == (expect or None)


def test_remote_rule_names_cloudflare_failure():
    a = rule_for("remote.disconnected", {"method": "cloudflare", "from": "CONNECTED", "status": "DISCONNECTED"})
    assert a.title == "Cloudflare Tunnel gagal" and a.category == "remote.cloudflare"
    assert rule_for("remote.disconnected", {"method": "bogus", "from": "CONNECTED", "status": "ERROR"}) is None


def test_security_and_recovery_rules_and_untrusted_text():
    a = rule_for("security.account_locked", {"username": "budi", "ip": "10.0.0.9"})
    assert a.severity == "critical" and a.category == "security.login" and "10.0.0.9" in a.message
    assert rule_for("security.new_login_location", {"username": "budi", "ip": "100.92.1.2"}).severity == "warning"
    r = rule_for("recovery.gave_up", {"target": "camera_manager", "attempt": 5, "error": "boom"})
    assert r.category == "server.recovery" and r.severity == "critical" and "5 percobaan" in r.message
    assert rule_for("recovery.unknown_thing", {}) is None
    assert rule_for("system.health", {}) is None            # stateful: handled by the manager
    # hostnames/camera names are untrusted: newlines flattened, length capped
    cam = rule_for("camera.offline", {"id": 1, "name": "evil\nname\t" + "A" * 500, "ip": "1.2.3.4"})
    assert "\n" not in cam.title + cam.message and len(cam.message) < 300
    with pytest.raises(ValueError):
        Alert("nope", "info", "t", "m", "s")


# ------------------------------------------------------------------ manager

def test_store_folds_repeats_within_cooldown(tmp_path):
    clock = Clock()
    nm, db, _ = _nm(tmp_path, clock=clock)
    a = rule_for("camera.offline", {"id": 7, "name": "Dapur", "ip": "192.168.1.30", "error": "timeout"})
    first = _notify(nm, a)
    clock.t += 60
    second = _notify(nm, a)
    rows = _all(db)
    assert len(rows) == 1 and second["id"] == first["id"] and rows[0]["repeat_count"] == 2
    db.execute("UPDATE notifications SET is_read = 1")
    clock.t += 60
    _notify(nm, a)
    assert _all(db)[0]["is_read"] == 0                           # happened again: unread again
    clock.t += 901                                                # past the 900 s cool-down
    _notify(nm, a)
    assert len(_all(db)) == 2


def test_disabled_rule_is_not_stored_and_unknown_device_uses_known_flag(tmp_path):
    nm, db, _ = _nm(tmp_path)
    nm.update_settings({"rules": {"camera.online": False}})
    assert _notify(nm, rule_for("camera.online", {"id": 1, "name": "x", "ip": "1.1.1.1", "previous": "offline"})) is None
    now = time.time()
    dev = db.execute("INSERT INTO devices (mac, ip, status, first_seen, updated_at) VALUES ('aa:aa:aa:aa:aa:01',"
                     " '192.168.1.77', 'online', ?, ?)", (now, now))
    ev = Event("device.online", {"id": dev, "mac": "aa:aa:aa:aa:aa:01", "ip": "192.168.1.77"})
    asyncio.run(nm.on_event(ev))
    rows = _all(db)
    assert [r["category"] for r in rows] == ["device.unknown"]
    db.execute("UPDATE devices SET is_known = 1 WHERE id = ?", (dev,))
    db.execute("DELETE FROM notifications")
    asyncio.run(nm.on_event(ev))
    assert _all(db) == []


def test_health_alerts_need_consecutive_samples_and_report_recovery(tmp_path):
    nm, db, _ = _nm(tmp_path)

    def snap(disk):
        return {"cpu_count": 4, "disk": {"percent": disk}, "memory": {"percent": 40.0}, "load": {"5m": 0.5}}

    for _ in range(2):
        asyncio.run(nm.on_event(Event("system.health", snap(96.0))))
    assert _all(db) == []                                         # one spike is not an alert
    asyncio.run(nm.on_event(Event("system.health", snap(96.0))))
    rows = _all(db)
    assert len(rows) == 1 and rows[0]["severity"] == "critical" and "Disk" in rows[0]["title"]
    for _ in range(3):
        asyncio.run(nm.on_event(Event("system.health", snap(50.0))))
    rows = _all(db)
    assert len(rows) == 2 and rows[1]["severity"] == "info" and "normal kembali" in rows[1]["title"]


def test_login_burst(tmp_path):
    clock = Clock()
    nm, db, _ = _nm(tmp_path, clock=clock)
    for i in range(4):
        asyncio.run(nm.on_event(Event("security.login_failed", {"username": f"u{i}", "ip": "203.0.113.5"})))
    assert _all(db) == []
    asyncio.run(nm.on_event(Event("security.login_failed", {"username": "admin", "ip": "203.0.113.5"})))
    row = _all(db)[0]
    assert row["title"] == "Percobaan login gagal berulang" and "203.0.113.5" in row["message"]
    clock.t += 700                                                 # outside the window: counting restarts
    asyncio.run(nm.on_event(Event("security.login_failed", {"username": "x", "ip": "203.0.113.5"})))
    assert len(_all(db)) == 1


def test_settings_validation():
    s = validate_settings({"channels": {"telegram": {"enabled": True, "chat_id": "@nexus_alerts",
                                                     "min_severity": "critical"}}})
    assert s["channels"]["telegram"]["chat_id"] == "@nexus_alerts"
    for bad in ({"bogus": 1}, {"rules": {"nope": True}}, {"rules": {"device.new": "yes"}},
                {"cooldown_s": 5}, {"health": {"disk_warn": 99, "disk_crit": 90}},
                {"channels": {"telegram": {"chat_id": "abc def"}}}, {"channels": {"sms": {}}},
                {"channels": {"webhook": {"min_severity": "debug"}}}, {"login_burst": {"count": True}}):
        with pytest.raises(NotificationError):
            validate_settings(bad)


def test_list_hides_security_from_non_auditors(tmp_path):
    nm, db, _ = _nm(tmp_path)
    _notify(nm, rule_for("security.account_locked", {"username": "a", "ip": "1.2.3.4"}))
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert len(nm.list(can_security=True)["items"]) == 2
    assert [n["category"] for n in nm.list(can_security=False)["items"]] == ["network.router"]
    assert nm.summary(can_security=False)["unread"] == 1
    assert nm.set_read(None, True, user_id=None, can_security=False) == 1
    assert nm.summary(can_security=True)["unread"] == 1           # security one untouched
    assert nm.list(can_security=True, category="security")["items"][0]["category"] == "security.login"
    with pytest.raises(NotificationError):
        nm.list(can_security=True, category="nope")


# ------------------------------------------------------------------ channels & delivery

def _telegram_mock(responses: list, seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        status, body = responses.pop(0) if responses else (200, {"ok": True, "result": {"message_id": 1}})
        if isinstance(body, Exception):
            raise body
        return httpx.Response(status, json=body)
    return httpx.MockTransport(handler)


def _enable_telegram(nm, secrets, **cfg):
    secrets.set(ch.SECRET_NAMES["telegram"], TOKEN)
    nm.update_settings({"channels": {"telegram": {"enabled": True, "chat_id": CHAT, **cfg}}})


def test_telegram_delivery_success_and_payload(tmp_path):
    seen = []
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([], seen))
    _enable_telegram(nm, secrets)
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    _notify(nm, rule_for("network.gateway_up", {"ip": "192.168.1.1"}))      # info < warning: not delivered
    res = asyncio.run(nm.deliver_due())
    assert res == {"sent": 1, "failed": 0, "retry": 0}
    req = seen[0]
    assert req.url.path == f"/bot{TOKEN}/sendMessage" and req.url.host == "api.telegram.org"
    body = json.loads(req.content)
    assert body["chat_id"] == CHAT and body["text"].startswith("[NEXUS · CRITICAL] Router tidak terjangkau")
    assert "parse_mode" not in body                                          # plain text: no markup injection
    d = db.query("SELECT * FROM notification_deliveries")
    assert len(d) == 1 and d[0]["status"] == "sent" and d[0]["attempts"] == 1


def test_delivery_retry_backoff_and_permanent_failure(tmp_path):
    clock = Clock()
    seen = []
    responses = [(500, {"ok": False, "description": "Internal"}),
                 (429, {"ok": False, "description": "Too Many Requests", "parameters": {"retry_after": 120}}),
                 (401, {"ok": False, "description": "Unauthorized"})]
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock(responses, seen), clock=clock)
    _enable_telegram(nm, secrets)
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert asyncio.run(nm.deliver_due())["retry"] == 1
    d = db.query_one("SELECT * FROM notification_deliveries")
    assert d["status"] == "pending" and d["next_attempt"] == clock.t + 30 and "HTTP 500" in d["last_error"]
    assert asyncio.run(nm.deliver_due()) == {"sent": 0, "failed": 0, "retry": 0}        # not due yet
    clock.t += 30
    asyncio.run(nm.deliver_due())
    d = db.query_one("SELECT * FROM notification_deliveries")
    assert d["next_attempt"] == clock.t + 120                                  # retry_after honoured
    clock.t += 120
    assert asyncio.run(nm.deliver_due())["failed"] == 1                         # 401: retrying cannot help
    d = db.query_one("SELECT * FROM notification_deliveries")
    assert d["status"] == "failed" and d["attempts"] == 3 and "Unauthorized" in d["last_error"]


def test_token_never_leaks_into_errors(tmp_path):
    seen = []
    err = httpx.ConnectError(f"cannot connect to https://api.telegram.org/bot{TOKEN}/sendMessage")
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([(0, err)], seen))
    _enable_telegram(nm, secrets)
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    asyncio.run(nm.deliver_due())
    d = db.query_one("SELECT * FROM notification_deliveries")
    assert TOKEN not in d["last_error"] and "***" in d["last_error"]
    assert TOKEN not in repr(nm.channel("telegram"))
    assert TOKEN not in json.dumps(nm.public_settings())
    raw = (tmp_path / "n.db").read_bytes() + ((tmp_path / "n.db-wal").read_bytes()
                                             if (tmp_path / "n.db-wal").exists() else b"")
    assert TOKEN.encode() not in raw                                            # stored encrypted


def test_digest_and_rate_limit(tmp_path):
    seen = []
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([], seen))
    _enable_telegram(nm, secrets)
    for i in range(5):
        _notify(nm, rule_for("camera.offline", {"id": i, "name": f"cam{i}", "ip": f"192.168.1.{20 + i}"}))
    assert asyncio.run(nm.deliver_due())["sent"] == 5
    assert len(seen) == 1                                                       # one digest message
    text = json.loads(seen[0].content)["text"]
    assert text.startswith("[NEXUS · CRITICAL] 5 notifikasi baru") and "cam4" in text
    nm._sent["telegram"].extend([nm.clock()] * 20)                              # 20 sent in the last minute
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert asyncio.run(nm.deliver_due())["sent"] == 0
    assert db.query_one("SELECT status FROM notification_deliveries ORDER BY id DESC LIMIT 1")["status"] == "pending"


def test_channel_filters_and_unconfigured(tmp_path):
    nm, db, secrets = _nm(tmp_path, transport=_telegram_mock([], []))
    nm.update_settings({"channels": {"telegram": {"enabled": True, "chat_id": CHAT, "min_severity": "info",
                                                  "categories": ["camera.offline"]}}})
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert db.query("SELECT * FROM notification_deliveries") == []              # category filtered
    _notify(nm, rule_for("camera.offline", {"id": 1, "name": "c", "ip": "1.2.3.4"}))
    assert db.query("SELECT * FROM notification_deliveries") == []              # no token stored: not queued
    secrets.set(ch.SECRET_NAMES["telegram"], TOKEN)
    _notify(nm, rule_for("camera.offline", {"id": 2, "name": "d", "ip": "1.2.3.5"}))
    secrets.delete(ch.SECRET_NAMES["telegram"])                                 # token removed after queueing
    assert asyncio.run(nm.deliver_due())["failed"] == 1
    assert "not configured" in db.query_one("SELECT last_error FROM notification_deliveries")["last_error"]


@pytest.mark.parametrize("url,ok", [
    ("https://hooks.example.com/services/T000/B000/XXXX", True),
    ("http://192.168.1.10:8080/nexus", True),
    ("http://100.92.179.60/hook", True),
    ("http://127.0.0.1:9000/x", True),
    ("http://example.com/hook", False),                # plain http to the internet
    ("http://8.8.8.8/hook", False),
    ("https://user:pass@example.com/hook", False),
    ("ftp://example.com/x", False),
    ("https://exa mple.com", False),
    ("javascript:alert(1)", False),
])
def test_webhook_url_validation(url, ok):
    if ok:
        assert ch.validate_webhook_url(url) == url
    else:
        with pytest.raises(ValueError):
            ch.validate_webhook_url(url)


def test_webhook_hint_hides_path():
    assert ch.webhook_hint("https://discord.com/api/webhooks/123/SECRETTOKEN") == "https://discord.com/…"


class _Hook(BaseHTTPRequestHandler):
    received: list = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Hook.received.append((dict(self.headers), body))
        self.send_response(_Hook.status)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def hook_server():
    _Hook.received = []
    _Hook.status = 200
    srv = HTTPServer(("127.0.0.1", 0), _Hook)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/nexus-hook"
    srv.shutdown()
    srv.server_close()


def test_webhook_real_http_with_signature(tmp_path, hook_server):
    nm, db, secrets = _nm(tmp_path)
    secret = "s3cret-signing-key-123"
    secrets.set(ch.SECRET_NAMES["webhook"], hook_server)
    secrets.set(ch.SECRET_NAMES["webhook_signing"], secret)
    nm.update_settings({"channels": {"webhook": {"enabled": True, "min_severity": "warning"}}})
    _notify(nm, rule_for("camera.offline", {"id": 2, "name": "Garasi", "ip": "192.168.1.21", "error": "no route"}))
    assert asyncio.run(nm.deliver_due())["sent"] == 1
    headers, body = _Hook.received[0]
    expected = "sha256=" + hmac.new(secret.encode(), headers["X-Nexus-Timestamp"].encode() + b"." + body,
                                    hashlib.sha256).hexdigest()
    assert headers["X-Nexus-Signature"] == expected and headers["Content-Type"] == "application/json"
    payload = json.loads(body)
    assert payload["notifications"][0]["title"] == "CCTV offline" and "Garasi" in payload["text"]
    _Hook.status = 404                                       # receiver misconfigured: permanent failure
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert asyncio.run(nm.deliver_due())["failed"] == 1
    err = db.query_one("SELECT last_error FROM notification_deliveries ORDER BY id DESC LIMIT 1")["last_error"]
    assert "HTTP 404" in err and "nexus-hook" not in err     # URL path is a secret too


# ------------------------------------------------------------------ API

def _app(settings, **kw):
    """API test app. The real host's disk/memory/load must not add server.health notifications mid-test
    (an overloaded host made these tests flaky); health alerts are tested with synthetic snapshots above."""
    app = _security_app(settings, **kw)
    app.state.notifications._health_alerts = lambda snap: []
    return app


def _telegram_app(settings, transport):
    app = _app(settings)
    app.state.notifications.transport = transport
    return app


def test_api_permissions_and_visibility(settings):
    app = _app(settings)
    with TestClient(app) as admin:
        login(admin, app)
        nm = app.state.notifications
        admin.portal.call(nm.notify, rule_for("security.account_locked", {"username": "x", "ip": "1.2.3.4"}))
        admin.portal.call(nm.notify, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
        assert len(admin.get("/api/notifications").json()["items"]) == 2

        viewer = TestClient(app)
        login(viewer, app, username="viewer1", role="viewer")
        items = viewer.get("/api/notifications").json()["items"]
        assert [n["category"] for n in items] == ["network.router"]
        assert viewer.get("/api/notifications/summary").json()["unread"] == 1
        assert viewer.post("/api/notifications/read", json={}).status_code == 403
        assert viewer.get("/api/notifications/settings").status_code == 403
        assert viewer.post("/api/notifications/channels/telegram/test").status_code == 403
        assert viewer.get("/api/recovery").status_code == 200
        assert viewer.post("/api/recovery/resync").status_code == 403

        operator = TestClient(app)
        login(operator, app, username="operator1", role="operator")
        nid = items[0]["id"]
        r = operator.post("/api/notifications/read", json={"ids": [nid]})
        assert r.json() == {"changed": 1}
        row = app.state.engine.db.query_one("SELECT is_read, read_by FROM notifications WHERE id = ?", (nid,))
        assert row["is_read"] == 1 and row["read_by"] is not None
        assert admin.get("/api/notifications", params={"unread": True}).json()["items"][0]["category"] == "security.login"
        assert admin.post("/api/notifications/read", json={}).json() == {"changed": 1}
        assert admin.get("/api/notifications/summary").json()["unread"] == 0


def test_api_telegram_token_verified_before_storing(settings):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path.endswith("/getMe"):
            good = TOKEN in request.url.path
            return httpx.Response(200 if good else 401, json={"ok": good, "result": {"username": "nexus_bot"},
                                                              "description": "Unauthorized"})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 9}})

    app = _telegram_app(settings, httpx.MockTransport(handler))
    with TestClient(app) as client:
        login(client, app)
        bad = "987654321:" + "B" * 35
        r = client.put("/api/notifications/channels/telegram/token", json={"value": bad})
        assert r.status_code == 424 and "Unauthorized" in r.json()["detail"] and bad not in r.text
        assert app.state.secrets.get(ch.SECRET_NAMES["telegram"]) is None
        assert client.put("/api/notifications/channels/telegram/token", json={"value": "nope"}).status_code == 400
        r = client.put("/api/notifications/channels/telegram/token", json={"value": TOKEN})
        assert r.json() == {"stored": True, "bot_username": "nexus_bot"}
        r = client.put("/api/notifications/settings", json={"channels": {"telegram": {"enabled": True, "chat_id": CHAT}}})
        assert r.status_code == 200 and r.json()["channels"]["telegram"]["token_set"] is True
        assert client.put("/api/notifications/settings", json={"cooldown_s": 1}).status_code == 400
        assert client.post("/api/notifications/channels/telegram/test").json() == {"ok": True, "detail": "message_id 9"}
        s = client.get("/api/notifications/settings")
        assert TOKEN not in s.text and s.json()["delivery"]["telegram"]["pending"] == 0
        audit = json.dumps(app.state.engine.db.query("SELECT * FROM audit_logs"))
        assert TOKEN not in audit and "notifications.telegram_test" in audit
        assert client.delete("/api/notifications/channels/telegram").json() == {"removed": True, "enabled": False}
        assert app.state.secrets.get(ch.SECRET_NAMES["telegram"]) is None


def test_api_webhook_end_to_end_from_real_login_failures(settings, hook_server):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        r = client.put("/api/notifications/channels/webhook", json={"url": hook_server + "/path-secret",
                                                                    "signing_secret": "x" * 20})
        assert r.json()["url_hint"].endswith(":" + hook_server.rsplit(":", 1)[1].split("/")[0] + "/…")
        client.put("/api/notifications/settings", json={"channels": {"webhook": {"enabled": True}}})
        assert "path-secret" not in client.get("/api/notifications/settings").text
        assert client.post("/api/notifications/channels/webhook/test").json()["ok"] is True

        # real path: failed logins for an existing user -> burst alert, then account lock alert
        app.state.auth.create_user("victim", ADMIN_PASSWORD, "viewer")
        other = TestClient(app)
        for _ in range(6):
            other.post("/api/auth/login", json={"username": "victim", "password": "wrong-password-123"})
        titles = [n["title"] for n in client.get("/api/notifications").json()["items"]]
        assert "Percobaan login gagal berulang" in titles and "Akun NEXUS dikunci" in titles
        client.portal.call(app.state.notifications.deliver_due)
        sent = [json.loads(b) for _, b in _Hook.received]
        assert any("Akun NEXUS dikunci" in p["text"] for p in sent)
        assert all(ADMIN_PASSWORD not in p["text"] and "wrong-password" not in p["text"] for p in sent)


def test_api_mark_known_devices(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        db = app.state.engine.db
        now = time.time()
        ids = [db.execute("INSERT INTO devices (mac, ip, status, first_seen, updated_at) VALUES (?, ?, 'online', ?, ?)",
                          (f"aa:aa:aa:aa:aa:0{i}", f"192.168.1.{60 + i}", now, now)) for i in range(3)]
        assert client.get("/api/devices/summary").json()["unknown"] == 3
        assert client.post("/api/devices/mark-known", json={"ids": ids[:2]}).json() == {"changed": ids[:2]}
        assert client.post("/api/devices/mark-known", json={"ids": ids[:2]}).json() == {"changed": []}
        assert [d["id"] for d in client.get("/api/devices", params={"known": False}).json()["items"]] == [ids[2]]
        r = client.patch(f"/api/devices/{ids[2]}", json={"is_known": True})
        assert r.json()["is_known"] is True
        assert client.get("/api/devices/summary").json()["unknown"] == 0
        viewer = TestClient(app)
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.post("/api/devices/mark-known", json={"ids": ids}).status_code == 403


def test_websocket_hides_security_notifications_from_viewers():
    from api.websocket import WebSocketHub
    viewer = SimpleNamespace(can=lambda p: p == "view")
    admin = SimpleNamespace(can=lambda p: True)
    sec = {"category": "security.login", "title": "x"}
    assert not WebSocketHub.allowed(viewer, "notification.new", sec)
    assert WebSocketHub.allowed(admin, "notification.new", sec)
    assert WebSocketHub.allowed(viewer, "notification.new", {"category": "camera.offline"})
    assert not WebSocketHub.allowed(viewer, "security.login_failed", {})


def test_engine_event_to_notification_and_websocket_push(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "hello"
            client.portal.call(app.state.engine.events.publish, "camera.offline",
                               {"id": 4, "name": "Teras", "ip": "192.168.1.40", "previous": "online", "error": "timeout"})
            deadline = time.time() + 5
            got = None
            while time.time() < deadline and got is None:
                msg = ws.receive_json()
                if msg.get("topic") == "notification.new":
                    got = msg["payload"]
            assert got and got["title"] == "CCTV offline" and got["severity"] == "critical"
        assert client.get("/api/notifications/summary").json()["unread_by_severity"]["critical"] == 1


# ------------------------------------------------------------------ scheduler additions

def test_scheduler_trigger_and_revive():
    async def run():
        s = Scheduler()
        runs = []

        async def job():
            runs.append(time.monotonic())
        s.add_job("j", job, 3600)
        await s.start()
        await asyncio.sleep(0.05)
        assert len(runs) == 1
        assert s.trigger("j") is True and s.trigger("missing") is False
        await asyncio.sleep(0.05)
        assert len(runs) == 2
        s.job("j").task.cancel()
        await asyncio.sleep(0.01)
        assert s.dead_jobs() == ["j"]
        assert s.revive("j") is True
        await asyncio.sleep(0.05)
        assert len(runs) == 3 and s.dead_jobs() == [] and s.status()[0]["revived"] == 1
        await s.stop()
    asyncio.run(run())


# ------------------------------------------------------------------ recovery

class Flaky:
    def __init__(self, name, fail_times):
        self.name, self.fail_times, self.starts = name, fail_times, 0

    async def start(self, engine):
        self.starts += 1
        if self.starts <= self.fail_times:
            raise RuntimeError(f"start failure {self.starts}")

    async def stop(self):
        pass


def _recovery_engine(settings, modules, **kw):
    engine = NexusEngine(settings)
    for m in modules:
        engine.register_module(m)
    nm = NotificationManager(engine.db, SecretStore(engine.db, Cipher(os.urandom(32))))
    engine.register_module(nm)
    clock = Clock(time.time())
    rm = RecoveryManager(engine.db, interval=3600, base_delay=10, clock=clock, **kw)
    engine.register_module(rm)
    events = []
    engine.events.subscribe("recovery.*", lambda e: events.append((e.topic, e.payload)))
    return engine, rm, clock, events


def test_recovery_restarts_failed_module_with_backoff(settings):
    async def run():
        flaky = Flaky("flaky", fail_times=2)          # fails at engine start and on the first retry
        engine, rm, clock, events = _recovery_engine(settings, [flaky])
        await engine.start()
        for _ in range(200):                           # first watchdog pass runs at scheduler start (slow under load)
            if rm.modules.get("flaky", {}).get("attempts") == 1:
                break
            await asyncio.sleep(0.05)
        assert engine.module_status()["flaky"]["state"] == "failed"
        assert rm.modules["flaky"]["attempts"] == 1 and rm.modules["flaky"]["next_at"] == clock.t + 10
        await rm.watchdog()
        assert flaky.starts == 2                       # backoff not elapsed: no new attempt
        clock.t += 10
        await rm.watchdog()
        assert engine.module_status()["flaky"]["state"] == "running" and "flaky" not in rm.modules
        assert [t for t, _ in events][:2] == ["recovery.module_failed", "recovery.module_restarted"]
        hist = rm.history()
        assert [(h["action"], h["result"]) for h in reversed(hist)][:3] == [
            ("module_failed", "detected"), ("restart_module", "failed"), ("restart_module", "ok")]
        titles = [r["title"] for r in engine.db.query("SELECT title FROM notifications ORDER BY id")]
        assert titles[:2] == ["Modul flaky gagal", "Modul flaky pulih"]
        await engine.stop()
    asyncio.run(run())


def test_recovery_gives_up_after_limit_and_manual_restart(settings):
    async def run():
        broken = Flaky("broken", fail_times=100)
        engine, rm, clock, events = _recovery_engine(settings, [broken], max_attempts=2)
        await engine.start()
        for _ in range(200):                           # wait for the automatic first retry to finish (slow under load)
            info = rm.modules.get("broken")
            if info and info["attempts"] == 1 and info["next_at"] > clock.t:
                break
            await asyncio.sleep(0.05)
        clock.t += 10
        await rm.watchdog()
        assert rm.modules["broken"]["gave_up"] is True and broken.starts == 3
        clock.t += 1000
        await rm.watchdog()
        assert broken.starts == 3                      # gave up: no endless restart loop
        assert ("recovery.gave_up", {"target": "broken", "attempt": 2, "error": "RuntimeError: start failure 3"}) in events
        crit = engine.db.query("SELECT * FROM notifications WHERE severity = 'critical' AND title LIKE 'Pemulihan%'")
        assert len(crit) == 1
        broken.fail_times = 0
        result = await rm.restart_module("broken")
        assert result["state"] == "running" and "broken" not in rm.modules
        with pytest.raises(KeyError):
            await rm.restart_module("recovery")
        await engine.stop()
    asyncio.run(run())


def test_recovery_job_failing_and_recovered_and_dead_loop(settings):
    async def run():
        engine, rm, clock, events = _recovery_engine(settings, [])
        state = {"ok": False}

        async def job():
            if not state["ok"]:
                raise RuntimeError("upstream down")
        engine.scheduler.add_job("probe", job, 0.02, max_backoff=0.1)
        await engine.start()
        await asyncio.sleep(0.4)
        await rm.watchdog()
        assert ("recovery.job_failing" in [t for t, _ in events]) and "probe" in rm.status()["failing_jobs"]
        state["ok"] = True
        engine.scheduler.trigger("probe")
        await asyncio.sleep(0.05)
        await rm.watchdog()
        assert "recovery.job_recovered" in [t for t, _ in events]
        engine.scheduler.job("probe").task.cancel()
        await asyncio.sleep(0.01)
        await rm.watchdog()
        assert engine.scheduler.dead_jobs() == [] and engine.scheduler.job("probe").revived == 1
        await engine.stop()
    asyncio.run(run())


def test_recovery_api_check_alerts_only_after_it_was_up():
    state = {"status": 200}

    def handler(request):
        if state["status"] is None:
            raise httpx.ConnectError("connection refused")
        return httpx.Response(state["status"], json={"status": "ok"})

    async def run():
        events = []
        em = EventManager()
        em.subscribe("recovery.*", lambda e: events.append(e.topic))
        rm = RecoveryManager(None, api_url="http://127.0.0.1:8000/api/health", transport=httpx.MockTransport(handler))
        rm.engine = SimpleNamespace(events=em)
        rm._record = lambda *a, **k: asyncio.sleep(0)
        state["status"] = None
        assert await rm._check_api() is None and events == []      # never reachable yet (e.g. test client)
        state["status"] = 200
        assert await rm._check_api() is True
        state["status"] = None
        for _ in range(3):
            assert await rm._check_api() is False
        assert events == ["recovery.api_unreachable"]
        await rm._check_api()
        assert events == ["recovery.api_unreachable"]                # alerted once
        state["status"] = 200
        await rm._check_api()
        assert events[-1] == "recovery.api_recovered" and rm.api["failures"] == 0
        rm.instance_id = "abc123"                               # another process answers on our address
        assert await rm._check_api() is False and "another process" in rm.api["last_error"]
    asyncio.run(run())


def test_new_login_location_not_raised_on_first_login(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        auth = app.state.auth
        uid = auth.db.query_one("SELECT id FROM users WHERE username = 'admin'")["id"]
        assert auth.is_new_location(uid, "testclient") is False          # first login ever
        r = client.get("/api/health")
        assert r.headers["x-nexus-instance"] == app.state.instance_id
        now = time.time()
        auth.db.execute("INSERT INTO login_history (user_id, username, ts, client_ip, success) VALUES (?, 'admin', ?,"
                        " '100.92.179.60', 1)", (uid, now))
        assert auth.is_new_location(uid, "100.92.179.60") is True        # known user, new address
        auth.db.execute("INSERT INTO login_history (user_id, username, ts, client_ip, success) VALUES (?, 'admin', ?,"
                        " 'testclient', 1)", (uid, now))
        assert auth.is_new_location(uid, "testclient") is False          # second login from a known address


def test_recovery_database_check(settings, monkeypatch):
    async def run():
        engine, rm, clock, events = _recovery_engine(settings, [])
        await engine.start()
        for _ in range(200):                           # first watchdog pass runs in the background (slow under load)
            if rm.database["ok"] is not None:
                break
            await asyncio.sleep(0.05)
        assert rm.database["ok"] is True
        orig = engine.db.execute

        def broken(*a, **k):
            raise sqlite3.OperationalError("disk I/O error")
        monkeypatch.setattr(engine.db, "execute", broken)
        await rm._check_database()
        assert rm.database["ok"] is False and "recovery.database_error" in [t for t, _ in events]
        monkeypatch.setattr(engine.db, "execute", orig)
        await rm._check_database()
        assert "recovery.database_recovered" in [t for t, _ in events]
        await engine.stop()
    asyncio.run(run())


def test_recovery_resyncs_after_router_returns_and_detects_loop_lag(settings):
    async def run():
        engine, rm, clock, events = _recovery_engine(settings, [])
        runs = {"ping_monitor": 0, "camera_check": 0}

        def mk(name):
            async def job():
                runs[name] += 1
            return job
        for name in runs:
            engine.scheduler.add_job(name, mk(name), 3600)
        await engine.start()
        await asyncio.sleep(0.05)
        assert runs == {"ping_monitor": 1, "camera_check": 1}
        await engine.events.publish("network.gateway_down", {"ip": "192.168.1.1", "role": "gateway"})
        await engine.events.publish("network.gateway_up", {"ip": "192.168.1.1", "role": "gateway"})
        await asyncio.sleep(0.05)
        assert runs == {"ping_monitor": 2, "camera_check": 2}
        sync = [p for t, p in events if t == "recovery.sync"][0]
        assert sync["jobs"] == ["ping_monitor", "camera_check"] and sync["target"] == "Router"
        await engine.events.publish("network.gateway_up", {"ip": "192.168.1.1"})   # no outage recorded: no resync
        await asyncio.sleep(0.05)
        assert runs["ping_monitor"] == 2
        time.sleep(3.2)                                   # block the event loop like a stuck call would
        await asyncio.sleep(1.1)
        await rm.watchdog()
        assert any(t == "recovery.loop_lag" and p["lag_s"] >= 2.0 for t, p in events)
        await engine.stop()
    asyncio.run(run())


def test_recovery_rechecks_dropped_remote_method(settings, monkeypatch):
    import core.recovery as rec
    monkeypatch.setattr(rec, "REMOTE_RECHECK", (0.05, 0.05))

    async def run():
        engine, rm, clock, events = _recovery_engine(settings, [])
        runs = []

        async def remote_job():
            runs.append(1)
        engine.scheduler.add_job("remote_manager", remote_job, 3600)
        await engine.start()
        await asyncio.sleep(0.05)
        await engine.events.publish("remote.disconnected", {"method": "zerotier", "from": "CONNECTED",
                                                            "status": "DISCONNECTED", "error": "timeout"})
        await engine.events.publish("remote.disconnected", {"method": "wireguard", "from": "NOT CONFIGURED",
                                                            "status": "DISCONNECTED"})
        await asyncio.sleep(0.3)
        assert len(runs) == 3                             # initial run + 2 rechecks (wireguard ignored)
        actions = [(h["target"], h["action"], h["result"]) for h in reversed(rm.history())]
        assert actions[-1] == ("remote:zerotier", "recheck", "gave_up")
        assert not any(t == "remote:wireguard" for t, _, _ in actions)
        await engine.stop()
    asyncio.run(run())


def test_sd_notify_real_socket(tmp_path, monkeypatch):
    path = str(tmp_path / "notify.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(path)
    srv.settimeout(2)
    try:
        monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
        assert sd_notify("READY=1") is False                 # not under systemd: no-op
        monkeypatch.setenv("NOTIFY_SOCKET", path)
        assert sd_notify("READY=1") is True
        assert srv.recv(100) == b"READY=1"
    finally:
        srv.close()
    abstract = f"@nexus-test-{os.getpid()}"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind("\0" + abstract[1:])
    srv.settimeout(2)
    try:
        monkeypatch.setenv("NOTIFY_SOCKET", abstract)
        assert sd_notify("WATCHDOG=1") is True and srv.recv(100) == b"WATCHDOG=1"
    finally:
        srv.close()


@pytest.mark.skipif(os.environ.get("NEXUS_NETWORK_TESTS") != "1", reason="network test (NEXUS_NETWORK_TESTS=1)")
def test_real_telegram_api_rejects_invalid_token():
    """Talks to the real api.telegram.org with a random, well-formed token: proves the URL/method
    shape and that the error path reports Telegram's answer without the token."""
    import secrets as pysecrets
    token = "1" + "".join(pysecrets.choice("0123456789") for _ in range(9)) + ":AA" + pysecrets.token_urlsafe(26)[:33]
    assert ch.valid_telegram_token(token)
    with pytest.raises(ch.ChannelError) as exc:
        asyncio.run(ch.TelegramChannel(token, CHAT).verify())
    assert "HTTP 401" in str(exc.value) and token not in str(exc.value) and exc.value.retry is False


def test_enabled_channel_without_secret_is_not_queued(tmp_path):
    """Regression (Tahap 15): webhook enabled but no URL stored queued a delivery that could only fail."""
    nm, db, secrets = _nm(tmp_path)
    nm.update_settings({"channels": {"webhook": {"enabled": True}, "telegram": {"enabled": True, "chat_id": CHAT}}})
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.1"}))
    assert db.query("SELECT * FROM notification_deliveries") == []
    secrets.set(ch.SECRET_NAMES["webhook"], "https://hooks.example.org/x")
    _notify(nm, rule_for("network.gateway_down", {"ip": "192.168.1.2"}))
    assert [r["channel"] for r in db.query("SELECT channel FROM notification_deliveries")] == ["webhook"]


def test_api_telegram_find_chat_id(settings):
    def handler(request):
        if request.url.path.endswith("/getMe"):
            return httpx.Response(200, json={"ok": True, "result": {"username": "nexus_bot"}})
        if request.url.path.endswith("/getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": [
                {"update_id": 1, "message": {"date": 100, "text": "rahasia pribadi", "chat": {"id": 555111, "type": "private", "first_name": "Budi", "last_name": "S"}}},
                {"update_id": 2, "my_chat_member": {"date": 200, "chat": {"id": -1001234567890, "type": "supergroup", "title": "CCTV Kantor"}}},
                {"update_id": 3, "message": {"date": 150, "text": "lagi", "chat": {"id": 555111, "type": "private", "first_name": "Budi", "last_name": "S"}}},
                {"update_id": 4, "callback_query": {"id": "x"}}]})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    app = _telegram_app(settings, httpx.MockTransport(handler))
    with TestClient(app) as client:
        login(client, app)
        assert client.get("/api/notifications/channels/telegram/chats").status_code == 409     # no token yet
        client.put("/api/notifications/channels/telegram/token", json={"value": TOKEN})
        r = client.get("/api/notifications/channels/telegram/chats")
        chats = r.json()["chats"]
        assert [c["chat_id"] for c in chats] == ["-1001234567890", "555111"]                    # newest first, no duplicates
        assert chats[1]["name"] == "Budi S" and chats[0]["type"] == "supergroup"
        assert "rahasia" not in r.text and TOKEN not in r.text                                  # message texts are not exposed
        viewer = TestClient(app)
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/notifications/channels/telegram/chats").status_code == 403


def test_api_telegram_find_chat_id_reports_telegram_errors(settings):
    def handler(request):
        if request.url.path.endswith("/getMe"):
            return httpx.Response(200, json={"ok": True, "result": {"username": "nexus_bot"}})
        return httpx.Response(409, json={"ok": False, "description": "Conflict: can't use getUpdates method while webhook is active"})

    app = _telegram_app(settings, httpx.MockTransport(handler))
    with TestClient(app) as client:
        login(client, app)
        client.put("/api/notifications/channels/telegram/token", json={"value": TOKEN})
        r = client.get("/api/notifications/channels/telegram/chats")
        assert r.status_code == 424 and "webhook is active" in r.json()["detail"] and TOKEN not in r.text
