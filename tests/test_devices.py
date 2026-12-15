import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login

from database.database import Database
from monitoring.device_manager import DeviceError, DeviceManager, NotFound


def obs(mac, ip, alive=True, **kw):
    o = {"mac": mac, "ip": ip, "ipv6": None, "interface": "eth0", "vendor": None, "mac_random": False,
         "alive": alive, "methods": ["arp", "icmp"] if alive else [], "rtt_ms": 1.5 if alive else None,
         "ttl": 64 if alive else None, "is_gateway": False, "is_self": False, "os_guess": None,
         "category": "Unknown Device", "category_reason": "test"}
    o.update(kw)
    return o


@pytest.fixture
def dm(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    return DeviceManager(db)


def test_new_device_lifecycle(dm):
    now = time.time()
    r = dm.apply_scan([obs("aa:aa:aa:aa:aa:01", "192.168.1.100", category="CCTV", open_ports=[80, 554])], now)
    assert r["new"] == 1 and r["events"][0][0] == "device.new"
    dev = dm.list_devices()["items"][0]
    assert dev["status"] == "online" and dev["category"] == "CCTV" and dev["open_ports"] == [80, 554]

    # one miss: still online (no flapping), second miss: offline
    r = dm.apply_scan([obs("aa:aa:aa:aa:aa:01", "192.168.1.100", alive=False)], now + 60, offline_after=2)
    assert r["offline"] == 0 and dm.get_device(dev["id"])["status"] == "online"
    r = dm.apply_scan([obs("aa:aa:aa:aa:aa:01", "192.168.1.100", alive=False)], now + 120, offline_after=2)
    assert r["offline"] == 1 and dm.get_device(dev["id"])["status"] == "offline"

    # back online with a new IP
    r = dm.apply_scan([obs("aa:aa:aa:aa:aa:01", "192.168.1.150")], now + 180)
    topics = [t for t, _ in r["events"]]
    assert "device.online" in topics and "device.ip_changed" in topics
    events = [h["event"] for h in dm.history(dev["id"])]
    assert events == ["online", "ip_change", "offline", "new"]


def test_dead_unknown_device_not_created(dm):
    r = dm.apply_scan([obs("aa:aa:aa:aa:aa:02", "192.168.1.5", alive=False)], time.time())
    assert r["new"] == 0 and dm.list_devices()["total"] == 0


def test_device_absent_from_scan_goes_offline(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:aa:03", "192.168.1.3")], now)
    dm.apply_scan([], now + 60, offline_after=1)
    assert dm.list_devices()["items"][0]["status"] == "offline"


def test_manual_category_and_name_preserved(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:aa:04", "192.168.1.100", category="CCTV")], now)
    dev_id = dm.list_devices()["items"][0]["id"]
    dev, changes = dm.update_device(dev_id, custom_name="  CCTV   PRODUKSI 1 ", category="IP Camera", notes="pintu")
    assert dev["custom_name"] == "CCTV PRODUKSI 1" and dev["category"] == "IP Camera" and dev["category_manual"]
    assert changes["category"] == ["CCTV", "IP Camera"]
    dm.apply_scan([obs("aa:aa:aa:aa:aa:04", "192.168.1.100", category="CCTV", open_ports=[554])], now + 60)
    assert dm.get_device(dev_id)["category"] == "IP Camera"          # scanner did not override
    dm.update_device(dev_id, category="auto")
    dm.apply_scan([obs("aa:aa:aa:aa:aa:04", "192.168.1.100", category="CCTV", open_ports=[554])], now + 120)
    assert dm.get_device(dev_id)["category"] == "CCTV"


def test_update_validation(dm):
    dm.apply_scan([obs("aa:aa:aa:aa:aa:05", "192.168.1.5")], time.time())
    dev_id = dm.list_devices()["items"][0]["id"]
    with pytest.raises(DeviceError):
        dm.update_device(dev_id, category="Toaster")
    with pytest.raises(DeviceError):
        dm.update_device(dev_id, custom_name="x" * 65)
    with pytest.raises(DeviceError):
        dm.update_device(dev_id)
    with pytest.raises(NotFound):
        dm.update_device(9999, notes="x")


def test_unmonitored_device_is_frozen(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:aa:06", "192.168.1.6")], now)
    dev_id = dm.list_devices()["items"][0]["id"]
    dm.update_device(dev_id, is_monitored=False)
    r = dm.apply_scan([], now + 60, offline_after=1)
    assert r["offline"] == 0 and dm.get_device(dev_id)["status"] == "online"
    assert dm.summary()["total"] == 0


def test_delete_and_self_protection(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:aa:07", "192.168.1.7"),
                   obs("aa:aa:aa:aa:aa:08", "192.168.1.38", is_self=True, category="Server", methods=["local"])], now)
    items = {d["ip"]: d for d in dm.list_devices()["items"]}
    with pytest.raises(DeviceError):
        dm.delete_device(items["192.168.1.38"]["id"])
    dm.delete_device(items["192.168.1.7"]["id"])
    assert dm.list_devices()["total"] == 1


def test_list_filter_sort_paginate(dm):
    now = time.time()
    dm.apply_scan([obs(f"aa:aa:aa:aa:ab:{i:02x}", f"192.168.1.{i}", category="CCTV" if i % 2 else "Laptop")
                   for i in (2, 10, 100, 9, 21)], now)
    ips = [d["ip"] for d in dm.list_devices()["items"]]
    assert ips == ["192.168.1.2", "192.168.1.9", "192.168.1.10", "192.168.1.21", "192.168.1.100"]  # numeric sort
    assert dm.list_devices(category="CCTV")["total"] == 2
    p = dm.list_devices(per_page=2, page=3)
    assert p["pages"] == 3 and len(p["items"]) == 1
    assert dm.list_devices(search="192.168.1.10")["total"] == 2   # .10 and .100
    assert dm.list_devices(new_since=now + 10)["total"] == 0
    with pytest.raises(DeviceError):
        dm.list_devices(sort="ip; DROP TABLE devices")


def test_interfaces_upsert_removes_stale(dm):
    base = {"mac": None, "ipv4": None, "ipv6": None, "kind": "ethernet", "is_up": 1, "speed_mbps": None, "mtu": 1500}
    dm.upsert_interfaces([{**base, "name": "eth0"}, {**base, "name": "eth1"}])
    dm.upsert_interfaces([{**base, "name": "eth0"}])
    assert [i["name"] for i in dm.interfaces()] == ["eth0"]


# ---------------- API ----------------

def test_device_api(settings):
    from app import create_app
    app = create_app(settings)
    sc = app.state.scanner

    async def fake_scan():  # deterministic: no real LAN traffic in this test
        now = time.time()
        r = await __import__("asyncio").to_thread(
            app.state.device_manager.apply_scan,
            [obs("aa:aa:aa:aa:ac:01", "192.168.1.100", category="CCTV")], now)
        return {"observed": 1, "new": r["new"]}
    sc._scan = fake_scan

    with TestClient(app) as client:

        login(client, app)
        r = client.post("/api/network/scan")
        assert r.status_code == 200
        lst = client.get("/api/devices", params={"category": "CCTV"}).json()
        assert lst["total"] == 1
        dev_id = lst["items"][0]["id"]

        r = client.patch(f"/api/devices/{dev_id}", json={"custom_name": "CCTV PRODUKSI 1", "notes": "gudang"})
        assert r.status_code == 200 and r.json()["custom_name"] == "CCTV PRODUKSI 1"
        assert client.patch(f"/api/devices/{dev_id}", json={"category": "Toaster"}).status_code == 400
        assert client.patch(f"/api/devices/{dev_id}", json={"custom_name": "x" * 100}).status_code == 422
        assert client.get("/api/devices/999").status_code == 404
        assert client.get("/api/devices", params={"sort": "evil"}).status_code == 422

        hist = client.get(f"/api/devices/{dev_id}/history").json()
        assert [h["event"] for h in hist] == ["updated", "new"]
        assert client.get("/api/devices/summary").json()["by_category"] == {"CCTV": 1}
        assert len(client.get("/api/devices/categories").json()) == 10
        assert client.get("/api/network/interfaces").status_code == 200

        assert client.delete(f"/api/devices/{dev_id}").json() == {"deleted": dev_id}
        entries = app.state.audit.query()
        assert [a["action"] for a in entries] == ["device.delete", "device.update", "network.scan", "auth.login"]
        assert all(a["username"] == "admin" and a["user_id"] for a in entries)   # attributed to the user


# ---------------- automatic "dikenal" after uninterrupted online time ----------------

DAY = 86400


def _known(dm, dev_id):
    d = dm.get_device(dev_id)
    return d["is_known"], d["known_source"]


def test_auto_known_after_uninterrupted_online(dm):
    now = time.time()
    mac = "aa:aa:aa:aa:bb:01"
    dm.apply_scan([obs(mac, "192.168.1.60")], now, known_after=3 * DAY)
    dev_id = dm.list_devices()["items"][0]["id"]
    d = dm.get_device(dev_id)
    assert d["is_known"] is False and d["online_since"] == now            # a new IP starts as "belum dikenal"
    # online every scan, one missed scan is not a disconnect (offline_after=2)
    dm.apply_scan([obs(mac, "192.168.1.60")], now + DAY, known_after=3 * DAY)
    dm.apply_scan([obs(mac, "192.168.1.60", alive=False)], now + 2 * DAY, offline_after=2, known_after=3 * DAY)
    r = dm.apply_scan([obs(mac, "192.168.1.60")], now + 3 * DAY - 60, known_after=3 * DAY)
    assert _known(dm, dev_id) == (False, None) and not [t for t, _ in r["events"] if t == "device.known"]
    r = dm.apply_scan([obs(mac, "192.168.1.60")], now + 3 * DAY, known_after=3 * DAY)
    assert _known(dm, dev_id) == (True, "auto")
    assert [p for t, p in r["events"] if t == "device.known"][0]["id"] == dev_id
    assert dm.history(dev_id)[0]["event"] == "known"
    assert dm.get_device(dev_id)["known_at"] == now + 3 * DAY
    # stays known even if it disconnects later
    dm.apply_scan([], now + 3 * DAY + 60, offline_after=1, known_after=3 * DAY)
    assert _known(dm, dev_id) == (True, "auto")


def test_disconnect_restarts_the_three_days(dm):
    now = time.time()
    mac = "aa:aa:aa:aa:bb:02"
    dm.apply_scan([obs(mac, "192.168.1.61")], now)
    dev_id = dm.list_devices()["items"][0]["id"]
    dm.apply_scan([], now + 2 * DAY, offline_after=1)                     # disconnected (absent from the scan)
    assert dm.get_device(dev_id)["online_since"] is None
    dm.apply_scan([obs(mac, "192.168.1.61")], now + 2 * DAY + 60)          # back: the period starts again
    assert dm.get_device(dev_id)["online_since"] == now + 2 * DAY + 60
    dm.apply_scan([obs(mac, "192.168.1.61")], now + 4 * DAY)               # 4 days since first seen, only 2 online
    assert _known(dm, dev_id) == (False, None)
    dm.apply_scan([obs(mac, "192.168.1.61")], now + 5 * DAY + 60)
    assert _known(dm, dev_id) == (True, "auto")
    # an observed-but-dead device also counts as a disconnect
    mac2 = "aa:aa:aa:aa:bb:03"
    dm.apply_scan([obs(mac2, "192.168.1.62")], now)
    id2 = dm.list_devices(search="192.168.1.62")["items"][0]["id"]
    dm.apply_scan([obs(mac2, "192.168.1.62", alive=False)], now + DAY, offline_after=1)
    assert dm.get_device(id2)["status"] == "offline" and dm.get_device(id2)["online_since"] is None


def test_admin_decision_is_never_overridden(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:bb:04", "192.168.1.63"), obs("aa:aa:aa:aa:bb:05", "192.168.1.64"),
                   obs("aa:aa:aa:aa:bb:06", "192.168.1.65", is_self=True)], now)
    ids = {d["ip"]: d["id"] for d in dm.list_devices()["items"]}
    # admin marks .63 known then un-marks it: it must stay "belum dikenal"
    dm.update_device(ids["192.168.1.63"], is_known=True)
    dm.update_device(ids["192.168.1.63"], is_known=False)
    assert _known(dm, ids["192.168.1.63"]) == (False, "manual")
    # saving other fields does not count as a known decision
    dm.update_device(ids["192.168.1.64"], custom_name="Printer", is_known=False)
    assert _known(dm, ids["192.168.1.64"]) == (False, None)
    dm.apply_scan([obs("aa:aa:aa:aa:bb:04", "192.168.1.63"), obs("aa:aa:aa:aa:bb:05", "192.168.1.64"),
                   obs("aa:aa:aa:aa:bb:06", "192.168.1.65", is_self=True)], now + 4 * DAY)
    assert _known(dm, ids["192.168.1.63"]) == (False, "manual")
    assert _known(dm, ids["192.168.1.64"]) == (True, "auto")
    assert dm.get_device(ids["192.168.1.65"])["is_known"] is False          # the server itself is not labelled
    # bulk / mark-known decisions are manual too
    dm.mark_known([ids["192.168.1.63"]], True)
    assert _known(dm, ids["192.168.1.63"]) == (True, "manual")
    dm.bulk_update([ids["192.168.1.64"]], is_known=False)
    assert _known(dm, ids["192.168.1.64"]) == (False, "manual")


def test_auto_known_off_and_unmonitored(dm):
    now = time.time()
    dm.apply_scan([obs("aa:aa:aa:aa:bb:07", "192.168.1.66"), obs("aa:aa:aa:aa:bb:08", "192.168.1.67")], now)
    ids = {d["ip"]: d["id"] for d in dm.list_devices()["items"]}
    dm.apply_scan([obs("aa:aa:aa:aa:bb:07", "192.168.1.66"), obs("aa:aa:aa:aa:bb:08", "192.168.1.67")],
                  now + 4 * DAY, known_after=None)
    assert not dm.get_device(ids["192.168.1.66"])["is_known"]              # 0 / None = automatic marking off
    # unmonitored: not observed, so the uninterrupted period restarts when monitoring is re-enabled
    dm.update_device(ids["192.168.1.67"], is_monitored=False)
    dm.apply_scan([obs("aa:aa:aa:aa:bb:08", "192.168.1.67")], now + 5 * DAY)
    assert not dm.get_device(ids["192.168.1.67"])["is_known"]
    dm.update_device(ids["192.168.1.67"], is_monitored=True)
    dm.apply_scan([obs("aa:aa:aa:aa:bb:08", "192.168.1.67")], now + 6 * DAY)
    d = dm.get_device(ids["192.168.1.67"])
    assert not d["is_known"] and d["online_since"] == now + 6 * DAY
    dm.apply_scan([obs("aa:aa:aa:aa:bb:08", "192.168.1.67")], now + 9 * DAY)
    assert _known(dm, ids["192.168.1.67"]) == (True, "auto")


def test_migration_013_backfill(tmp_path):
    """Devices that existed before the feature: admin choices become 'manual', online ones get online_since from
    their history, so a device already online 3+ days is labelled at the first scan after the upgrade."""
    import json
    import sqlite3
    from pathlib import Path
    db = Database(tmp_path / "m.db")
    db.migrate()
    now = time.time()
    rows = [("aa:00:00:00:00:01", "online", 0), ("aa:00:00:00:00:02", "online", 1), ("aa:00:00:00:00:03", "offline", 0),
            ("aa:00:00:00:00:04", "online", 0)]
    for mac, status, known in rows:
        db.execute("INSERT INTO devices(mac, ip, status, is_known, first_seen, last_seen, updated_at)"
                   " VALUES (?, '192.168.1.9', ?, ?, ?, ?, ?)", (mac, status, known, now - 10 * DAY, now, now))
    ids = {r["mac"]: r["id"] for r in db.query("SELECT id, mac FROM devices")}
    db.execute("INSERT INTO device_history(device_id, ts, event) VALUES (?, ?, 'online')", (ids["aa:00:00:00:00:01"], now - 4 * DAY))
    db.execute("INSERT INTO device_history(device_id, ts, event) VALUES (?, ?, 'online')", (ids["aa:00:00:00:00:04"], now - DAY))
    db.execute("INSERT INTO device_history(device_id, ts, event, detail) VALUES (?, ?, 'updated', ?)",
               (ids["aa:00:00:00:00:04"], now - 2 * DAY, json.dumps({"is_known": 0})))
    # rewind: undo what 013 did, then run its SQL as an upgrade would
    conn = sqlite3.connect(tmp_path / "m.db")
    conn.execute("UPDATE devices SET online_since = NULL, known_source = NULL")
    conn.executescript((Path(__file__).resolve().parents[1] / "database/migrations/013_device_auto_known.sql")
                       .read_text().split("ALTER TABLE devices ADD COLUMN known_source")[1].split("\n", 1)[1])
    conn.close()
    got = {r["mac"]: (r["online_since"], r["known_source"]) for r in db.query("SELECT * FROM devices")}
    assert got["aa:00:00:00:00:01"] == (now - 4 * DAY, None)
    assert got["aa:00:00:00:00:02"][1] == "manual"
    assert got["aa:00:00:00:00:03"] == (None, None)
    assert got["aa:00:00:00:00:04"] == (now - DAY, "manual")
    dm = DeviceManager(db)
    r = dm.apply_scan([obs(m, "192.168.1.9") for m in ids], now + 60)
    assert [p["mac"] for t, p in r["events"] if t == "device.known"] == ["aa:00:00:00:00:01"]


def test_device_api_reports_known_threshold(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)
        assert client.get("/api/devices").json()["known_after_days"] == 3
        app.state.device_manager.apply_scan([obs("aa:aa:aa:aa:bd:01", "192.168.1.70")], time.time())
        dev_id = client.get("/api/devices").json()["items"][0]["id"]
        d = client.get(f"/api/devices/{dev_id}").json()
        assert d["known_after_days"] == 3 and d["online_since"] and d["known_source"] is None
