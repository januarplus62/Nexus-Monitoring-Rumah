"""Device list tidy-up: bulk edits, stale candidates, name suggestions, automatic cleanup and the API."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from database.database import Database
from database.models import SettingsRepo
from monitoring import device_cleanup as dc
from monitoring.device_manager import DeviceError, DeviceManager, NotFound
from tests.conftest import login
from tests.test_devices import obs

DAY = 86400


@pytest.fixture
def dm(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    return DeviceManager(db)


def add(dm, mac, ip, *, age_days=0.0, status="online", **kw):
    """Create a device through the real scan path, then age it to the wanted state."""
    now = time.time()
    dm.apply_scan([obs(mac, ip, **kw)], now, offline_after=10**6)   # earlier devices stay online
    dev = dm.db.query_one("SELECT id FROM devices WHERE mac = ?", (mac,))
    if status != "online" or age_days:
        dm.db.execute("UPDATE devices SET status = ?, last_seen = ? WHERE id = ?",
                      (status, now - age_days * DAY, dev["id"]))
    return dev["id"]


def add_camera(db, name, ip, channel=None, device_id=None):
    now = time.time()
    return db.execute("INSERT INTO cameras(name, ip, channel, device_id, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                      (name, ip, channel, device_id, now, now))


# ---------------------------------------------------------------- bulk edits

def test_bulk_update(dm):
    a = add(dm, "aa:00:00:00:00:01", "192.168.1.11")
    b = add(dm, "aa:00:00:00:00:02", "192.168.1.12")
    s = add(dm, "aa:00:00:00:00:03", "192.168.1.13", is_self=True)
    changed = dm.bulk_update([a, b, s], category="Laptop", is_known=True)
    assert sorted(changed) == sorted([a, b, s])           # self gets the category, but not the known flag
    assert dm.get_device(a)["category"] == "Laptop" and dm.get_device(a)["category_manual"]
    assert dm.get_device(a)["is_known"] and not dm.get_device(s)["is_known"]
    assert dm.bulk_update([a, b], category="Laptop", is_known=True) == []          # nothing new: no changes
    assert dm.bulk_update([a], category="auto") == [a] and not dm.get_device(a)["category_manual"]
    assert dm.bulk_update([b], is_monitored=False) == [b] and not dm.get_device(b)["is_monitored"]
    assert dm.history(b)[0]["event"] == "updated" and '"is_monitored": 0' in dm.history(b)[0]["detail"]
    with pytest.raises(DeviceError):
        dm.bulk_update([a])                                    # no change requested
    with pytest.raises(DeviceError):
        dm.bulk_update([], is_known=True)
    with pytest.raises(DeviceError):
        dm.bulk_update([a], category="Toaster")
    with pytest.raises(DeviceError):
        dm.bulk_update(list(range(1, 1002)), is_known=True)


def test_bulk_rename_is_atomic(dm):
    a = add(dm, "aa:00:00:00:01:01", "192.168.1.21")
    b = add(dm, "aa:00:00:00:01:02", "192.168.1.22")
    out = dm.bulk_rename({a: "  CCTV   Gudang ", b: "HP Rina"})
    assert {o["id"]: o["new"] for o in out} == {a: "CCTV Gudang", b: "HP Rina"}
    assert dm.get_device(a)["display_name"] == "CCTV Gudang"
    assert dm.bulk_rename({a: "CCTV Gudang"}) == []                  # unchanged
    assert dm.bulk_rename({b: "   "})[0]["new"] is None             # blank clears the name
    with pytest.raises(DeviceError):
        dm.bulk_rename({a: "x" * 65})
    with pytest.raises(NotFound):
        dm.bulk_rename({a: "Baru", 9999: "Hilang"})
    assert dm.get_device(a)["custom_name"] == "CCTV Gudang"           # whole batch rolled back


def test_bulk_delete_skips_server(dm):
    a = add(dm, "aa:00:00:00:02:01", "192.168.1.31")
    s = add(dm, "aa:00:00:00:02:02", "192.168.1.32", is_self=True)
    cam = add_camera(dm.db, "Gudang", "192.168.1.31", device_id=a)
    deleted = dm.bulk_delete([a, s, 4242])
    assert [d["id"] for d in deleted] == [a] and deleted[0]["mac"] == "aa:00:00:00:02:01"
    assert dm.get_device(s)["is_self"]
    assert dm.db.query_one("SELECT device_id FROM cameras WHERE id = ?", (cam,))["device_id"] is None
    assert dm.db.query_one("SELECT COUNT(*) n FROM device_history WHERE device_id = ?", (a,))["n"] == 0


def test_list_unnamed_filter_and_camera_names(dm):
    a = add(dm, "aa:00:00:00:03:01", "192.168.1.41")
    add(dm, "aa:00:00:00:03:02", "192.168.1.42")
    dm.bulk_rename({a: "Router"})
    add_camera(dm.db, "R.KANTOR", "192.168.1.42")
    assert [d["ip"] for d in dm.list_devices(named=False)["items"]] == ["192.168.1.42"]
    assert [d["ip"] for d in dm.list_devices(named=True)["items"]] == ["192.168.1.41"]
    assert dm.list_devices(named=False)["items"][0]["camera_names"] == "R.KANTOR"


# ---------------------------------------------------------------- candidates

def test_candidates_reasons_and_protections(dm):
    db = dm.db
    stale_rand = add(dm, "02:00:00:00:04:01", "192.168.1.51", age_days=10, status="offline", mac_random=True)
    fresh_off = add(dm, "aa:00:00:00:04:02", "192.168.1.52", age_days=1, status="offline")
    # a phone that rotated its private MAC: old entry offline, a new one online on the same IP
    old_phone = add(dm, "02:00:00:00:04:03", "192.168.1.53", age_days=0.2, status="offline", mac_random=True)
    new_phone = add(dm, "02:00:00:00:04:04", "192.168.1.53", mac_random=True)
    named = add(dm, "aa:00:00:00:04:05", "192.168.1.55", age_days=40, status="offline")
    dm.bulk_rename({named: "Laptop kantor"})
    noted = add(dm, "aa:00:00:00:04:06", "192.168.1.56", age_days=40, status="offline")
    dm.update_device(noted, notes="dipinjam")
    cam_dev = add(dm, "aa:00:00:00:04:07", "192.168.1.57", age_days=40, status="offline")
    add_camera(db, "Gudang", "192.168.1.57")
    known_fixed = add(dm, "aa:00:00:00:04:08", "192.168.1.58", age_days=40, status="offline")
    known_rand = add(dm, "02:00:00:00:04:09", "192.168.1.59", age_days=40, status="offline", mac_random=True)
    dm.mark_known([known_fixed, known_rand])
    server = add(dm, "aa:00:00:00:04:10", "192.168.1.60", age_days=40, status="offline", is_self=True)

    c = dc.candidates(db, 7)
    items = {x["id"]: x for x in c["items"]}
    assert set(items) == {stale_rand, old_phone, named, noted, cam_dev, known_fixed, known_rand}
    assert fresh_off not in items and new_phone not in items and server not in items
    assert items[stale_rand]["reasons"] == ["stale", "random_mac"] and items[stale_rand]["recommended"]
    assert items[old_phone]["reasons"] == ["replaced", "random_mac"]
    assert items[old_phone]["replaced_by"][0]["id"] == new_phone and items[old_phone]["recommended"]
    assert items[named]["protections"] == ["named"]
    assert items[noted]["protections"] == ["notes"]
    assert items[cam_dev]["protections"] == ["camera"]
    assert items[known_fixed]["protections"] == ["known_fixed"]
    assert items[known_rand]["recommended"]              # 'known' alone does not protect a private MAC
    assert c["recommended"] == 3 and c["total"] == 7
    assert [x["recommended"] for x in c["items"]] == sorted([x["recommended"] for x in c["items"]], reverse=True)

    assert {x["id"] for x in dc.candidates(db, 60)["items"]} == {old_phone}     # only the replaced one
    with pytest.raises(dc.CleanupError):
        dc.candidates(db, 5)


# ---------------------------------------------------------------- names

@pytest.mark.parametrize("vendor,expected", [
    ("Tiandy Technologies", "Tiandy"), ("Samsung Electronics", "Samsung"), ("zte", "ZTE"),
    ("Intel Corporate", "Intel"), ("ASUSTek Computer", "ASUSTek"), ("Xiaomi Communications Co.,Ltd", "Xiaomi"),
    ("Best IT World (India) Pvt", "Best IT"), (None, None), ("", None)])
def test_short_vendor(vendor, expected):
    assert dc.short_vendor(vendor) == expected


def test_name_suggestions(dm):
    db = dm.db
    cam = add(dm, "aa:00:00:00:05:01", "192.168.1.13", category="CCTV", vendor="Tiandy Technologies")
    dvr = add(dm, "aa:00:00:00:05:02", "192.168.1.210", category="CCTV", vendor="Tiandy Technologies")
    add_camera(db, "R.KANTOR", "192.168.1.13")
    add_camera(db, "R.PRODUKSI-1", "192.168.1.210", channel=2)
    add_camera(db, "PARKIRAN", "192.168.1.210", channel=12)
    router = add(dm, "aa:00:00:00:05:03", "192.168.1.1", category="Router", vendor="zte", hostname="gpon.net")
    host = add(dm, "aa:00:00:00:05:04", "192.168.1.70", hostname="printer-lt2.lan", category="Printer")
    vend = add(dm, "aa:00:00:00:05:05", "192.168.1.10", category="CCTV", vendor="Tiandy Technologies")
    phone = add(dm, "02:00:00:00:05:06", "192.168.1.29", category="Smartphone", mac_random=True)
    unk = add(dm, "aa:00:00:00:05:07", "192.168.1.8")
    dup = add(dm, "aa:00:00:00:05:08", "192.168.1.71", hostname="printer-lt2", category="Printer")
    off = add(dm, "aa:00:00:00:05:09", "192.168.1.72", status="offline", age_days=2)
    named = add(dm, "aa:00:00:00:05:10", "192.168.1.73")
    dm.bulk_rename({named: "Sudah bernama"})
    add(dm, "aa:00:00:00:05:11", "192.168.1.74", is_self=True)

    s = {x["id"]: x for x in dc.name_suggestions(db)}
    assert s[cam]["suggestion"] == "CCTV R.KANTOR" and s[cam]["source"] == "camera" and s[cam]["cameras"] == ["R.KANTOR"]
    assert s[dvr]["suggestion"] == "DVR/NVR (2 kanal: R.PRODUKSI-1, PARKIRAN)"
    assert s[router]["suggestion"] == "Router ZTE .1" and s[router]["source"] == "router"
    assert s[host]["suggestion"] == "printer-lt2" and s[host]["source"] == "hostname"
    assert s[dup]["suggestion"] == "printer-lt2 #2"                  # unique suggestions
    assert s[vend]["suggestion"] == "CCTV Tiandy .10" and s[vend]["source"] == "vendor"
    assert s[phone]["suggestion"] == "Smartphone .29"                # private MAC: vendor is meaningless
    assert s[unk]["suggestion"] == "Perangkat .8"
    assert off not in s and named not in s and len(s) == 8
    assert off in {x["id"] for x in dc.name_suggestions(db, include_offline=True)}


# ---------------------------------------------------------------- automatic cleanup

def test_validate_settings():
    assert dc.validate_settings({}) == dc.DEFAULTS
    assert dc.validate_settings({"enabled": True, "offline_days": 14})["offline_days"] == 14
    for bad in ({"enabled": "yes"}, {"offline_days": 5}, {"offline_days": True}, {"random_mac_only": 1},
                {"evil": 1}, []):
        with pytest.raises(dc.CleanupError):
            dc.validate_settings(bad)


def test_janitor(dm):
    db = dm.db
    repo = SettingsRepo(db)
    audits = []
    j = dc.DeviceJanitor(db, repo, dm, audit=lambda action, **kw: audits.append((action, kw)))
    rand = add(dm, "02:00:00:00:06:01", "192.168.1.81", age_days=40, status="offline", mac_random=True)
    fixed = add(dm, "aa:00:00:00:06:02", "192.168.1.82", age_days=40, status="offline")
    recent = add(dm, "02:00:00:00:06:03", "192.168.1.83", age_days=3, status="offline", mac_random=True)
    named = add(dm, "02:00:00:00:06:04", "192.168.1.84", age_days=40, status="offline", mac_random=True)
    dm.bulk_rename({named: "HP lama"})

    r = asyncio.run(j.run())
    assert r == {"enabled": False, "deleted": []} and dm.get_device(rand)       # disabled: nothing happens
    assert j.status()["would_delete"] == 1

    j.update_settings({"enabled": True, "offline_days": 30})
    r = asyncio.run(j.run())
    assert [d["id"] for d in r["deleted"]] == [rand]
    with pytest.raises(NotFound):
        dm.get_device(rand)
    assert audits[-1][0] == "device.auto_cleanup" and audits[-1][1]["username"] == "system"
    assert j.state()["last_deleted"] == 1 and j.state()["total_deleted"] == 1

    j.update_settings({"random_mac_only": False})
    r = asyncio.run(j.run())
    assert [d["id"] for d in r["deleted"]] == [fixed]
    assert dm.get_device(recent) and dm.get_device(named)             # too recent / named: kept
    assert j.state()["total_deleted"] == 2

    repo.set(dc.SETTINGS_KEY, {"enabled": "garbage"})
    assert j.settings() == dc.DEFAULTS                                 # invalid stored value -> safe default


# ---------------------------------------------------------------- API

def test_cleanup_api(settings):
    from app import create_app
    app = create_app(settings)

    async def no_scan():          # no real LAN traffic in this test
        return {"observed": 0}
    app.state.scanner._scan = no_scan
    dm = app.state.device_manager

    with TestClient(app) as client:
        stale = add(dm, "02:00:00:00:07:01", "192.168.1.91", age_days=40, status="offline", mac_random=True)
        a = add(dm, "aa:00:00:00:07:02", "192.168.1.92", category="CCTV", vendor="Tiandy Technologies")
        b = add(dm, "aa:00:00:00:07:03", "192.168.1.93")
        server = add(dm, "aa:00:00:00:07:04", "192.168.1.94", is_self=True)

        login(client, app, "viewer1", role="viewer")
        assert client.get("/api/devices/cleanup/candidates").json()["recommended"] == 1
        assert client.get("/api/devices/cleanup/names").status_code == 200
        assert client.get("/api/devices/cleanup/auto").json()["settings"]["enabled"] is False
        assert client.post("/api/devices/bulk-delete", json={"ids": [stale]}).status_code == 403
        assert client.put("/api/devices/cleanup/auto", json={"enabled": True}).status_code == 403
        client.post("/api/auth/logout")

        login(client, app, "op1", role="operator")
        assert client.get("/api/devices/cleanup/candidates", params={"offline_days": 5}).status_code == 400
        assert client.get("/api/devices", params={"named": "false"}).json()["total"] == 4

        names = {x["id"]: x["suggestion"] for x in client.get("/api/devices/cleanup/names").json()}
        assert names[a] == "CCTV Tiandy .92"
        r = client.post("/api/devices/bulk-rename", json={"items": [{"id": a, "name": names[a]}, {"id": b, "name": "Printer"}]})
        assert r.status_code == 200 and len(r.json()["changed"]) == 2
        assert client.post("/api/devices/bulk-rename", json={"items": [{"id": a, "name": "x"}, {"id": a, "name": "y"}]}).status_code == 400
        assert client.post("/api/devices/bulk-rename", json={"items": [{"id": a, "name": "x" * 65}]}).status_code == 400
        assert client.post("/api/devices/bulk-rename", json={"items": [{"id": 999, "name": "x"}]}).status_code == 404
        assert client.get("/api/devices", params={"named": "true"}).json()["total"] == 2

        r = client.post("/api/devices/bulk-update", json={"ids": [a, b], "is_known": True, "category": "CCTV"})
        assert sorted(r.json()["changed"]) == sorted([a, b])
        assert client.post("/api/devices/bulk-update", json={"ids": [a]}).status_code == 400
        assert client.post("/api/devices/bulk-update", json={"ids": []}).status_code == 422

        assert client.put("/api/devices/cleanup/auto", json={"offline_days": 4}).status_code == 400
        st = client.put("/api/devices/cleanup/auto", json={"enabled": True, "offline_days": 30}).json()
        assert st["settings"]["enabled"] is True and st["would_delete"] == 1
        r = client.post("/api/devices/cleanup/auto/run").json()
        assert r["deleted"] == [stale] and r["status"]["would_delete"] == 0

        r = client.post("/api/devices/bulk-delete", json={"ids": [b, server]}).json()
        assert r == {"deleted": [b], "skipped": 1}
        assert client.get(f"/api/devices/{server}").status_code == 200

        actions = [x["action"] for x in app.state.audit.query()]
        for act in ("device.bulk_rename", "device.bulk_update", "device.auto_cleanup_settings", "device.auto_cleanup",
                    "device.auto_cleanup_run", "device.bulk_delete"):
            assert act in actions, act
        delete_entry = next(x for x in app.state.audit.query() if x["action"] == "device.bulk_delete")
        assert delete_entry["username"] == "op1" and "aa:00:00:00:07:03" in delete_entry["detail"]
