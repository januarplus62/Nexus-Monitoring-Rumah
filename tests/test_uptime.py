"""Uptime timelines: exact numbers on hand-made histories with a fixed clock, plus the API."""
import time

import pytest
from fastapi.testclient import TestClient

from database.database import Database
from monitoring import uptime as u
from tests.conftest import login

H = 3600.0


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "u.db")
    d.migrate()
    return d


@pytest.fixture
def now():
    w = u.window("24h", 1_800_000_000.0)
    return w["end"] - 600.0           # 10 minutes before the end of the last bucket


def beats(db, a, b, step=60.0):
    """Server heartbeat: the traffic monitor's once-a-minute interface sample."""
    t = a
    rows = []
    while t < b:
        rows.append((t, "interface", "lo", "proc_net_dev", 0, 0))
        t += step
    with db.transaction() as conn:
        conn.executemany("INSERT INTO traffic_history(ts, scope, interface, source, rx_bytes, tx_bytes) VALUES (?,?,?,?,?,?)", rows)


def device(db, ip, first_seen, status="online", events=(), monitored=1):
    dev = db.execute("INSERT INTO devices(mac, ip, status, first_seen, last_seen, updated_at, is_monitored)"
                     " VALUES (?,?,?,?,?,?,?)", (f"aa:bb:cc:00:00:{ip.split('.')[-1]:0>2}", ip, status, first_seen,
                                                 first_seen, first_seen, monitored))
    for ts, ev in events:
        db.execute("INSERT INTO device_history(device_id, ts, event, ip, status) VALUES (?,?,?,?,?)",
                   (dev, ts, ev, ip, "offline" if ev == "offline" else "online"))
    return dev


def camera(db, name, checks):
    now = time.time()
    cid = db.execute("INSERT INTO cameras(name, ip, created_at, updated_at) VALUES (?,?,?,?)", (name, "10.0.0.9", now, now))
    with db.transaction() as conn:
        conn.executemany("INSERT INTO camera_history(camera_id, ts, status, error) VALUES (?,?,?,?)",
                         [(cid, ts, st, err) for ts, st, err in checks])
    return cid


def checks(a, b, status="online", error=None, step=60.0):
    out, t = [], a
    while t < b:
        out.append((t, status, error))
        t += step
    return out


# ---------------------------------------------------------------- window

def test_window_alignment():
    for rg, (size, count) in u.RANGES.items():
        n = 1_800_000_123.0
        w = u.window(rg, n)
        off = time.localtime(n).tm_gmtoff
        assert w["count"] == count and w["end"] - w["start"] == size * count
        assert w["start"] <= n < w["end"] and (w["end"] + off) % size == 0
    with pytest.raises(u.UptimeError):
        u.window("1y")


# ---------------------------------------------------------------- devices

def test_device_outage_exact(db, now):
    w = u.window("24h", now)
    s = w["start"]
    beats(db, s - 2 * H, now + 1)
    dev = device(db, "192.168.1.10", s - 5 * H, events=[(s - 5 * H, "new"), (s + 2 * H, "offline"), (s + 3.5 * H, "online"),
                                                       (s + 10 * H, "offline")])
    d = u.device_detail(db, dev, "24h", now)
    total = now - s
    assert d["item"]["offline_s"] == round(1.5 * H + (now - (s + 10 * H)))
    assert d["item"]["unknown_s"] == 0 and d["item"]["coverage"] == 100.0
    assert d["item"]["incidents"] == 2
    assert d["item"]["uptime"] == round(100 * (total - d["item"]["offline_s"]) / total, 3)
    assert d["outages"][0]["end"] is None                                # newest first, still offline
    assert d["outages"][1] == {"start": s + 2 * H, "end": s + 3.5 * H, "duration_s": round(1.5 * H), "cause": None}
    assert [x[2] for x in d["segments"]] == ["online", "offline", "online", "offline"]
    b = d["buckets"]
    assert b[0] == [1.0, 0, 0, 0] and b[4] == [0, 0, 1.0, 0] and b[6] == [0, 0, 1.0, 0] and b[7] == [1.0, 0, 0, 0]
    assert b[-1] == [0, 0, 1.0, 0]                         # last bucket measured against elapsed time only

    o = u.devices_overview(db, "24h", now)
    item = o["items"][0]
    assert {k: item[k] for k in ("uptime", "incidents", "offline_s")} == \
        {k: d["item"][k] for k in ("uptime", "incidents", "offline_s")}
    assert item["buckets"] == d["buckets"]


def test_device_unknown_while_nexus_down(db, now):
    w = u.window("24h", now)
    s = w["start"]
    beats(db, s - H, s + 4 * H)                     # NEXUS stopped for 2 hours
    beats(db, s + 6 * H, now + 1)
    dev = device(db, "192.168.1.11", s - 10 * H, events=[(s - 10 * H, "new")])
    d = u.device_detail(db, dev, "24h", now)
    assert d["monitor_gaps"] == [[s + 4 * H - 60, s + 6 * H]]
    assert d["item"]["unknown_s"] == round(2 * H + 60) and d["item"]["uptime"] == 100.0
    assert d["item"]["coverage"] == round(100 * (1 - (2 * H + 60) / (now - s)), 1)
    assert [x[2] for x in d["segments"]] == ["online", "unknown", "online"]


def test_device_new_in_window_and_purged_history(db, now):
    w = u.window("24h", now)
    s = w["start"]
    beats(db, s - H, now + 1)
    new = device(db, "192.168.1.12", s + 6 * H, events=[(s + 6 * H, "new")])
    d = u.device_detail(db, new, "24h", now)
    assert d["segments"][0] == [s, s + 6 * H, "unknown"] and d["item"]["uptime"] == 100.0
    # history before the window purged, first change in the window is 'online' -> it was offline before
    old = device(db, "192.168.1.13", s - 200 * H, events=[(s + 1 * H, "online")])
    d = u.device_detail(db, old, "24h", now)
    assert d["segments"][0] == [s, s + H, "offline"] and d["item"]["offline_s"] == round(H)
    # no history at all: the current status held over the whole window
    quiet = device(db, "192.168.1.14", s - 200 * H, status="offline")
    assert u.device_detail(db, quiet, "24h", now)["item"]["uptime"] == 0.0
    # unmonitored devices are left out of the overview
    device(db, "192.168.1.15", s - H, monitored=0)
    assert {x["ip"] for x in u.devices_overview(db, "24h", now)["items"]} == {"192.168.1.12", "192.168.1.13", "192.168.1.14"}
    with pytest.raises(u.NotFound):
        u.device_detail(db, 999, "24h", now)


def test_no_heartbeat_data_means_no_gaps(db, now):
    w = u.window("24h", now)
    assert u.monitor_gaps(db, w["start"], now) == []
    beats(db, now - H, now - 30 * 60)           # traffic sampling began an hour ago and stopped 30 min ago
    assert u.monitor_gaps(db, w["start"], now) == [(now - 30 * 60 - 60, now)]


# ---------------------------------------------------------------- cameras

def test_camera_timeline_exact(db, now):
    w = u.window("24h", now)
    s = w["start"]
    hist = (checks(s - 120, s + 2 * H)
            + checks(s + 2 * H, s + 2 * H + 600, "offline", "RTSP timeout")          # 10 min outage
            + checks(s + 2 * H + 600, s + 4 * H, "degraded")
            # no checks for 1 hour (NEXUS stopped / camera disabled)
            + checks(s + 5 * H, now - 300)
            + checks(now - 300, now, "offline", "connection refused"))              # ongoing outage
    cid = camera(db, "Gudang", hist)
    d = u.camera_detail(db, cid, "24h", now)
    it = d["item"]
    gap_unknown = H - 240             # the last degraded check (at 4 h - 60 s) still proves 300 s, until 4 h + 240 s
    assert it["unknown_s"] == round(gap_unknown)
    assert it["offline_s"] == 600 + 300 and it["incidents"] == 2 and it["longest_outage_s"] == 600
    assert it["degraded_s"] == round(2 * H - 600 + 240)
    known = (now - s) - gap_unknown
    assert it["uptime"] == round(100 * (known - 900) / known, 3)
    assert d["outages"][0]["end"] is None and d["outages"][0]["cause"] == "connection refused"
    assert d["outages"][1]["cause"] == "RTSP timeout" and d["outages"][1]["duration_s"] == 600
    assert [x[2] for x in d["segments"]] == ["online", "offline", "degraded", "unknown", "online", "offline"]

    o = u.cameras_overview(db, "24h", now)["items"][0]
    for k in ("uptime", "offline_s", "degraded_s", "unknown_s", "incidents"):
        assert o[k] == pytest.approx(it[k], abs=1), k
    assert o["buckets"] == d["buckets"]


def test_camera_without_checks_is_unknown(db, now):
    cid = camera(db, "Baru", [])
    o = u.cameras_overview(db, "24h", now)["items"][0]
    assert o["uptime"] is None and o["coverage"] == 0.0 and o["buckets"][0] == [0, 0, 0, 1.0]
    d = u.camera_detail(db, cid, "24h", now)
    assert d["item"]["uptime"] is None and d["segments"] == [[d["start"], now, "unknown"]]
    with pytest.raises(u.NotFound):
        u.camera_detail(db, 999, "24h", now)


def test_check_older_than_max_gap_proves_nothing(db, now):
    cid = camera(db, "Lama", [(now - 2 * H, "online", None)])
    d = u.camera_detail(db, cid, "24h", now, max_gap=300)
    assert d["item"]["online_s"] == 300


# ---------------------------------------------------------------- API

def test_uptime_api(settings):
    from app import create_app
    app = create_app(settings)

    async def no_scan():
        return {"observed": 0}
    app.state.scanner._scan = no_scan
    db = app.state.engine.db
    with TestClient(app) as client:                # migrations run at startup
        n = time.time()
        dev = device(db, "192.168.1.20", n - 48 * H, events=[(n - 48 * H, "new"), (n - 2 * H, "offline"), (n - H, "online")])
        cid = camera(db, "API cam", checks(n - 3 * H, n))
        assert client.get("/api/uptime/devices").status_code == 401
        login(client, app, "viewer1", role="viewer")
        r = client.get("/api/uptime/devices", params={"range": "7d"})
        assert r.status_code == 200 and r.json()["count"] == 84
        assert next(x for x in r.json()["items"] if x["id"] == dev)["incidents"] == 1
        assert client.get(f"/api/uptime/devices/{dev}").json()["item"]["offline_s"] == pytest.approx(H, abs=5)
        c = client.get("/api/uptime/cameras", params={"range": "30d"}).json()
        assert c["count"] == 90 and c["items"][0]["uptime"] == 100.0
        assert client.get(f"/api/uptime/cameras/{cid}", params={"range": "90d"}).json()["item"]["name"] == "API cam"
        assert client.get("/api/uptime/cameras", params={"range": "1y"}).status_code == 422
        assert client.get("/api/uptime/devices/999").status_code == 404
        assert client.get("/api/uptime/cameras/999").status_code == 404


# ---------------------------------------------------------------- roll-up (camera_uptime_slots)

def _history_with_outages(db, now):
    w = u.window("30d", now)
    s = w["start"] + 20 * 86400                     # 10 days of checks, outages across slot / day boundaries
    a = checks(s, s + 86400 - 900)
    a += checks(s + 86400 - 900, s + 86400 + 2700, "offline", "night outage")   # crosses midnight + slots
    a += checks(s + 86400 + 2700, s + 3 * 86400)
    a += checks(s + 3 * 86400 + 4 * H, now - 7 * H)                            # 4-hour hole before
    a += checks(now - 7 * H, now - 6 * H, "degraded")
    a += checks(now - 6 * H, now - 3000, step=60)
    a += checks(now - 3000, now - 2400, "offline", "late outage")
    a += checks(now - 2400, now)
    a = [x for x in a if not (s + 3 * 86400 <= x[0] < s + 3 * 86400 + 4 * H)]
    return camera(db, "Rollup", a), camera(db, "Kosong", [])


@pytest.mark.parametrize("rg", ["24h", "7d", "30d", "90d"])
def test_rollup_matches_raw(db, rg):
    now = u.window("24h", 1_800_000_000.0)["end"] - 700.0
    _history_with_outages(db, now)
    raw = u.cameras_overview(db, rg, now)
    assert raw["rolled_up_until"] is None
    r = u.rollup_cameras(db, now)
    assert r["done"] and r["chunks"] >= 10 and r["until"] <= now - 120
    rolled = u.cameras_overview(db, rg, now)
    assert rolled["rolled_up_until"] == r["until"]
    for x, y in zip(raw["items"], rolled["items"]):
        for k in ("uptime", "offline_s", "degraded_s", "online_s", "unknown_s", "incidents", "coverage"):
            assert y[k] == pytest.approx(x[k], abs=1), (rg, k)
        flat = lambda b: [v for row in b for v in row]
        assert flat(y["buckets"]) == pytest.approx(flat(x["buckets"]), abs=0.002)


def test_rollup_partial_and_incremental(db):
    now = u.window("24h", 1_800_000_000.0)["end"] - 700.0
    _history_with_outages(db, now)
    raw = u.cameras_overview(db, "30d", now)
    r = u.rollup_cameras(db, now - 5 * 86400, max_chunks=2)      # half-done back-fill: the rest is read raw
    assert not r["done"] and r["chunks"] == 2
    mid = u.cameras_overview(db, "30d", now)
    assert mid["items"][0]["uptime"] == pytest.approx(raw["items"][0]["uptime"], abs=0.001)
    assert mid["items"][0]["incidents"] == raw["items"][0]["incidents"] == 2
    u.rollup_cameras(db, now)                                    # catches up
    assert u.rollup_cameras(db, now)["chunks"] == 0              # nothing new
    assert u.cameras_overview(db, "30d", now)["items"][0]["incidents"] == 2


def test_rollup_cascade_and_retention(db):
    now = time.time()
    cid = camera(db, "Hapus", checks(now - 2 * 86400, now))
    u.rollup_cameras(db, now)
    assert db.query_one("SELECT COUNT(*) n FROM camera_uptime_slots")["n"] > 90
    assert db.purge_old(1, now=now)["camera_uptime_slots"] > 0
    db.execute("DELETE FROM cameras WHERE id = ?", (cid,))
    assert db.query_one("SELECT COUNT(*) n FROM camera_uptime_slots")["n"] == 0


def test_rollup_module_backfills(db):
    import asyncio
    now = time.time()
    camera(db, "Modul", checks(now - 3 * 86400, now, step=300))

    class Eng:
        class scheduler:
            jobs = {}
            @classmethod
            def has_job(cls, n): return n in cls.jobs
            @classmethod
            def add_job(cls, n, f, i, timeout=None): cls.jobs[n] = (f, i)
    m = u.UptimeRollup(db, pause=0)
    asyncio.run(m.start(Eng))
    assert Eng.scheduler.jobs["uptime_rollup"][1] == 300.0
    r = asyncio.run(m.run())
    assert r["chunks"] >= 3 and u.rollup_until(db) == r["until"]
