import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login

from database.database import Database
from monitoring.traffic_monitor import TrafficMonitor, counter_delta, parse_proc_net_dev

HEADER = ("Inter-|   Receive                                                |  Transmit\n"
          " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls"
          " carrier compressed\n")


def proc_text(rx_eth, tx_eth, extra=""):
    return (HEADER +
            f"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
            f"  eth0: {rx_eth} 100 1 2 0 0 0 0 {tx_eth} 50 3 4 0 0 0 0\n" + extra)


def test_parse_proc_net_dev():
    d = parse_proc_net_dev(proc_text(5000, 3000))
    assert d["eth0"]["rx_bytes"] == 5000 and d["eth0"]["tx_bytes"] == 3000
    assert d["eth0"]["rx_errors"] == 1 and d["eth0"]["tx_drop"] == 4


def test_counter_delta():
    assert counter_delta(100, 250) == 150
    assert counter_delta(2**32 - 100, 50) == 150           # 32-bit wrap
    assert counter_delta(10_000_000_000, 500) == 500       # reset (reboot / iface re-created)


@pytest.fixture
def mon(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    f = tmp_path / "dev"
    m = TrafficMonitor(db, sample_interval=5, persist_interval=60, proc_path=f)
    m._file = f
    return m


def run_samples(mon, values, start, step=5):
    for i, (rx, tx) in enumerate(values):
        mon._file.write_text(proc_text(rx, tx))
        asyncio.run(mon.sample(now=start + i * step))


def test_rates_persist_and_lo_excluded(mon):
    t0 = 1_800_000_000.0
    # 13 samples, 5 s apart: +125000 B rx (200 kbit/s) and +12500 B tx per step
    run_samples(mon, [(1000 + i * 125000, 500 + i * 12500) for i in range(13)], t0)
    assert "lo" not in mon.current
    assert mon.current["eth0"]["rx_bps"] == 200000.0 and mon.current["eth0"]["tx_bps"] == 20000.0
    rows = mon.db.query("SELECT * FROM traffic_history")
    assert len(rows) == 1                                    # flushed once after 60 s
    assert rows[0]["rx_bytes"] == 12 * 125000 and rows[0]["rx_rate_bps"] == 200000.0
    assert rows[0]["source"] == "proc_net_dev" and rows[0]["scope"] == "interface"
    assert len(mon.series("eth0", "realtime")["points"]) == 12


def test_counter_reset_does_not_create_negative_traffic(mon):
    t0 = 1_800_000_000.0
    run_samples(mon, [(10_000_000, 0), (10_100_000, 0), (40_000, 0)], t0)
    pts = mon.series("eth0", "realtime")["points"]
    assert all(p["rx_bps"] >= 0 for p in pts)
    assert pts[-1]["rx_bps"] == 40_000 * 8 / 5


def test_series_and_totals_from_history(mon):
    now = time.time()
    rows = []
    for d in range(10):                         # one row per day, 1 GB rx each
        rows.append((now - d * 86400 - 60, "eth0", 10**9, 10**8, 1.0, 1.0))
    with mon.db.transaction() as c:
        c.executemany("INSERT INTO traffic_history(ts, scope, interface, source, rx_bytes, tx_bytes, rx_rate_bps,"
                      " tx_rate_bps) VALUES (?, 'interface', ?, 'proc_net_dev', ?, ?, ?, ?)", rows)
    month = mon.series("eth0", "month", now=now)
    assert month["unit"] == "bytes" and len(month["points"]) == 10
    assert all(p["rx_bytes"] == 10**9 for p in month["points"])
    week = mon.series("eth0", "week", now=now)
    assert sum(p["rx_bytes"] for p in week["points"]) == 7 * 10**9
    totals = mon.totals(now=now)["interfaces"]["eth0"]
    assert totals["last_7_days"]["rx_bytes"] == 7 * 10**9
    assert totals["today"]["rx_bytes"] in (0, 10**9)      # depends on time of day
    with pytest.raises(ValueError):
        mon.series("eth0", "decade")


def test_stop_flushes_pending(mon):
    t0 = 1_800_000_000.0
    run_samples(mon, [(0, 0), (5000, 0)], t0)
    asyncio.run(mon.stop())
    assert mon.db.query("SELECT rx_bytes FROM traffic_history")[0]["rx_bytes"] == 5000


def test_per_device_is_honestly_unavailable():
    st = TrafficMonitor.per_device_status(["192.168.1.38"])
    assert st["available"] is False and "not measured" in st["reason"]


def test_real_proc_net_dev(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    m = TrafficMonitor(db)
    c = m.read_counters()
    assert c and "lo" not in c


def test_wifi_traffic_api(settings):
    from app import create_app
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})
    with TestClient(app) as client:
        login(client, app)
        time.sleep(5.5)  # allow at least one traffic delta at the default 5 s sample interval
        cur = client.get("/api/traffic/current").json()
        assert cur["source"] == "proc_net_dev" and cur["interfaces"]
        iface = next(iter(cur["interfaces"]))
        rt = client.get("/api/traffic/series", params={"interface": iface, "range": "realtime"}).json()
        assert rt["points"]
        assert client.get("/api/traffic/series", params={"interface": iface, "range": "year"}).status_code == 422
        assert client.get("/api/traffic/series", params={"interface": "a;b", "range": "day"}).status_code == 422
        assert client.get("/api/traffic/totals").status_code == 200
        assert client.get("/api/traffic/devices").json()["available"] is False
        wifi = client.get("/api/wifi/status").json()
        assert wifi["status"] in ("AVAILABLE", "NOT AVAILABLE")
        if wifi["status"] == "AVAILABLE":
            name = wifi["interfaces"][0]["interface"]
            h = client.get("/api/wifi/history", params={"interface": name, "range": "hour"}).json()
            assert h["points"] and h["points"][0]["status"] in ("connected", "disconnected")
