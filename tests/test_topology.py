"""Overview topology: the API fields it relies on and the shipped frontend modules. The behaviour in a real browser is
tested by tests/ui/run_topology.py (needs Firefox)."""
import asyncio
import re
import time
from pathlib import Path

from fastapi.testclient import TestClient

from monitoring import ping_monitor as pm
from tests.conftest import login
from tests.test_security import _app

ROOT = Path(__file__).resolve().parents[1]
TOPO = ROOT / "static" / "js" / "topology"


def test_ping_status_tells_gateway_and_target_apart(monkeypatch):
    async def ping_many(ips, timeout=1.0):
        return {ip: pm.PingResult(ip, True, 1.0, 64) for ip in ips}
    monkeypatch.setattr(pm, "ping_many", ping_many)
    mon = pm.PingMonitor(targets=["1.1.1.1"])
    gateway = {"ip": "10.0.0.1"}
    monkeypatch.setattr("monitoring.network_scanner.default_gateway", lambda: gateway["ip"])
    asyncio.run(mon.check())
    assert {ip: v["role"] for ip, v in mon.status().items()} == {"10.0.0.1": "gateway", "1.1.1.1": "target"}
    gateway["ip"] = "10.0.0.2"                       # router changed: the old one is no longer the gateway
    asyncio.run(mon.check())
    assert {ip: v["role"] for ip, v in mon.status().items()} == {"10.0.0.1": None, "1.1.1.1": "target", "10.0.0.2": "gateway"}


def test_device_list_carries_server_time_and_first_seen(settings):
    app = _app(settings)
    with TestClient(app) as client:
        assert client.get("/api/devices").status_code == 401          # device data only after login
        login(client, app)
        first = time.time() - 5 * 86400
        app.state.device_manager.db.execute("INSERT INTO devices(mac, ip, status, first_seen, updated_at) VALUES (?,?,?,?,?)",
                                            ("02:00:00:00:00:01", "192.0.2.10", "online", first, time.time()))
        r = client.get("/api/devices?per_page=500").json()
        assert abs(r["server_time"] - time.time()) < 5
        d = r["items"][0]
        assert d["first_seen"] == first
        for key in ("id", "ip", "mac", "hostname", "vendor", "category", "os_guess", "status", "is_monitored", "is_self",
                    "interface", "last_seen", "online_since", "last_response_ms", "mac_random", "display_name"):
            assert key in d, key


def test_first_seen_survives_rescans_and_reopening_the_database(settings):
    from database.database import Database
    from monitoring.device_manager import DeviceManager
    app = _app(settings)
    with TestClient(app):
        obs = {"mac": "02:00:00:00:00:02", "ip": "192.0.2.11", "alive": True, "methods": ["arp"], "mac_random": True,
               "is_gateway": False, "is_self": False, "vendor": None, "category": "Smartphone", "category_reason": "t"}
        dm = app.state.device_manager
        dm.apply_scan([obs], 1000.0)
        dm.apply_scan([{**obs, "alive": False, "methods": []}], 2000.0, offline_after=1)
        dm.apply_scan([obs], 3000.0)
    db = Database(settings.db_path)
    d = DeviceManager(db).list_devices()["items"][0]
    assert (d["first_seen"], d["last_seen"], d["status"]) == (1000.0, 3000.0, "online")


def test_modules_and_stylesheet_are_shipped(settings):
    app = _app(settings)
    with TestClient(app) as client:
        assert "/static/css/topology.css" in client.get("/").text
        assert client.get("/static/css/topology.css").status_code == 200
        for f in TOPO.glob("*.js"):
            assert client.get(f"/static/js/topology/{f.name}").status_code == 200
            for name in re.findall(r'from "\./([\w.]+)"', f.read_text()):
                assert (TOPO / name).is_file(), f"{f.name} imports {name}"


def test_csp_safe_no_inline_style_attributes():
    for f in TOPO.glob("*.js"):
        assert not re.search(r'[{,]\s*style:\s*["`]', f.read_text()), f.name      # blocked by the CSP: use el.style
