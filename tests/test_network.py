import asyncio
import ipaddress

import pytest

from monitoring.classifier import classify
from monitoring.network_scanner import (arp_sweep, default_gateway_from, get_interfaces, get_neighbors,
                                        merge_neighbors, parse_interfaces, scan_networks)
from monitoring.oui import OuiDatabase, default_db, is_locally_administered, normalize_mac
from monitoring.ping_monitor import (PingMonitor, guess_os_from_ttl, parse_ping_output, ping, scan_ports,
                                     tcp_probe)


# ---------------- OUI ----------------

def test_oui_mixed_separators_and_longest_prefix(tmp_path):
    f = tmp_path / "oui.txt"
    f.write_text("# comment\nE4E66C Tiandy Technologies\n0050C27D5\tDEUTA-WERKE GmbH\n0050C2\tIEEE Registration\n")
    db = OuiDatabase((f,))
    assert db.lookup("E4-E6-6C-11-22-33") == "Tiandy Technologies"
    assert db.lookup("00:50:c2:7d:50:01") == "DEUTA-WERKE GmbH"      # MA-S wins over MA-L
    assert db.lookup("00:50:c2:00:00:01") == "IEEE Registration"
    assert db.lookup("6e:f0:31:0d:2a:49") is None                   # randomized MAC
    assert db.lookup("garbage") is None


def test_system_oui_database_loaded():
    db = default_db()
    assert len(db.prefixes) > 10000
    assert "tiandy" in (db.lookup("e4:e6:6c:00:00:01") or "").lower()


def test_mac_helpers():
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert is_locally_administered("6e:f0:31:0d:2a:49")
    assert not is_locally_administered("e4:e6:6c:00:00:01")
    with pytest.raises(ValueError):
        normalize_mac("aa:bb:cc")


# ---------------- parsing ----------------

def test_parse_ping_output():
    ok = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.283 ms\n"
    r = parse_ping_output("192.168.1.1", 0, ok)
    assert r.alive and r.rtt_ms == 0.283 and r.ttl == 64
    r = parse_ping_output("192.168.1.9", 1, "1 packets transmitted, 0 received")
    assert not r.alive and r.error == "no reply"
    assert guess_os_from_ttl(118).startswith("Windows")
    assert guess_os_from_ttl(None) is None


def test_parse_interfaces_and_networks():
    data = [
        {"ifname": "lo", "flags": ["LOOPBACK", "UP"], "operstate": "UNKNOWN", "link_type": "loopback",
         "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "eth0", "flags": ["UP"], "operstate": "UP", "link_type": "ether", "address": "00:11:22:33:44:55",
         "mtu": 1500, "addr_info": [{"family": "inet", "local": "192.168.1.38", "prefixlen": 24},
                                     {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
        {"ifname": "eth1", "flags": ["UP"], "operstate": "UP", "link_type": "ether", "address": "00:11:22:33:44:66",
         "addr_info": [{"family": "inet", "local": "192.168.1.45", "prefixlen": 24}]},
        {"ifname": "eth2", "flags": ["UP"], "operstate": "UP", "link_type": "ether", "address": "00:11:22:33:44:77",
         "addr_info": [{"family": "inet", "local": "10.0.0.5", "prefixlen": 8}]},
        {"ifname": "tailscale0", "flags": ["UP"], "operstate": "UNKNOWN", "link_type": "none",
         "addr_info": [{"family": "inet", "local": "10.20.30.14", "prefixlen": 32}]},
    ]
    ifs = {i["name"]: i for i in parse_interfaces(data)}
    assert ifs["lo"]["kind"] == "loopback" and ifs["tailscale0"]["kind"] == "tun"
    assert ifs["eth0"]["ipv4"] == "192.168.1.38/24" and ifs["eth0"]["ipv6"] is None
    nets = dict(scan_networks(list(ifs.values())))
    # same subnet on two NICs is swept once; /8 too large; tun excluded
    assert list(nets) == [ipaddress.ip_network("192.168.1.0/24")]
    assert nets[ipaddress.ip_network("192.168.1.0/24")] == {"192.168.1.38", "192.168.1.45"}


def test_default_gateway_lowest_metric():
    routes = [{"dst": "default", "gateway": "192.168.1.1", "metric": 600},
              {"dst": "default", "gateway": "192.168.1.254", "metric": 100},
              {"dst": "192.168.1.0/24"}]
    assert default_gateway_from(routes) == "192.168.1.254"


def test_merge_neighbors_dedupes_by_mac():
    entries = [
        {"dst": "192.168.1.1", "dev": "wlan0", "lladdr": "02:11:22:33:44:CA", "state": ["STALE"]},
        {"dst": "192.168.1.1", "dev": "eth0", "lladdr": "02:11:22:33:44:ca", "state": ["REACHABLE"]},
        {"dst": "fe80::1", "dev": "wlan0", "lladdr": "02:11:22:33:44:ca", "state": ["REACHABLE"]},
        {"dst": "2001:db8::5", "dev": "wlan0", "lladdr": "aa:bb:cc:00:00:05", "state": ["STALE"]},
        {"dst": "192.168.1.50", "dev": "eth0", "state": ["FAILED"]},
        {"dst": "192.168.1.51", "dev": "eth0", "lladdr": "aa:bb:cc:00:00:51", "state": ["INCOMPLETE"]},
        {"dst": "192.168.1.52", "dev": "eth0", "lladdr": "01:00:5e:00:00:01", "state": ["REACHABLE"]},
    ]
    m = merge_neighbors(entries)
    assert set(m) == {"02:11:22:33:44:ca", "aa:bb:cc:00:00:05"}
    gw = m["02:11:22:33:44:ca"]
    assert gw["ipv4"] == "192.168.1.1" and gw["interface"] == "eth0" and gw["alive"]
    assert gw["ipv6"] is None                       # link-local not stored
    assert m["aa:bb:cc:00:00:05"]["ipv6"] == "2001:db8::5" and not m["aa:bb:cc:00:00:05"]["alive"]


# ---------------- classification ----------------

@pytest.mark.parametrize("kwargs,expected", [
    (dict(vendor="Tiandy Technologies", open_ports=[80, 554], mac_random=False), "CCTV"),
    (dict(vendor=None, open_ports=[80, 554], mac_random=False), "IP Camera"),
    (dict(vendor="zte", open_ports=[53, 80], mac_random=False, is_gateway=True), "Router"),
    (dict(vendor="Seiko Epson", open_ports=[], mac_random=False), "Printer"),
    (dict(vendor=None, open_ports=[9100], mac_random=False), "Printer"),
    (dict(vendor=None, open_ports=[62078], mac_random=True), "Smartphone"),
    (dict(vendor=None, open_ports=[], mac_random=True), "Smartphone"),
    (dict(vendor=None, open_ports=[135, 445, 3389], mac_random=False, ttl=128), "Desktop"),
    (dict(vendor=None, open_ports=[22, 80, 443], mac_random=False, ttl=64), "Server"),
    (dict(vendor="Intel Corporate", open_ports=[], mac_random=False), "Laptop"),
    (dict(vendor="Samsung Electronics", open_ports=[], mac_random=False), "Smartphone"),
    (dict(vendor="Cisco Systems", open_ports=[22], mac_random=False), "Switch"),
    (dict(vendor=None, open_ports=[], mac_random=False), "Unknown Device"),
    (dict(vendor=None, open_ports=None, mac_random=False, is_self=True), "Server"),
])
def test_classify(kwargs, expected):
    c = classify(**kwargs)
    assert c.category == expected and c.reason


# ---------------- live probes (real system) ----------------

def test_ping_localhost_real():
    r = asyncio.run(ping("127.0.0.1"))
    assert r.alive and r.rtt_ms is not None and r.ttl == 64


def test_ping_rejects_injection():
    with pytest.raises(ValueError):
        asyncio.run(ping("127.0.0.1; rm -rf /"))


def test_tcp_probe_open_and_refused():
    async def run():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        open_ = await tcp_probe("127.0.0.1", port)
        server.close()
        await server.wait_closed()
        refused = await tcp_probe("127.0.0.1", port)
        alive, ports = await scan_ports("127.0.0.1", [port])
        return open_, refused, alive, ports

    open_, refused, alive, ports = asyncio.run(run())
    assert open_[0] and open_[1]
    assert refused[0] and not refused[1]          # refused still proves the host is alive
    assert alive and ports == []


def test_arp_sweep_skips_own_ips():
    net = ipaddress.ip_network("127.0.5.0/29")
    sent = asyncio.run(arp_sweep(net, {"127.0.5.1"}))
    assert sent == 5


def test_real_interfaces_and_neighbors():
    ifs = asyncio.run(get_interfaces())
    assert any(i["kind"] == "loopback" for i in ifs)
    assert isinstance(asyncio.run(get_neighbors()), list)


def test_ping_monitor_state_transitions(monkeypatch):
    from monitoring import ping_monitor as pm
    replies = iter([True, False, False, False, True])

    async def fake_many(ips, timeout=1.0, concurrency=32):
        alive = next(replies)
        return {ip: pm.PingResult(ip, alive, 1.0 if alive else None) for ip in ips}

    monkeypatch.setattr(pm, "ping_many", fake_many)
    mon = PingMonitor(targets=["10.9.9.9"], down_after=3)
    monkeypatch.setattr(mon, "targets", lambda: {"10.9.9.9": "target"})

    class Ev:
        published = []

        async def publish(self, topic, payload):
            self.published.append(topic)

    class Eng:
        events = Ev()

    mon.engine = Eng()
    states = []
    for _ in range(5):
        asyncio.run(mon.check())
        states.append(mon.status()["10.9.9.9"]["state"])
    assert states == ["up", "up", "up", "down", "up"]   # 3 misses before DOWN
    assert Eng.events.published == ["network.target_down", "network.target_up"]
    assert mon.status()["10.9.9.9"]["loss_percent"] == 60.0


def test_scanner_skip_vs_join_running_scan():
    from monitoring.network_scanner import NetworkScanner
    sc = NetworkScanner(device_manager=None)
    calls = []

    async def slow_scan():
        calls.append(1)
        await asyncio.sleep(0.2)
        return {"observed": 7}
    sc._scan = slow_scan

    async def run():
        first = asyncio.create_task(sc.scan())
        await asyncio.sleep(0.05)
        skipped = await sc.scan()                       # scheduler path
        joined = await sc.scan(join_running=True)       # manual request path
        return await first, skipped, joined

    first, skipped, joined = asyncio.run(run())
    assert first == {"observed": 7}
    assert "skipped" in skipped
    assert joined == {"observed": 7, "joined": True}
    assert len(calls) == 1                              # no duplicate scan started


def test_arp_sweep_under_uvloop():
    """The production server runs on uvloop (uvicorn[standard]); probes must work there too."""
    uvloop = pytest.importorskip("uvloop")
    net = ipaddress.ip_network("127.0.6.0/29")

    async def run():
        sent = await arp_sweep(net, set())
        r = await ping("127.0.0.1")
        alive, _, _ = await tcp_probe("127.0.0.1", 1)
        return sent, r.alive, alive

    with asyncio.Runner(loop_factory=uvloop.new_event_loop) as runner:
        sent, ping_ok, tcp_alive = runner.run(run())
    assert sent == 6 and ping_ok and tcp_alive
