import asyncio
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from core.commands import CommandError, CommandNotFound, CommandResult
from database.database import Database
from nexus_remote import tailscale_manager
from nexus_remote.base import (CONNECTED, DEGRADED, DISCONNECTED, ERROR, FAIL, NOT_CONFIGURED, PASS, WARNING,
                               AdapterStatus, RemoteAdapter, TestResult, summarize)
from nexus_remote.cloudflare_manager import CloudflareAdapter
from nexus_remote.connection_health import bind_covers, nexus_on_address
from nexus_remote.https_manager import certificate_report
from nexus_remote.remote_manager import RemoteConfigError, RemoteManager, choose_active, validate_config
from nexus_remote.tailscale_manager import TailscaleAdapter, control_info, parse_peers, parse_ping
from nexus_remote.wireguard_manager import WireGuardAdapter, parse_wg_dump
from nexus_remote.zerotier_manager import ZeroTierAdapter
from tests.conftest import ADMIN_PASSWORD, login


def fake_runner(table: dict[tuple, object]):
    """Map argument prefixes to CommandResult / str (stdout) / Exception."""
    calls = []

    async def run(*args, timeout=10.0, check=True):
        calls.append(args)
        for prefix in sorted(table, key=len, reverse=True):
            if args[:len(prefix)] == prefix:
                v = table[prefix]
                if isinstance(v, BaseException):
                    raise v
                r = v if isinstance(v, CommandResult) else CommandResult(0, v, "")
                if check and r.returncode:
                    raise CommandError(f"{args[0]} failed rc={r.returncode}: {r.stderr}")
                return r
        raise CommandNotFound(f"command not found: {args[0]}")
    run.calls = calls
    return run


def ts_status(backend="Running", online=True, peers=None, ips=("100.64.0.1",)):
    return json.dumps({
        "Version": "1.106.5", "BackendState": backend, "TailscaleIPs": list(ips), "MagicDNSSuffix": "tail.example",
        "CurrentTailnet": {"Name": "example.org"}, "Health": [],
        "Self": {"HostName": "srv", "DNSName": "srv.tail.example.", "Online": online, "TailscaleIPs": list(ips)},
        "Peer": peers if peers is not None else {
            "k1": {"ID": "n1", "HostName": "android", "OS": "android", "TailscaleIPs": ["100.64.0.5"], "Online": True,
                   "Relay": "sin", "CurAddr": "", "LastHandshake": "2026-12-14T00:00:00Z"},
            "k2": {"ID": "n2", "HostName": "laptop", "OS": "windows", "TailscaleIPs": ["100.64.0.6"], "Online": False,
                   "LastHandshake": "0001-01-01T00:00:00Z"}}})


NETCHECK_OK = json.dumps({"UDP": True, "IPv4": True, "IPv6": False, "PreferredDERP": 1, "RegionLatency": {"1": 12_000_000}})
PONG = "pong from android (100.64.0.5) via DERP(sin) in 45ms\n"


@pytest.fixture
def api_ok(monkeypatch):
    async def ok(ip, port, host, vpn_listen=None):
        return TestResult("nexus_api", PASS, "NEXUS API reachable", actual="HTTP 200")
    monkeypatch.setattr(tailscale_manager, "nexus_on_address", ok)


# ================================================================ helpers

def test_summarize_and_choose_active():
    t = [TestResult("a", PASS), TestResult("b", FAIL), TestResult("c", WARNING)]
    assert summarize(t, {"a"}) == CONNECTED
    assert summarize(t, {"a", "b"}) == DEGRADED
    assert summarize(t, {"b"}) == DISCONNECTED
    assert summarize(t, set()) == NOT_CONFIGURED
    rows = [{"method": "tailscale", "enabled": True, "priority": 1, "status": DEGRADED},
            {"method": "zerotier", "enabled": True, "priority": 2, "status": CONNECTED},
            {"method": "cloudflare", "enabled": False, "priority": 0, "status": CONNECTED}]
    assert choose_active(rows)["method"] == "zerotier"          # CONNECTED beats a higher-priority DEGRADED
    rows[1]["status"] = ERROR
    assert choose_active(rows)["method"] == "tailscale"
    rows[0]["enabled"] = False
    assert choose_active(rows) is None                           # disabled methods are never selected


def test_bind_covers():
    assert bind_covers("0.0.0.0", "10.1.1.1") and bind_covers("10.1.1.1", "10.1.1.1")
    assert not bind_covers("127.0.0.1", "10.1.1.1")


def test_nexus_on_address_reports_localhost_bind():
    r = asyncio.run(nexus_on_address("10.20.30.14", 8000, "127.0.0.1"))
    assert r.status == FAIL and "127.0.0.1" in r.actual and "proxy.vpn_listen" in r.recommendation


@pytest.mark.parametrize("method,cfg,ok", [
    ("tailscale", {"x": 1}, False),
    ("zerotier", {"network_id": "8056c2e21c000001"}, True),
    ("zerotier", {"network_id": "nothex"}, False),
    ("wireguard", {"interface": "wg0"}, True),
    ("wireguard", {"interface": "wg0; rm -rf /"}, False),
    ("cloudflare", {"hostname": "nexus.example.com", "metrics_url": "http://127.0.0.1:20241"}, True),
    ("cloudflare", {"metrics_url": "http://10.0.0.5:20241"}, False),     # no remote metrics fetch (SSRF)
    ("cloudflare", {"hostname": "localhost"}, False),
    ("https", {"public_url": "https://nexus.example.com", "cert_file": "/etc/ssl/c.pem", "local_tls_port": 8443}, True),
    ("https", {"public_url": "http://nexus.example.com"}, False),
    ("https", {"cert_file": "relative.pem"}, False),
])
def test_validate_config(method, cfg, ok):
    if ok:
        assert validate_config(method, cfg)
    else:
        with pytest.raises(RemoteConfigError):
            validate_config(method, cfg)


# ================================================================ Tailscale

TS = {"socket": "/s/nexus.sock"}
SOCK = "--socket=/s/nexus.sock"


def test_tailscale_never_uses_the_system_daemon():
    """Without NEXUS's own socket the CLI would fall back to the host's system tailscaled: never call it."""
    from nexus_remote.tailscale_manager import is_system_socket
    from nexus_remote.remote_manager import RemoteConfigError, validate_config
    for cfg in ({}, {"socket": "/run/tailscale/tailscaled.sock"}, {"socket": "/var/run/tailscale/tailscaled.sock"},
                {"socket": "/run/tailscale/../tailscale/tailscaled.sock"}):
        run = fake_runner({("tailscale",): ts_status()})
        st = asyncio.run(TailscaleAdapter(run, cfg).status(8000, "0.0.0.0"))
        assert st.state == NOT_CONFIGURED and "never used" in st.error and run.calls == [], cfg
    assert is_system_socket("/run/tailscale/tailscaled.sock") and not is_system_socket("/opt/n/data/tailscale-user/t.sock")
    with pytest.raises(RemoteConfigError):
        validate_config("tailscale", {"socket": "/run/tailscale/tailscaled.sock"})
    with pytest.raises(RemoteConfigError):                      # the old monitor-only option is gone
        validate_config("tailscale", {"socket": "/s/nexus.sock", "monitor_sockets": ["/run/tailscale/tailscaled.sock"]})
    # the default comes from NEXUS's context (its own data/tailscale-user socket)
    run = fake_runner({("tailscale", "--socket=/d/own.sock", "status"): ts_status()})
    asyncio.run(TailscaleAdapter(run, {}, {"tailscale_socket": "/d/own.sock"}).status(8000, "0.0.0.0"))
    assert run.calls and all(c[1] == "--socket=/d/own.sock" for c in run.calls if c[0] == "tailscale" and c[1] != "version")


def test_tailscale_parsers():
    peers = parse_peers(json.loads(ts_status()))
    assert [p["hostname"] for p in peers] == ["android", "laptop"]      # online first
    assert peers[0]["relay"] == "sin" and not peers[0]["direct"] and peers[1]["last_handshake"] is None
    assert parse_ping(PONG) == (True, 45.0, "via DERP(sin)")
    assert parse_ping("node found but lacks an IP\n")[0] is False
    assert control_info("https://hs.example.org")["managed_externally"] is True
    assert control_info("https://controlplane.tailscale.com")["managed_externally"] is False


def test_tailscale_connected(api_ok):
    run = fake_runner({("tailscale", SOCK, "status"): ts_status(), ("tailscale", SOCK, "debug", "prefs"): '{"ControlURL": ""}',
                       ("tailscale", SOCK, "netcheck"): NETCHECK_OK, ("tailscale", SOCK, "ping"): PONG})
    st = asyncio.run(TailscaleAdapter(run, TS).status(8000, "0.0.0.0"))
    assert st.state == CONNECTED and st.authenticated and st.latency_ms == 45.0
    assert st.details["peers_online"] == 1 and st.details["managed_externally"] is False
    assert {t.name for t in st.tests} >= {"daemon", "control_plane", "derp_udp", "peer_ping", "nexus_api"}
    # read-only: never up/down/set/login/logout
    assert not [c for c in run.calls if c[:3] in {("tailscale", SOCK, x) for x in ("up", "down", "set", "login", "logout")}]


def test_tailscale_degraded_when_peer_ping_fails(api_ok):
    run = fake_runner({("tailscale", SOCK, "status"): ts_status(), ("tailscale", SOCK, "debug", "prefs"): "{}",
                       ("tailscale", SOCK, "netcheck"): NETCHECK_OK,
                       ("tailscale", SOCK, "ping"): CommandResult(1, "timeout waiting for pong\n", "")})
    st = asyncio.run(TailscaleAdapter(run, TS).status(8000, "0.0.0.0"))
    assert st.state == DEGRADED and "peer_ping" in st.error


def test_tailscale_degraded_when_nexus_not_reachable_on_tailnet():
    run = fake_runner({("tailscale", SOCK, "status"): ts_status(), ("tailscale", SOCK, "debug", "prefs"): "{}",
                       ("tailscale", SOCK, "netcheck"): NETCHECK_OK, ("tailscale", SOCK, "ping"): PONG})
    st = asyncio.run(TailscaleAdapter(run, TS).status(8000, "127.0.0.1"))   # bound to localhost
    assert st.state == DEGRADED and "nexus_api" in st.error


def test_tailscale_peer_without_ip_is_warning_not_pass(api_ok):
    peers = {"k": {"ID": "n", "HostName": "gw", "OS": "linux", "TailscaleIPs": [], "Online": True}}
    run = fake_runner({("tailscale", SOCK, "status"): ts_status(peers=peers), ("tailscale", SOCK, "debug", "prefs"): "{}",
                       ("tailscale", SOCK, "netcheck"): NETCHECK_OK})
    st = asyncio.run(TailscaleAdapter(run, TS).status(8000, "0.0.0.0"))
    ping = next(t for t in st.tests if t.name == "peer_ping")
    assert ping.status == WARNING and "ACL" in ping.actual
    assert st.state == CONNECTED and "peer-to-peer test not possible" in st.details["note"]
    assert st.latency_ms == 12.0                                          # DERP latency used instead


@pytest.mark.parametrize("backend,state", [("NeedsLogin", NOT_CONFIGURED), ("NoState", DISCONNECTED),
                                           ("Stopped", DISCONNECTED), ("NeedsMachineAuth", DISCONNECTED)])
def test_tailscale_backend_states(backend, state):
    run = fake_runner({("tailscale", SOCK, "status"): ts_status(backend=backend), ("tailscale", SOCK, "debug", "prefs"): "{}"})
    assert asyncio.run(TailscaleAdapter(run, TS).status(8000, "0.0.0.0")).state == state


def test_tailscale_not_installed_and_daemon_down():
    st = asyncio.run(TailscaleAdapter(fake_runner({}), TS).status(8000, "0.0.0.0"))
    assert st.state == NOT_CONFIGURED
    down = fake_runner({("tailscale", SOCK, "status"): CommandResult(1, "", "failed to connect to local tailscaled")})
    st = asyncio.run(TailscaleAdapter(down, TS).status(8000, "0.0.0.0"))
    assert st.state == DISCONNECTED and st.tests[0].status == FAIL


# ================================================================ ZeroTier / WireGuard / Cloudflare / HTTPS

ZT_INFO = json.dumps({"address": "a1b2c3d4e5", "version": "1.14.2", "online": True})


def test_zerotier_states(monkeypatch):
    async def ok(ip, port, host, vpn_listen=None):
        return TestResult("nexus_api", PASS)
    monkeypatch.setattr("nexus_remote.zerotier_manager.nexus_on_address", ok)
    nets = [{"nwid": "8056c2e21c000001", "name": "lab", "status": "OK", "type": "PRIVATE", "portDeviceName": "ztabc",
             "assignedAddresses": ["10.147.20.5/24"]}]
    peers = [{"address": "x", "role": "LEAF", "latency": 30, "paths": [{"active": True}]},
             {"address": "r", "role": "PLANET", "latency": 80, "paths": [{"active": True}]}]
    run = fake_runner({("zerotier-cli", "-j", "info"): ZT_INFO, ("zerotier-cli", "-j", "listnetworks"): json.dumps(nets),
                       ("zerotier-cli", "-j", "peers"): json.dumps(peers)})
    st = asyncio.run(ZeroTierAdapter(run).status(8000, "0.0.0.0"))
    assert st.state == CONNECTED and st.addresses == ["10.147.20.5"] and st.latency_ms == 30
    nets[0]["status"] = "ACCESS_DENIED"
    run = fake_runner({("zerotier-cli", "-j", "info"): ZT_INFO, ("zerotier-cli", "-j", "listnetworks"): json.dumps(nets),
                       ("zerotier-cli", "-j", "peers"): json.dumps(peers)})
    st = asyncio.run(ZeroTierAdapter(run).status(8000, "0.0.0.0"))
    assert st.state == DEGRADED and "authorize" in next(t for t in st.tests if t.name == "network_authorized").recommendation
    run2 = fake_runner({("zerotier-cli", "-j", "info"): ZT_INFO, ("zerotier-cli", "-j", "listnetworks"): "[]"})
    assert asyncio.run(ZeroTierAdapter(run2).status(8000, "0.0.0.0")).state == NOT_CONFIGURED
    assert asyncio.run(ZeroTierAdapter(fake_runner({})).status(8000, "0.0.0.0")).state == NOT_CONFIGURED


def test_wireguard_dump_never_keeps_private_key():
    dump = ("PRIVATEKEYxxxxxxxx=\tPUBKEYserver=\t51820\toff\n"
            "PUBpeer1=\t(none)\t203.0.113.5:51820\t10.8.0.2/32\t1000\t2048\t4096\t25\n"
            "PUBpeer2=\t(none)\t(none)\t10.8.0.3/32\t0\t0\t0\toff\n")
    d = parse_wg_dump(dump, now=1100)
    assert "PRIVATEKEY" not in json.dumps(d)
    assert d["interface"] == {"public_key": "PUBKEYserver=", "listen_port": 51820}
    assert d["peers"][0]["handshake_age_s"] == 100 and d["peers"][0]["keepalive"] == 25
    assert d["peers"][1]["latest_handshake"] is None and d["peers"][1]["endpoint"] is None


def test_wireguard_states():
    none = fake_runner({("ip", "-j", "addr"): "[{}]"})                 # what `ip -j` prints with no interface
    assert asyncio.run(WireGuardAdapter(none).status(8000, "127.0.0.1")).state == NOT_CONFIGURED
    link = json.dumps([{"ifname": "wg0", "flags": ["POINTOPOINT", "UP"],
                        "addr_info": [{"family": "inet6", "local": "fd00::1"}]}])
    perm = fake_runner({("ip", "-j", "addr"): link, ("wg", "show"): CommandResult(1, "", "Operation not permitted")})
    st = asyncio.run(WireGuardAdapter(perm).status(8000, "127.0.0.1"))
    hs = next(t for t in st.tests if t.name == "handshake")
    assert hs.status == WARNING and st.state == DEGRADED                # unknown handshake is never assumed OK


def test_cloudflare_installed_but_unconfigured(monkeypatch):
    monkeypatch.setattr("nexus_remote.cloudflare_manager.CONFIG_PATHS", ())
    run = fake_runner({("cloudflared", "--version"): "cloudflared version 2026.12.0\n",
                       ("systemctl", "is-active"): CommandResult(3, "inactive\n", ""),
                       ("pgrep",): CommandResult(1, "", "")})
    st = asyncio.run(CloudflareAdapter(run).status(8000, "127.0.0.1"))
    assert st.state == NOT_CONFIGURED and "no tunnel" in st.error
    run_missing = fake_runner({})
    assert asyncio.run(CloudflareAdapter(run_missing).status(8000, "127.0.0.1")).state == NOT_CONFIGURED
    run_down = fake_runner({("cloudflared", "--version"): "cloudflared version 2026.12.0\n",
                            ("systemctl", "is-active"): CommandResult(3, "inactive\n", ""),
                            ("pgrep",): CommandResult(1, "", "")})
    st = asyncio.run(CloudflareAdapter(run_down, {"hostname": "nexus.example.com"}).status(8000, "127.0.0.1"))
    assert st.state == DISCONNECTED


def _cert(tmp_path, cn, days, key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False).sign(key, hashes.SHA256()))
    c, k = tmp_path / f"{cn}-{days}.crt", tmp_path / f"{cn}-{days}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


def test_certificate_report(tmp_path):
    c, k = _cert(tmp_path, "nexus.example.com", 90)
    res = {t.name: t for t in certificate_report(c, k, "nexus.example.com")}
    assert res["certificate"].status == PASS and res["hostname"].status == PASS and res["key_match"].status == PASS
    assert res["issuer"].status == WARNING                               # self-signed
    _, other_key = _cert(tmp_path, "other.example.com", 90)
    res = {t.name: t for t in certificate_report(c, other_key, "wrong.example.com")}
    assert res["hostname"].status == FAIL and res["key_match"].status == FAIL
    c2, _ = _cert(tmp_path, "soon.example.com", 5)
    assert certificate_report(c2, None, None)[0].status == WARNING
    assert "BEGIN" not in json.dumps([t.as_dict() for t in certificate_report(c, other_key, None)])


# ================================================================ manager

class StaticAdapter(RemoteAdapter):
    def __init__(self, method, states, delay=0.0, boom=False):
        super().__init__()
        self.method, self.states, self.delay, self.boom = method, list(states), delay, boom

    async def dependencies(self):
        from nexus_remote.base import DependencyInfo
        return DependencyInfo(True, self.method)

    async def status(self, port, host):
        await asyncio.sleep(self.delay)
        if self.boom:
            raise RuntimeError("adapter bug")
        st = AdapterStatus(self.method, self.states.pop(0) if len(self.states) > 1 else self.states[0],
                           addresses=["100.64.0.1"], latency_ms=10)
        if self.method == "tailscale":
            st.details["peers"] = [{"node_id": "n1", "hostname": "android", "os": "android", "ips": ["100.64.0.5"],
                                    "online": True}]
        return st

    def guide(self):
        return ["step"]


class FakeEvents:
    def __init__(self):
        self.items = []

    async def publish(self, topic, payload=None):
        self.items.append((topic, payload))


def _manager(tmp_path, adapters, timeout=5):
    db = Database(tmp_path / "r.db")
    db.migrate()
    rm = RemoteManager(db, "0.0.0.0", 8000, adapter_timeout=timeout, adapters=adapters)
    rm._engine = type("E", (), {"events": FakeEvents()})()
    return rm


def test_manager_isolation_persistence_selection(tmp_path, monkeypatch):
    async def internet():
        return TestResult("internet", PASS)
    monkeypatch.setattr("nexus_remote.remote_manager.internet_status", internet)
    adapters = {"tailscale": StaticAdapter("tailscale", [CONNECTED, DISCONNECTED]),
                "zerotier": StaticAdapter("zerotier", [NOT_CONFIGURED]),
                "wireguard": StaticAdapter("wireguard", [CONNECTED], boom=True),
                "cloudflare": StaticAdapter("cloudflare", [CONNECTED], delay=3),
                "https": StaticAdapter("https", [DEGRADED])}
    rm = _manager(tmp_path, adapters, timeout=0.5)
    states = asyncio.run(rm.check_all())
    assert states == {"tailscale": CONNECTED, "zerotier": NOT_CONFIGURED, "wireguard": ERROR,
                      "cloudflare": ERROR, "https": DEGRADED}
    assert "RuntimeError" in rm.latest["wireguard"].error and "exceeded" in rm.latest["cloudflare"].error
    assert rm.active()["method"] is None                                 # nothing enabled yet
    rm.update("https", enabled=True)
    rm.update("tailscale", enabled=True)
    asyncio.run(rm.refresh_active())
    assert rm.active()["method"] == "tailscale" and rm.active()["urls"] == ["http://100.64.0.1:8000"]
    topics = [t for t, _ in rm._engine.events.items]
    assert "remote.connected" in topics and "remote.device_new" in topics and "remote.active_changed" in topics
    # failover to the next usable enabled method when the primary drops
    asyncio.run(rm.check_all())
    assert rm.connection("tailscale")["status"] == DISCONNECTED
    assert rm.active()["method"] == "https"
    changes = [json.loads(e["detail"]) for e in rm.events() if e["event"] == "active_changed"]
    assert changes[0] == {"from": "tailscale", "to": "https"}
    devs = rm.devices("tailscale")
    assert len(devs) == 1 and devs[0]["name"] == "android" and devs[0]["is_known"] == 0
    assert rm.set_device_known(devs[0]["id"], True)["is_known"] == 1
    row = rm.connection("tailscale")
    assert row["last_success"] and row["last_check"] >= row["last_success"]


def test_manager_update_validation(tmp_path):
    rm = _manager(tmp_path, {})
    with pytest.raises(RemoteConfigError):
        rm.update("cloudflare", config={"metrics_url": "http://example.com:1"})
    with pytest.raises(RemoteConfigError):
        rm.update("tailscale", priority=0)
    c = rm.update("cloudflare", enabled=True, priority=2, config={"hostname": "Nexus.Example.com."})
    assert c["enabled"] and c["priority"] == 2 and c["config"] == {"hostname": "nexus.example.com"}
    with pytest.raises(KeyError):
        rm.update("openvpn", enabled=True)


# ================================================================ API

def test_remote_api_permissions_and_redaction(settings):
    from app import create_app
    app = create_app(settings)
    adapters = {m: StaticAdapter(m, [CONNECTED if m == "tailscale" else NOT_CONFIGURED])
                for m in ("tailscale", "zerotier", "wireguard", "cloudflare", "https")}
    app.state.remote_manager._adapters = adapters

    with TestClient(app) as admin:
        login(admin, app)
        r = admin.post("/api/remote/check")
        assert r.status_code == 200 and r.json()["states"]["tailscale"] == CONNECTED
        ts = admin.get("/api/remote/tailscale").json()
        assert ts["live"]["details"]["peers"][0]["hostname"] == "android"
        assert admin.patch("/api/remote/tailscale", json={"enabled": True}).status_code == 200
        assert admin.patch("/api/remote/zerotier", json={"config": {"network_id": "bad"}}).status_code == 400
        assert admin.patch("/api/remote/openvpn", json={"enabled": True}).status_code == 404
        assert admin.get("/api/remote/active").json()["method"] == "tailscale"
        assert [e["event"] for e in admin.get("/api/remote/events").json()].count("active_changed") == 1
        admin.post("/api/remote/check")                                    # unchanged -> no new history entry
        assert [e["event"] for e in admin.get("/api/remote/events").json()].count("active_changed") == 1
        assert admin.get("/api/remote/tailscale/guide").json()["steps"] == ["step"]
        assert len(admin.get("/api/remote/devices").json()) == 1
        actions = [a["action"] for a in app.state.audit.query()]
        assert actions.count("remote.check") == 2 and "remote.update" in actions

    with TestClient(app) as viewer:
        login(viewer, app, "viewer1", "viewer", "Viewer-Strong-Pass-8")
        lst = viewer.get("/api/remote").json()
        ts = next(c for c in lst if c["method"] == "tailscale")
        assert "peers" not in ts["live"]["details"]                       # tailnet member list hidden
        assert viewer.get("/api/remote/devices").status_code == 403
        assert viewer.post("/api/remote/check").status_code == 403
        assert viewer.patch("/api/remote/tailscale", json={"enabled": False}).status_code == 403
        assert viewer.get("/api/remote/events").status_code == 200

    with TestClient(app) as op:
        login(op, app, "op1", "operator", "Operator-Strong-Pass-8")
        assert op.post("/api/remote/tailscale/check").status_code == 200
        assert op.patch("/api/remote/tailscale", json={"enabled": False}).status_code == 403


def test_remote_check_interval_zero_disables_background_job(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app, password=ADMIN_PASSWORD)
        assert not app.state.engine.scheduler.has_job("remote_manager")


def test_migration_010_drops_monitor_sockets(tmp_path):
    from pathlib import Path
    db = Database(tmp_path / "m.db")
    db.migrate()
    db.execute("UPDATE remote_connections SET config_json = ? WHERE method = 'tailscale'",
               (json.dumps({"socket": "/s/nexus.sock", "monitor_sockets": ["/run/tailscale/tailscaled.sock"]}),))
    sql = (Path(__file__).resolve().parents[1] / "database/migrations/010_remove_other_tailscale_monitoring.sql").read_text()
    stmt = "\n".join(line for line in sql.splitlines() if not line.startswith("--")).strip().rstrip(";")
    db.execute(stmt)
    row = db.query_one("SELECT config_json FROM remote_connections WHERE method = 'tailscale'")
    assert json.loads(row["config_json"]) == {"socket": "/s/nexus.sock"}
