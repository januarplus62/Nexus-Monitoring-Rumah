import asyncio
import json
import threading
import time

import httpx
import pytest

from core.commands import CommandResult
from nexus_remote.base import CONNECTED, DEGRADED, FAIL, PASS, WARNING
from nexus_remote.tailscale_manager import TailscaleAdapter
from security.proxy import ProxyActivity, TrustedProxyMiddleware
from tests.conftest import ADMIN_PASSWORD
from tests.test_remote import NETCHECK_OK, PONG, fake_runner, ts_status

SOCK = "/run/nexus-test/nexus.sock"


def _run_mw(server, headers, socket_path=SOCK, scheme="http", typ="http"):
    seen = {}

    async def inner(scope, receive, send):
        seen.update(scope)

    act = ProxyActivity()
    mw = TrustedProxyMiddleware(inner, socket_path, act)
    scope = {"type": typ, "scheme": scheme, "server": server, "client": ("127.0.0.1", 5555),
             "headers": [(k.encode(), v.encode()) for k, v in headers]}
    asyncio.run(mw(scope, None, None))
    return seen, act


SPOOF = [("x-forwarded-for", "8.8.8.8"), ("x-forwarded-proto", "https"), ("tailscale-user-login", "boss@example.com"),
         ("host", "nexus")]


def test_untrusted_tcp_headers_are_stripped():
    seen, act = _run_mw(("127.0.0.1", 8000), SPOOF)
    assert seen["client"] == ("127.0.0.1", 5555) and seen["scheme"] == "http"
    assert [k for k, _ in seen["headers"]] == [b"host"]
    assert "proxy" not in (seen.get("state") or {}) and act.count == 0


def test_other_unix_socket_is_not_trusted():
    seen, _ = _run_mw(("/tmp/other.sock", None), SPOOF)
    assert seen["client"] == ("127.0.0.1", 5555) and [k for k, _ in seen["headers"]] == [b"host"]


def test_trusted_socket_uses_last_forwarded_entry():
    hdrs = [("x-forwarded-for", "6.6.6.6, 100.92.179.60"), ("x-forwarded-proto", "https"),
            ("tailscale-user-login", "user@example.com"), ("tailscale-user-name", "User"), ("host", "nexus")]
    seen, act = _run_mw((SOCK, None), hdrs)
    assert seen["client"] == ("100.92.179.60", 0) and seen["scheme"] == "https"
    assert seen["state"]["proxy"]["tailscale_login"] == "user@example.com"
    assert [k for k, _ in seen["headers"]] == [b"host"]           # not visible to the app any more
    assert act.last_ip == "100.92.179.60" and act.last_login == "user@example.com" and act.count == 1
    ws, _ = _run_mw((SOCK, None), hdrs, scheme="ws", typ="websocket")
    assert ws["scheme"] == "wss"


@pytest.mark.parametrize("xff", ["", "garbage", "100.92.179.60, not-an-ip"])
def test_trusted_socket_without_valid_ip_is_unknown_not_local(xff):
    seen, _ = _run_mw((SOCK, None), [("x-forwarded-for", xff)] if xff else [])
    assert seen["client"] is None                                  # never falls back to 127.0.0.1


def test_disabled_socket_trusts_nothing():
    seen, _ = _run_mw((SOCK, None), SPOOF, socket_path=None)
    assert seen["client"] == ("127.0.0.1", 5555) and [k for k, _ in seen["headers"]] == [b"host"]


# ------------------------------------------------------------------ real uvicorn, TCP + unix socket

@pytest.fixture
def live_server(settings, tmp_path):
    import uvicorn
    from app import create_app, open_sockets
    settings.extra["proxy"] = {"unix_socket": "auto"}
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})   # no real network scan in tests

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check
    socks = open_sockets("127.0.0.1", 0, app.state.proxy_socket)
    port = socks[0].getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, proxy_headers=False, loop="asyncio"))
    t = threading.Thread(target=server.run, kwargs={"sockets": socks}, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
    yield app, port
    server.should_exit = True
    t.join(10)


def test_end_to_end_proxy_socket(live_server):
    app, port = live_server
    sock = app.state.proxy_socket
    assert oct(sock.stat().st_mode & 0o777) == "0o600" and oct(sock.parent.stat().st_mode & 0o777) == "0o700"
    creds = {"username": "admin", "password": ADMIN_PASSWORD}
    spoof = {"x-forwarded-for": "8.8.8.8", "tailscale-user-login": "evil@example.com"}
    # direct TCP: spoofed headers ignored
    with httpx.Client(base_url=f"http://127.0.0.1:{port}") as c:
        assert c.post("/api/auth/login", json=creds, headers=spoof).status_code == 200
    # through the trusted socket (what tailscale serve does)
    proxy = {"x-forwarded-for": "100.92.179.60", "x-forwarded-proto": "https",
             "tailscale-user-login": "owner@example.com", "host": "nexus-server.example.ts.net"}
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(sock)), base_url="http://nexus") as c:
        r = c.post("/api/auth/login", json=creds, headers=proxy)
        assert r.status_code == 200
        cookie = r.headers["set-cookie"].lower()
        assert "secure" in cookie                                    # https seen through the proxy
        csrf = r.json()["csrf_token"]
        session = r.cookies["nexus_session"]
        # a Secure cookie is (correctly) not resent by the client over the plain-http test URL; browsers use https
        assert c.get("/api/devices", headers=proxy).status_code == 401
        c.cookies.clear()
        proxy["cookie"] = f"nexus_session={session}"
        # same-origin check works with the browser's https Origin
        r = c.post("/api/network/scan", headers={**proxy, "x-csrf-token": csrf,
                                                  "origin": "https://nexus-server.example.ts.net"})
        assert r.status_code == 200
        assert "strict-transport-security" in r.headers
    hist = app.state.auth.login_history()
    assert [h["client_ip"] for h in hist[:2]] == ["100.92.179.60", "127.0.0.1"]
    audit = app.state.audit.query()
    scan = next(a for a in audit if a["action"] == "network.scan")
    assert scan["client_ip"] == "100.92.179.60" and "owner@example.com" in scan["detail"]
    assert "evil@example.com" not in json.dumps(audit)
    assert app.state.proxy_activity.last_ip == "100.92.179.60"
    assert "100.92.179.60" in app.state.proxy_activity.recent_ips


def test_remote_client_through_proxy_gets_substream():
    from api.cameras_api import is_local_client
    assert asyncio.run(is_local_client("100.92.179.60")) is False
    assert asyncio.run(is_local_client(None)) is False


# ------------------------------------------------------------------ Tailscale userspace adapter

SERVE = {"TCP": {"443": {"HTTPS": True}},
         "Web": {"srv.tail.example:443": {"Handlers": {"/": {"Proxy": "unix:/tmp/nexus-ts-test.sock"}}}}}


def _userspace_runner(serve=SERVE, shields=True):
    status = json.loads(ts_status())
    status["TUN"] = False
    return fake_runner({
        ("tailscale", "--socket=/s/user.sock", "status"): json.dumps(status),
        ("tailscale", "--socket=/s/user.sock", "debug", "prefs"): json.dumps({"ShieldsUp": shields}),
        ("tailscale", "--socket=/s/user.sock", "netcheck"): NETCHECK_OK,
        ("tailscale", "--socket=/s/user.sock", "ping"): PONG,
        ("tailscale", "--socket=/s/user.sock", "serve", "status"): json.dumps(serve),
        ("tailscale", "--socket=/run/tailscale/tailscaled.sock", "status"): ts_status(ips=("10.20.30.14",)),
    })


async def _with_health_socket(path, coro_factory):
    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        body = b'{"status":"ok"}'
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        await writer.drain()
        writer.close()
    server = await asyncio.start_unix_server(handle, path=path)
    try:
        return await coro_factory()
    finally:
        server.close()


def test_userspace_adapter_connected(tmp_path):
    sock = "/tmp/nexus-ts-test.sock"
    act = ProxyActivity()
    act.record("100.92.179.60", "owner@example.com")
    cfg = {"socket": "/s/user.sock"}
    ad = TailscaleAdapter(_userspace_runner(), cfg, {"proxy_socket": sock, "proxy_activity": act})
    st = asyncio.run(_with_health_socket(sock, lambda: ad.status(8000, "127.0.0.1")))
    tests = {t.name: t.status for t in st.tests}
    assert st.state == CONNECTED, st.error
    assert tests["serve_config"] == PASS and tests["nexus_proxy"] == PASS and tests["localhost_exposure"] == PASS
    assert tests["remote_request_seen"] == PASS and "nexus_api" not in tests
    assert ad.access_urls(st, 8000) == ["https://srv.tail.example"]
    assert "other_instances" not in st.details
    # every command went to NEXUS's own instance (never the system tailscaled), never a state-changing verb
    assert all(c[1] == "--socket=/s/user.sock" for c in ad.run.calls if c[0] == "tailscale")
    assert not [c for c in ad.run.calls if c[2] in ("up", "down", "set", "login", "logout", "serve") and "status" not in c]


def test_userspace_adapter_without_serve_or_shields():
    ad = TailscaleAdapter(_userspace_runner(serve={}, shields=False), {"socket": "/s/user.sock"},
                          {"proxy_socket": "/tmp/nexus-ts-missing.sock", "proxy_activity": ProxyActivity()})
    st = asyncio.run(ad.status(8000, "127.0.0.1"))
    tests = {t.name: t for t in st.tests}
    assert st.state == DEGRADED
    assert tests["serve_config"].status == FAIL and "serve --bg unix:/tmp/nexus-ts-missing.sock" in tests["serve_config"].recommendation
    assert tests["nexus_proxy"].status == FAIL
    assert tests["localhost_exposure"].status == WARNING and tests["remote_request_seen"].status == WARNING
    assert ad.access_urls(st, 8000) == []                       # never advertise the raw userspace IP


def test_serve_handler_parsing():
    handlers = TailscaleAdapter.serve_handlers({"Web": {"a.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8000/"}}},
                                                         "a.ts.net:8443": {"Handlers": {"/x": {"Path": "/srv"}}}}})
    assert handlers == [("https://a.ts.net", "http://127.0.0.1:8000"), ("https://a.ts.net:8443/x", "")]


# ------------------------------------------------------------------ dedicated loopback TCP proxy listener

def test_tcp_proxy_listener_trust_is_exact():
    async def inner(scope, receive, send):
        seen.update(scope)
    for server, trusted in [(("127.77.0.1", 8000), True), (("127.0.0.1", 8000), False), (("127.77.0.1", 8001), False)]:
        seen = {}
        mw = TrustedProxyMiddleware(inner, None, ProxyActivity(), tcp=("127.77.0.1", 8000))
        asyncio.run(mw({"type": "http", "scheme": "http", "server": server, "client": ("127.0.0.1", 1),
                        "headers": [(b"x-forwarded-for", b"100.92.179.60")]}, None, None))
        assert (seen["client"] == ("100.92.179.60", 0)) is trusted, server


@pytest.mark.parametrize("value,ok", [("127.77.0.1:8000", True), ("off", True), ("127.0.0.1:8000", False),
                                      ("192.168.1.38:8000", False), ("::1:8000", False), ("127.77.0.1:0", False)])
def test_proxy_tcp_option_validation(settings, value, ok):
    from app import proxy_options
    from config import ConfigError
    settings.extra["proxy"] = {"tcp_listen": value}
    if ok:
        proxy_options(settings)
    else:
        with pytest.raises(ConfigError):
            proxy_options(settings)


def test_end_to_end_tcp_proxy_listener(settings):
    import uvicorn
    from app import create_app, open_sockets
    settings.extra["proxy"] = {"unix_socket": "off", "tcp_listen": "127.77.0.1:18677"}
    app = create_app(settings)
    socks = open_sockets("127.0.0.1", 0, None, app.state.proxy_tcp)
    port = socks[0].getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, proxy_headers=False, loop="asyncio"))
    t = threading.Thread(target=server.run, kwargs={"sockets": socks}, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
        creds = {"username": "admin", "password": ADMIN_PASSWORD}
        hdr = {"x-forwarded-for": "100.92.179.60", "x-forwarded-proto": "https"}
        assert httpx.post(f"http://127.0.0.1:{port}/api/auth/login", json=creds, headers=hdr).status_code == 200
        r = httpx.post("http://127.77.0.1:18677/api/auth/login", json=creds, headers=hdr)
        assert r.status_code == 200 and "secure" in r.headers["set-cookie"].lower()
        assert [h["client_ip"] for h in app.state.auth.login_history()[:2]] == ["100.92.179.60", "127.0.0.1"]
    finally:
        server.should_exit = True
        t.join(10)


def test_userspace_adapter_with_tcp_proxy_target():
    serve = {"Web": {"srv.tail.example:443": {"Handlers": {"/": {"Proxy": "http://127.77.0.1:18678"}}}}}

    async def scenario():
        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            body = b'{"status":"ok"}'
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            await writer.drain()
            writer.close()
        srv = await asyncio.start_server(handle, "127.77.0.1", 18678)
        try:
            ad = TailscaleAdapter(_userspace_runner(serve=serve), {"socket": "/s/user.sock"},
                                  {"proxy_socket": None, "proxy_tcp": ("127.77.0.1", 18678),
                                   "proxy_activity": ProxyActivity()})
            return await ad.status(8000, "127.0.0.1")
        finally:
            srv.close()
    st = asyncio.run(scenario())
    tests = {t.name: t for t in st.tests}
    assert tests["serve_config"].status == PASS and tests["serve_config"].recommendation == ""
    assert tests["nexus_proxy"].status == PASS and st.state == CONNECTED


def test_serve_to_main_port_is_flagged():
    serve = {"Web": {"srv.tail.example:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8000"}}}}}
    ad = TailscaleAdapter(_userspace_runner(serve=serve), {"socket": "/s/user.sock"},
                          {"proxy_tcp": ("127.77.0.1", 18679), "proxy_activity": ProxyActivity()})
    st = asyncio.run(ad.status(8000, "127.0.0.1"))
    sc = next(t for t in st.tests if t.name == "serve_config")
    assert "127.0.0.1" in sc.recommendation and "http://127.77.0.1:18679" in sc.recommendation


def test_filter_ports_from_netmap():
    own = ["100.77.9.26", "fd7a:115c:a1e0::fa2f:91b"]
    acl = {"PacketFilter": [{"IPProto": [6], "Dsts": [{"Net": "100.77.9.26/32", "Ports": {"First": 443, "Last": 443}},
                                                      {"Net": "fd7a:115c:a1e0::fa2f:91b/128", "Ports": {"First": 443, "Last": 443}}]}]}
    assert TailscaleAdapter.filter_ports(acl, own) == ["tcp:443"]
    allow_all = {"PacketFilter": [{"IPProto": [6, 17, 1, 58], "Dsts": [{"Net": "0.0.0.0/0", "Ports": {"First": 0, "Last": 65535}}]}]}
    assert TailscaleAdapter.filter_ports(allow_all, own) == ["icmp", "tcp:*", "udp:*"]
    other = {"PacketFilter": [{"IPProto": [6], "Dsts": [{"Net": "100.92.179.60/32", "Ports": {"First": 22, "Last": 22}}]}]}
    assert TailscaleAdapter.filter_ports(other, own) == []


@pytest.mark.parametrize("pf,expected", [
    ({"PacketFilter": [{"IPProto": [6], "Dsts": [{"Net": "100.64.0.1/32", "Ports": {"First": 443, "Last": 443}}]}]}, PASS),
    ({"PacketFilter": [{"Dsts": [{"Net": "0.0.0.0/0", "Ports": {"First": 0, "Last": 65535}}]}]}, WARNING),
])
def test_localhost_exposure_uses_acl_when_shields_down(pf, expected):
    run = _userspace_runner(shields=False)
    table_run = fake_runner({("tailscale", "--socket=/s/user.sock", "debug", "netmap"): json.dumps(pf)})

    async def combined(*args, **kw):
        if args[2:4] == ("debug", "netmap"):
            return await table_run(*args, **kw)
        return await run(*args, **kw)
    ad = TailscaleAdapter(combined, {"socket": "/s/user.sock"}, {"proxy_activity": ProxyActivity()})
    st = asyncio.run(ad.status(8000, "127.0.0.1"))
    assert next(t for t in st.tests if t.name == "localhost_exposure").status == expected


def test_headerless_probe_is_not_remote_evidence():
    seen, act = _run_mw((SOCK, None), [("host", "nexus")])
    assert seen["client"] is None and act.count == 0 and act.last_ts is None
