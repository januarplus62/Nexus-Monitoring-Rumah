"""Tahap 10: ZeroTier / WireGuard / Cloudflare Tunnel management."""
import asyncio
import base64
import json
import logging
import os
import socket
import stat
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from core.commands import CommandResult
from nexus_remote import cloudflare_tunnel, wireguard_config as wgc, zerotier_central
from nexus_remote.base import CONNECTED, FAIL, PASS, WARNING, AdapterStatus
from nexus_remote.cloudflare_tunnel import CloudflaredSupervisor, TunnelTokenError, check_ingress, parse_token
from nexus_remote.zerotier_central import CentralError, ZeroTierCentral, normalize_member
from security.cf_access import AccessError, AccessVerifier, CloudflarePolicy
from security.proxy import ProxyActivity, TrustedProxyMiddleware
from tests.conftest import ADMIN_PASSWORD, login
from tests.test_remote import StaticAdapter, _manager, fake_runner
from tests.test_security import _app

TEAM = "nexus-team.cloudflareaccess.com"
AUD = "a" * 64
LAN = json.dumps([{"ifname": "enp2s0", "addr_info": [{"family": "inet", "local": "192.168.1.38", "prefixlen": 24}]},
                  {"ifname": "tailscale0", "addr_info": [{"family": "inet", "local": "10.20.30.14", "prefixlen": 32}]}])


# ===================================================================== WireGuard keys / config
def test_x25519_matches_rfc7748_and_wg_format():
    priv = base64.b64encode(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
    assert base64.b64decode(wgc.public_key(priv)).hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    keys = {wgc.generate_private_key() for _ in range(200)}
    assert len(keys) == 200                                     # never the same private key twice
    for k in list(keys)[:20]:
        raw = base64.b64decode(k)
        assert raw[0] & 7 == 0 and raw[31] & 0x80 == 0 and raw[31] & 0x40   # clamped like `wg genkey`
        assert wgc.KEY_RE.fullmatch(wgc.public_key(k))
    with pytest.raises(wgc.WireGuardConfigError):
        wgc.valid_public_key(base64.b64encode(bytes(32)).decode())
    with pytest.raises(wgc.WireGuardConfigError):
        wgc.valid_public_key("not-a-key")


def test_server_settings_validation():
    nets = ["192.168.1.0/24", "10.20.30.14/32"]
    s = wgc.validate_settings({"endpoint_host": "vpn.example.com"}, nets)
    assert s.address == "10.77.0.1/24" and s.listen_port == 51820
    for bad, msg in [({"address": "192.168.1.200/24"}, "overlaps"), ({"address": "8.8.8.1/24"}, "private"),
                     ({"address": "10.77.0.0/24"}, "host address"), ({"address": "10.0.0.1/8"}, "/16../29"),
                     ({"listen_port": 70000}, "listen_port"), ({"endpoint_host": "127.0.0.1"}, "reachable"),
                     ({"lan_access": True}, "LAN subnet"),
                     ({"lan_access": True, "lan_subnets": ["192.168.1.0/24"]}, "LAN interface"),
                     ({"lan_subnets": ["192.168.1.5/24"]}, "network address"), ({"interface": "wg0;rm"}, "interface"),
                     ({"dns": ["x"]}, "DNS"), ({"bogus": 1}, "unknown")]:
        with pytest.raises(wgc.WireGuardConfigError, match=msg):
            wgc.validate_settings(bad, nets)


def test_render_and_parse_configs():
    s = wgc.validate_settings({"endpoint_host": "203.0.113.7", "endpoint_port": 51999, "lan_access": True,
                               "lan_subnets": ["192.168.1.0/24"], "lan_interface": "enp2s0", "dns": ["192.168.1.1"]}, [])
    priv, peer_priv, psk = wgc.generate_private_key(), wgc.generate_private_key(), wgc.generate_preshared_key()
    peers = [{"name": "A24\nPostUp = rm -rf /", "public_key": wgc.public_key(peer_priv), "address": "10.77.0.2",
              "enabled": True, "preshared_key": psk},
             {"name": "off", "public_key": wgc.public_key(wgc.generate_private_key()), "address": "10.77.0.3",
              "enabled": False, "preshared_key": None}]
    server = wgc.render_server_config(s, priv, peers, "now")
    assert f"PrivateKey = {priv}" in server and "MASQUERADE" in server and "10.77.0.3" not in server
    directives = [ln for ln in server.splitlines() if not ln.startswith("#")]
    assert sum(ln.startswith("PostUp") for ln in directives) == 1      # a peer name cannot inject directives
    assert "# A24 PostUp = rm -rf /" in server
    parsed = wgc.parse_config(server)
    assert parsed["interface"]["has_privatekey"] and "privatekey" not in parsed["interface"]
    assert parsed["peers"][0]["publickey"] == [wgc.public_key(peer_priv)] and parsed["peers"][0]["has_presharedkey"]
    client = wgc.render_client_config(s, wgc.public_key(priv), {"name": "A24", "address": "10.77.0.2"}, peer_priv, psk)
    assert "Endpoint = 203.0.113.7:51999" in client and "AllowedIPs = 10.77.0.1/32, 192.168.1.0/24" in client
    assert f"PrivateKey = {peer_priv}" in client and "DNS = 192.168.1.1" in client
    device = wgc.render_client_config(s, wgc.public_key(priv), {"name": "A24", "address": "10.77.0.2"}, None, psk)
    assert "PrivateKey =" not in device and "generated on the device" in device
    with pytest.raises(wgc.WireGuardConfigError):
        wgc.render_client_config(wgc.ServerSettings(), wgc.public_key(priv), {"name": "x", "address": "10.77.0.2"},
                                 None, None)


# ===================================================================== WireGuard via API
@pytest.fixture
def admin_client(settings):
    app = _app(settings)
    with TestClient(app) as client:
        app.state.wireguard.run = fake_runner({("ip", "-j", "addr", "show", "dev"): CommandResult(1, "", "not found"),
                                               ("ip", "-j", "addr", "show"): LAN})
        login(client, app)
        yield client, app


def test_wireguard_lifecycle_never_leaks_private_keys(admin_client, settings, caplog):
    client, app = admin_client
    caplog.set_level(logging.DEBUG)
    r = client.post("/api/remote/wireguard/peers", json={"name": "A24"})
    assert r.status_code == 400 and "configure" in r.json()["detail"]
    r = client.put("/api/remote/wireguard/server", json={"address": "192.168.1.250/24"})
    assert r.status_code == 400 and "overlaps" in r.json()["detail"]
    r = client.put("/api/remote/wireguard/server", json={"listen_port": 51820})
    assert r.status_code == 200 and r.json()["server_public_key"] and r.json()["has_server_private_key"]
    assert client.get("/api/remote/wireguard").json()["config"]["interface"] == "wg0"     # adapter follows
    assert client.post("/api/remote/wireguard/peers", json={"name": "A24"}).status_code == 400   # no endpoint yet
    assert client.put("/api/remote/wireguard/server", json={"endpoint_host": "vpn.example.com"}).status_code == 200

    gen = client.post("/api/remote/wireguard/peers", json={"name": "A24 milik Rina"}).json()
    assert gen["shown_once"] and gen["peer"]["key_origin"] == "generated" and gen["peer"]["address"] == "10.77.0.2"
    device_priv = gen["client_config"].split("PrivateKey = ")[1].split("\n")[0]
    assert wgc.public_key(device_priv) == gen["peer"]["public_key"]
    psk = gen["client_config"].split("PresharedKey = ")[1].split("\n")[0]
    own = wgc.generate_private_key()
    dev = client.post("/api/remote/wireguard/peers",
                      json={"name": "laptop", "public_key": wgc.public_key(own), "address": "10.77.0.9"}).json()
    assert dev["peer"]["key_origin"] == "device" and "PrivateKey =" not in dev["client_config"]
    assert client.post("/api/remote/wireguard/peers",
                       json={"name": "dup", "public_key": wgc.public_key(own)}).status_code == 400
    assert client.post("/api/remote/wireguard/peers", json={"name": "laptop"}).status_code == 400
    assert client.post("/api/remote/wireguard/peers", json={"name": "x", "address": "10.77.0.1"}).status_code == 400

    server_priv = app.state.secrets.get("wireguard.server_private_key")
    listing = json.dumps([client.get("/api/remote/wireguard/server").json(), client.get("/api/remote/wireguard").json(),
                          client.get("/api/remote/devices").json(), client.get("/api/security/audit").json()])
    for secret in (device_priv, psk, server_priv):
        assert secret not in listing and secret not in caplog.text
    raw_db = Path(settings.db_path).read_bytes() + b"".join(
        p.read_bytes() for p in Path(settings.db_path).parent.glob("nexus.db-*") if p.is_file())
    assert psk.encode() not in raw_db and server_priv.encode() not in raw_db and device_priv.encode() not in raw_db

    exp = client.post("/api/remote/wireguard/export").json()
    path = Path(exp["path"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    text = path.read_text()
    assert f"PrivateKey = {server_priv}" in text and f"PresharedKey = {psk}" in text and "10.77.0.9/32" in text
    assert any("wg-quick@wg0" in c["cmd"] for c in exp["commands"]) and exp["peers"] == 2
    checks = {c["name"]: c for c in client.get("/api/remote/wireguard/validate").json()["checks"]}
    assert checks["server_key"]["status"] == PASS and checks["unique_keys"]["status"] == PASS
    assert checks["export"]["status"] == PASS and checks["interface"]["status"] == WARNING

    pid = gen["peer"]["id"]
    assert client.patch(f"/api/remote/wireguard/peers/{pid}", json={"enabled": False}).json()["enabled"] is False
    checks = {c["name"]: c for c in client.get("/api/remote/wireguard/validate").json()["checks"]}
    assert checks["export"]["status"] == WARNING                 # export no longer matches the settings
    rot = client.post(f"/api/remote/wireguard/peers/{pid}/rotate", json={}).json()
    assert rot["peer"]["public_key"] != gen["peer"]["public_key"] and "PrivateKey = " in rot["client_config"]
    assert client.post(f"/api/remote/wireguard/peers/{dev['peer']['id']}/rotate", json={}).status_code == 400
    assert client.delete(f"/api/remote/wireguard/peers/{pid}").status_code == 200
    assert [p["name"] for p in client.get("/api/remote/wireguard/server").json()["peers"]] == ["laptop"]
    actions = {a["action"] for a in client.get("/api/security/audit").json()}
    assert {"remote.wireguard_server", "remote.wireguard_peer_add", "remote.wireguard_export",
            "remote.wireguard_peer_rotate", "remote.wireguard_peer_delete"} <= actions


def test_remote_management_requires_admin(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app, "operator1", "operator")
        for method, path in [("GET", "/api/remote/wireguard/server"), ("PUT", "/api/remote/zerotier/token"),
                             ("POST", "/api/remote/wireguard/peers"), ("GET", "/api/remote/cloudflare/connector"),
                             ("GET", "/api/remote/costs"), ("POST", "/api/remote/zerotier/join")]:
            assert client.request(method, path, json={}).status_code == 403, path


# ===================================================================== ZeroTier Central
def _central_transport(seen):
    member = {"id": "8056c2e21c000001-abcdef0123", "nodeId": "abcdef0123", "name": "server",
              "config": {"authorized": True, "ipAssignments": ["10.147.17.5"]}, "lastSeen": int(time.time() * 1000),
              "physicalAddress": "203.0.113.4", "clientVersion": "1.14.2"}
    phone = {"nodeId": "1111111111", "name": "", "description": "A24", "ipAssignments": ["10.147.17.9"],
             "config": {"authorized": False}, "lastOnline": int((time.time() - 3600) * 1000)}

    def handler(request: httpx.Request):
        seen.append(request)
        if request.headers.get("authorization") not in ("token goodtoken1234567890", "Bearer goodtoken1234567890"):
            return httpx.Response(401, json={"message": "unauthorized"})
        path = request.url.path
        if path.endswith("/network/8056c2e21c000001"):
            return httpx.Response(200, json={"id": "8056c2e21c000001", "config": {"name": "nexus", "private": True,
                                  "ipAssignmentPools": [{"ipRangeStart": "10.147.17.1", "ipRangeEnd": "10.147.17.254"}]},
                                  "onlineMemberCount": 1, "authorizedMemberCount": 1, "totalMemberCount": 2})
        if path.endswith("/network/8056c2e21c000001/member"):
            return httpx.Response(200, json=[member, phone])
        if path.endswith("/member/1111111111") and request.method == "POST":
            body = json.loads(request.content)
            return httpx.Response(200, json={**phone, "name": body.get("name", ""),
                                             "config": {**phone["config"], **body.get("config", {})}})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_central_client_editions_members_and_errors():
    seen = []
    c = ZeroTierCentral("goodtoken1234567890", "legacy", transport=_central_transport(seen))
    net = asyncio.run(c.network("8056c2e21c000001"))
    assert net["name"] == "nexus" and net["ip_ranges"] == ["10.147.17.1-10.147.17.254"]
    members = asyncio.run(c.members("8056c2e21c000001"))
    assert members[0]["online"] and members[0]["authorized"] and members[0]["ips"] == ["10.147.17.5"]
    assert members[1]["ips"] == ["10.147.17.9"] and not members[1]["online"] and not members[1]["authorized"]
    upd = asyncio.run(c.update_member("8056c2e21c000001", "1111111111", authorized=True, name="A24"))
    assert upd["authorized"] and upd["name"] == "A24"
    assert json.loads(seen[-1].content) == {"name": "A24", "config": {"authorized": True}}
    assert str(seen[0].url).startswith("https://api.zerotier.com/api/v1/")
    assert seen[0].headers["authorization"] == "token goodtoken1234567890"
    new = ZeroTierCentral("goodtoken1234567890", "new", transport=_central_transport(seen))
    asyncio.run(new.network("8056c2e21c000001"))
    assert str(seen[-1].url).startswith("https://central.zerotier.com/api/v2/")
    assert seen[-1].headers["authorization"] == "Bearer goodtoken1234567890"
    bad = ZeroTierCentral("wrongtoken1234567890", transport=_central_transport(seen))
    with pytest.raises(CentralError) as e:
        asyncio.run(bad.members("8056c2e21c000001"))
    assert e.value.status == 401 and "wrongtoken" not in str(e.value)
    for token in ("short", "has space in it 12345", "line\nbreak1234567890"):
        with pytest.raises(CentralError):
            zerotier_central.valid_token(token)
    with pytest.raises(CentralError):
        asyncio.run(c.update_member("8056c2e21c000001", "../../x", authorized=True))
    assert "goodtoken" not in repr(c)


def test_zerotier_token_api_and_adapter_devices(admin_client, monkeypatch):
    client, app = admin_client
    seen = []
    transport = _central_transport(seen)

    class Mocked(ZeroTierCentral):
        def __init__(self, token, edition="legacy", **kw):
            super().__init__(token, edition, transport=transport)
    monkeypatch.setattr("api.remote_setup_api.ZeroTierCentral", Mocked)
    monkeypatch.setattr("nexus_remote.zerotier_manager.ZeroTierCentral", Mocked)
    assert client.get("/api/remote/zerotier/members").status_code == 409
    r = client.put("/api/remote/zerotier/token", json={"token": "goodtoken1234567890"})
    assert r.status_code == 200 and r.json()["verified"] is None          # no network id yet
    assert client.patch("/api/remote/zerotier", json={"config": {"network_id": "8056c2e21c000001"}}).status_code == 200
    r = client.put("/api/remote/zerotier/token", json={"token": "wrongtoken1234567890"})
    assert r.status_code == 424 and app.state.secrets.get("zerotier.central_token") == "goodtoken1234567890"
    m = client.get("/api/remote/zerotier/members").json()
    assert m["network"]["name"] == "nexus" and len(m["members"]) == 2
    r = client.patch("/api/remote/zerotier/members/1111111111", json={"authorized": True, "name": "A24"})
    assert r.status_code == 200 and r.json()["authorized"]
    assert client.patch("/api/remote/zerotier/members/zz", json={"authorized": True}).status_code == 400
    # adapter: local zerotier-one missing, Central still lists the members → devices synced, state honest
    rm = app.state.remote_manager
    rm.runner = fake_runner({})
    st = asyncio.run(rm.check("zerotier"))
    assert st.state == "NOT CONFIGURED" and {t.name: t.status for t in st.tests}["central_api"] == PASS
    devs = {d["node_id"]: d for d in client.get("/api/remote/devices").json() if d["method"] == "zerotier"}
    assert devs["abcdef0123"]["authorized"] == 1 and devs["abcdef0123"]["is_online"] == 1
    assert devs["1111111111"]["authorized"] == 0
    dump = json.dumps([client.get("/api/remote/zerotier").json(), client.get("/api/security/audit").json()])
    assert "goodtoken1234567890" not in dump
    assert client.delete("/api/remote/zerotier/token").json()["removed"] is True


def test_zerotier_join_leave_actions(admin_client):
    client, app = admin_client
    assert client.post("/api/remote/zerotier/join", json={}).status_code == 409
    client.patch("/api/remote/zerotier", json={"config": {"network_id": "8056c2e21c000001"}})
    app.state.remote_manager.runner = fake_runner({})
    r = client.post("/api/remote/zerotier/join", json={})
    assert r.status_code == 424 and "not installed" in r.json()["detail"]
    runner = fake_runner({("zerotier-cli", "join"): "200 join OK\n", ("zerotier-cli", "leave"): "200 leave OK\n"})
    app.state.remote_manager.runner = runner
    assert client.post("/api/remote/zerotier/join", json={}).json()["ok"] is True
    assert runner.calls[-1] == ("zerotier-cli", "join", "8056c2e21c000001")
    assert client.post("/api/remote/zerotier/leave", json={"network_id": "1234567890abcdef"}).json()["ok"] is True
    assert client.post("/api/remote/zerotier/join", json={"network_id": "1;reboot"}).status_code == 422
    app.state.remote_manager.runner = fake_runner({("zerotier-cli", "join"): CommandResult(1, "", "authtoken.secret not found")})
    assert client.post("/api/remote/zerotier/join", json={}).status_code == 424


# ===================================================================== Cloudflare token / ingress
def _token(**over):
    data = {"a": "0123456789abcdef0123456789abcdef", "t": "11111111-2222-3333-4444-555555555555",
            "s": base64.b64encode(os.urandom(32)).decode(), **over}
    return base64.b64encode(json.dumps(data).encode()).decode()


def test_tunnel_token_parsing():
    tok = _token()
    info = parse_token(tok)
    assert info == {"account_tag": "0123456789abcdef0123456789abcdef", "tunnel_id": "11111111-2222-3333-4444-555555555555"}
    assert "s" not in info
    for bad in ("notatoken", _token(t="nope"), _token(a="XYZ"), _token(s=""),
                base64.b64encode(b"[1,2,3]" * 10).decode()):
        with pytest.raises(TunnelTokenError):
            parse_token(bad)


def test_ingress_check_only_allows_nexus_origin():
    origin = "http://127.77.0.2:8000"
    good = [{"hostname": "nexus.example.com", "service": origin}, {"service": "http_status:404"}]
    assert check_ingress(good, origin) == []
    bad = good[:1] + [{"hostname": "cam.example.com", "service": "tcp://192.168.1.30:554"},
                      {"hostname": "ssh.example.com", "service": "ssh://localhost:22"}, {"service": "http_status:404"}]
    problems = check_ingress(bad, origin)
    assert len(problems) == 2 and "554" in problems[0]
    assert check_ingress([{"hostname": "x.example.com", "service": "http://127.0.0.1:8000"}], origin)
    rec = {"message": "Updated to new configuration", "config": json.dumps({"ingress": good, "warp-routing": {}})}
    assert cloudflare_tunnel.parse_ingress(rec) == [{"hostname": "nexus.example.com", "path": None, "service": origin},
                                                    {"hostname": None, "path": None, "service": "http_status:404"}]


# ===================================================================== Cloudflare Access
class AccessKeys:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "kid-1"
        nums = self.key.public_key().public_numbers()

        def b64(n):
            return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
        self.jwk = {"kid": self.kid, "kty": "RSA", "alg": "RS256", "use": "sig", "e": b64(nums.e), "n": b64(nums.n)}
        self.fetches = 0

    def transport(self):
        def handler(request):
            assert str(request.url) == f"https://{TEAM}/cdn-cgi/access/certs"
            self.fetches += 1
            return httpx.Response(200, json={"keys": [self.jwk], "public_cert": {}, "public_certs": []})
        return httpx.MockTransport(handler)

    def token(self, key=None, alg="RS256", kid=None, **claims):
        now = time.time()
        body = {"aud": [AUD], "iss": f"https://{TEAM}", "exp": now + 600, "iat": now, "nbf": now,
                "email": "rina@example.com", "sub": "u1", "type": "app", **claims}

        def enc(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
        signing = f"{enc({'alg': alg, 'kid': kid or self.kid, 'typ': 'JWT'})}.{enc(body)}"
        sig = (key or self.key).sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
        return signing + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


def test_access_verifier_accepts_only_valid_tokens():
    keys = AccessKeys()
    v = AccessVerifier(TEAM, AUD, transport=keys.transport())
    ident = asyncio.run(v.verify(keys.token()))
    assert ident.email == "rina@example.com"
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cases = {"signature": keys.token(key=other), "another application": keys.token(aud=["b" * 64]),
             "another team": keys.token(iss="https://evil.cloudflareaccess.com"),
             "expired": keys.token(exp=time.time() - 3600), "not valid yet": keys.token(nbf=time.time() + 3600),
             "RS256": keys.token(alg="HS256"), "unknown key": keys.token(kid="other"),
             "missing": None, "malformed": "a.b"}
    for msg, tok in cases.items():
        with pytest.raises(AccessError, match=msg):
            asyncio.run(v.verify(tok))
    none_alg = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=") + "." + keys.token().split(".")[1] + "."
    with pytest.raises(AccessError):
        asyncio.run(v.verify(none_alg))
    assert keys.fetches <= 2                                     # cached; unknown kid refetch is rate limited
    with pytest.raises(AccessError):
        AccessVerifier("evil.example.com", AUD)
    with pytest.raises(AccessError):
        AccessVerifier(TEAM, "short")


def _call(mw, headers, server=("127.77.0.2", 8000), scope_type="http"):
    seen, sent = {}, []

    async def inner(scope, receive, send):
        seen["scope"] = scope
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request", "body": b""}
    mw.app = inner
    scope = {"type": scope_type, "path": "/api/health", "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
             "server": server, "client": ("127.0.0.1", 5555), "scheme": "http"}
    asyncio.run(mw(scope, receive, send))
    return seen.get("scope"), sent


def test_cloudflare_listener_enforces_access_and_strips_spoofed_headers():
    keys = AccessKeys()
    policy = {"p": CloudflarePolicy(access_required=True, verifier=None)}
    act = ProxyActivity()
    mw = TrustedProxyMiddleware(None, None, ProxyActivity(), tcp=("127.77.0.1", 8000), cloudflare=("127.77.0.2", 8000),
                                cf_policy=lambda: policy["p"], cf_activity=act)
    scope, sent = _call(mw, {"cf-connecting-ip": "198.51.100.7"})
    assert scope is None and sent[0]["status"] == 403 and b"not configured" in sent[1]["body"]
    scope, sent = _call(mw, {"cf-connecting-ip": "198.51.100.7"}, scope_type="websocket")
    assert scope is None and sent == [{"type": "websocket.close", "code": 1008}]
    policy["p"] = CloudflarePolicy(access_required=True, verifier=AccessVerifier(TEAM, AUD, transport=keys.transport()))
    scope, sent = _call(mw, {"cf-connecting-ip": "198.51.100.7", "cf-access-jwt-assertion": keys.token(aud=["c" * 64])})
    assert scope is None and sent[0]["status"] == 403
    scope, _ = _call(mw, {"cf-connecting-ip": "198.51.100.7", "cf-access-jwt-assertion": keys.token(),
                          "x-forwarded-for": "10.9.9.9", "tailscale-user-login": "spoof@x"})
    assert scope["client"] == ("198.51.100.7", 0) and scope["scheme"] == "https"
    assert scope["state"]["proxy"] == {"via": "cloudflare", "access_email": "rina@example.com", "cf_ray": None,
                                       "tailscale_login": None}
    assert all(k not in dict(scope["headers"]) for k in (b"cf-access-jwt-assertion", b"x-forwarded-for"))
    assert act.last_ip == "198.51.100.7" and act.last_login == "rina@example.com"
    # Access explicitly not required: requests pass without a token (NEXUS login still applies)
    policy["p"] = CloudflarePolicy(access_required=False, verifier=None)
    scope, _ = _call(mw, {"cf-connecting-ip": "198.51.100.8"})
    assert scope["client"] == ("198.51.100.8", 0)
    # the same headers on the main listener are discarded and change nothing
    scope, _ = _call(mw, {"cf-connecting-ip": "198.51.100.9", "cf-access-jwt-assertion": keys.token()},
                     server=("127.0.0.1", 8000))
    assert scope["client"] == ("127.0.0.1", 5555) and "proxy" not in (scope.get("state") or {})
    assert all(not k.startswith(b"cf-") for k, _ in scope["headers"])
    # and on the tailscale proxy listener cf headers are not trusted either
    scope, _ = _call(mw, {"cf-connecting-ip": "198.51.100.9", "x-forwarded-for": "100.92.179.60"},
                     server=("127.77.0.1", 8000))
    assert scope["client"] == ("100.92.179.60", 0)


def test_end_to_end_cloudflare_origin_listener(settings):
    import uvicorn
    from app import create_app, open_sockets
    keys = AccessKeys()
    settings.extra["proxy"] = {"unix_socket": "off", "cloudflare_listen": "127.77.0.2:18690"}
    app = create_app(settings)
    socks = open_sockets("127.0.0.1", 0, None, None, app.state.proxy_cloudflare)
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
        cf = "http://127.77.0.2:18690"
        r = httpx.post(f"{cf}/api/auth/login", json=creds, headers={"cf-connecting-ip": "198.51.100.7"})
        assert r.status_code == 403 and "Access" in r.json()["detail"]          # fail closed until configured
        app.state.cf_policy = CloudflarePolicy(verifier=AccessVerifier(TEAM, AUD, transport=keys.transport()))
        hdr = {"cf-connecting-ip": "198.51.100.7", "cf-access-jwt-assertion": keys.token()}
        r = httpx.post(f"{cf}/api/auth/login", json=creds, headers=hdr)
        assert r.status_code == 200 and "secure" in r.headers["set-cookie"].lower()
        cookie = r.headers["set-cookie"].split(";")[0]
        assert app.state.auth.login_history()[0]["client_ip"] == "198.51.100.7"
        live = httpx.get(f"{cf}/api/cameras/1/live", headers={**hdr, "cookie": cookie})
        assert live.status_code == 403 and "Cloudflare Tunnel" in live.json()["detail"]
        assert httpx.get(f"{cf}/api/cameras", headers={**hdr, "cookie": cookie}).status_code == 200
        r = httpx.post(f"http://127.0.0.1:{port}/api/auth/login", json=creds,
                       headers={"cf-connecting-ip": "203.0.113.66", "cf-access-jwt-assertion": keys.token()})
        assert r.status_code == 200 and app.state.auth.login_history()[0]["client_ip"] == "127.0.0.1"
    finally:
        server.should_exit = True
        t.join(10)


# ===================================================================== cloudflared supervisor
FAKE_CLOUDFLARED = """#!/bin/bash
D="{dir}"
printf '%s\\n' "$@" > "$D/argv.$$"
[ -n "$TUNNEL_TOKEN" ] && echo present > "$D/env.$$"
env | cut -d= -f1 | sort > "$D/envnames.$$"
echo '{{"level":"info","message":"Starting tunnel","tunnelID":"11111111-2222-3333-4444-555555555555"}}' >&2
if [ -e "$D/crash" ]; then
  echo '{{"level":"error","message":"Register tunnel error","error":"Unauthorized: Invalid tunnel secret"}}' >&2
  exit 1
fi
echo '{{"level":"info","message":"Updated to new configuration","config":"{{\\"ingress\\":[{{\\"hostname\\":\\"nexus.example.com\\",\\"service\\":\\"http://127.77.0.2:8000\\"}},{{\\"service\\":\\"http_status:404\\"}}]}}"}}' >&2
exec sleep 60
"""


def test_supervisor_runs_restarts_and_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(cloudflare_tunnel, "BACKOFF_MIN", 0.2)
    script = tmp_path / "cloudflared"
    script.write_text(FAKE_CLOUDFLARED.format(dir=tmp_path))
    script.chmod(0o700)
    token = _token()
    state = {"enabled": True, "token": token}
    sup = CloudflaredSupervisor(lambda: state["token"], lambda: state["enabled"], binary=str(script),
                                origin="http://127.77.0.2:8000")

    async def wait(cond, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            await asyncio.sleep(0.05)
        return False

    async def scenario():
        await sup.start()
        assert await wait(lambda: sup.running and sup.ingress)
        st = sup.status()
        assert st["ingress"][0]["service"] == "http://127.77.0.2:8000" and st["log"][0]["message"] == "Starting tunnel"
        pid = sup.proc.pid
        argv = (tmp_path / f"argv.{pid}").read_text()
        assert token not in argv and "--management-diagnostics=false" in argv and "127.0.0.1:20241" in argv
        assert (tmp_path / f"env.{pid}").read_text().strip() == "present"
        assert set((tmp_path / f"envnames.{pid}").read_text().split()) <= {"HOME", "PATH", "TUNNEL_TOKEN", "PWD",
                                                                          "SHLVL", "_", "OLDPWD"}
        assert token not in json.dumps(st)
        # crash loop: restarted with backoff, error surfaced
        (tmp_path / "crash").touch()
        sup.proc.kill()
        assert await wait(lambda: sup.restarts >= 2)
        assert "Unauthorized" in (sup.last_error or "")
        (tmp_path / "crash").unlink()
        assert await wait(lambda: sup.running and sup.ingress, 15)
        # disabling stops the connector without counting a restart
        restarts = sup.restarts
        state["enabled"] = False
        sup.reconcile()
        assert await wait(lambda: not sup.running)
        await asyncio.sleep(0.5)
        assert not sup.running and sup.restarts == restarts
        state["enabled"] = True
        sup.reconcile()
        assert await wait(lambda: sup.running)
        last = sup.proc
        await sup.stop()
        assert last.returncode is not None and not sup.running
    asyncio.run(scenario())


@pytest.mark.skipif(os.environ.get("NEXUS_NETWORK_TESTS") != "1" or not any(
    (Path(p) / "cloudflared").exists() for p in os.environ.get("PATH", "").split(":")),
    reason="contacts the Cloudflare edge: set NEXUS_NETWORK_TESTS=1 (needs cloudflared)")
def test_real_cloudflared_with_invalid_token_is_never_connected(tmp_path):
    """Real binary, syntactically valid but unknown tunnel token: the supervisor runs it, the token is not in
    argv, and the adapter reports readyConnections = 0 (never CONNECTED)."""
    from nexus_remote.cloudflare_manager import CloudflareAdapter
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    mport = s.getsockname()[1]
    s.close()
    token = _token()
    sup = CloudflaredSupervisor(lambda: token, lambda: True, metrics=f"127.0.0.1:{mport}",
                                origin="http://127.77.0.2:8000")

    async def scenario():
        await sup.start()
        try:
            for _ in range(200):
                if sup.running:
                    break
                await asyncio.sleep(0.05)
            cmdline = Path(f"/proc/{sup.proc.pid}/cmdline").read_bytes()
            assert token.encode() not in cmdline
            await asyncio.sleep(6)
            ad = CloudflareAdapter(None, {"managed": True}, {"cloudflared": sup, "cloudflare_listen": ("127.77.0.2", 8000)})
            return await ad.status(8000, "127.0.0.1")
        finally:
            await sup.stop()
    st = asyncio.run(scenario())
    tests = {t.name: t for t in st.tests}
    assert tests["process"].status == PASS
    assert tests["edge_connections"].status == FAIL and "readyConnections = 0" in tests["edge_connections"].actual
    assert st.state != CONNECTED


def test_cloudflare_api_token_and_connector(admin_client):
    client, app = admin_client
    assert client.put("/api/remote/cloudflare/token", json={"token": "x" * 50}).status_code == 400
    tok = _token()
    r = client.put("/api/remote/cloudflare/token", json={"token": tok})
    assert r.status_code == 200 and r.json()["tunnel_id"] == "11111111-2222-3333-4444-555555555555"
    c = client.get("/api/remote/cloudflare/connector").json()
    assert c["token_stored"] and c["token"]["tunnel_id"] and c["policy"]["access_required"] is True
    assert tok not in json.dumps(c) and tok not in json.dumps(client.get("/api/security/audit").json())
    assert client.post("/api/remote/cloudflare/restart").status_code == 409            # not managed
    r = client.patch("/api/remote/cloudflare", json={"config": {"access_team_domain": "https://Nexus-Team.cloudflareaccess.com/",
                                                                "access_aud": AUD.upper(), "access_required": True}})
    assert r.status_code == 200 and r.json()["config"]["access_team_domain"] == TEAM
    assert app.state.cf_policy.verifier is not None and app.state.cf_policy.verifier.aud == AUD
    for bad in ({"access_team_domain": "evil.example.com"}, {"access_aud": "zz"}, {"managed": "yes"}):
        assert client.patch("/api/remote/cloudflare", json={"config": bad}).status_code == 400
    assert client.delete("/api/remote/cloudflare/token").json()["removed"] is True


# ===================================================================== listeners / devices / costs
def test_proxy_listener_options(settings):
    from app import ConfigError, proxy_options
    settings.extra["proxy"] = {"cloudflare_listen": "127.77.0.2:8000", "vpn_listen": ["10.77.0.1:8000"]}
    o = proxy_options(settings)
    assert o["cloudflare"] == ("127.77.0.2", 8000) and o["vpn"] == [("10.77.0.1", 8000)]
    for bad in ({"cloudflare_listen": "127.0.0.1:8000"}, {"cloudflare_listen": "0.0.0.0:8000"},
                {"tcp_listen": "127.77.0.1:8000", "cloudflare_listen": "127.77.0.1:8000"},
                {"vpn_listen": ["0.0.0.0:8000"]}, {"vpn_listen": ["8.8.8.8:8000"]}, {"vpn_listen": ["127.0.0.5:80"]},
                {"vpn_listen": "10.77.0.1:8000"}):
        settings.extra["proxy"] = bad
        with pytest.raises(ConfigError):
            proxy_options(settings)


def test_vpn_listener_freebind_and_lan_refusal(monkeypatch):
    import subprocess
    from app import _refuse_non_vpn_address, open_sockets
    socks = open_sockets("127.0.0.1", 0, None, vpn=[("10.77.255.254", 0)])   # address not on any interface yet
    try:
        assert socks[1].getsockname()[0] == "10.77.255.254"
    finally:
        for s in socks:
            s.close()

    class R:
        stdout = LAN
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: R())
    with pytest.raises(SystemExit, match="enp2s0"):
        _refuse_non_vpn_address("192.168.1.38")
    _refuse_non_vpn_address("10.77.0.1")


def test_device_sync_for_zerotier_and_wireguard(tmp_path):
    class Devs(StaticAdapter):
        async def status(self, port, host):
            st = AdapterStatus(self.method, CONNECTED, addresses=["10.0.0.1"])
            if self.method == "zerotier":
                st.details["devices"] = [{"node_id": "1111111111", "name": "A24", "os": None, "ip": "10.147.17.9",
                                          "online": True, "authorized": False}]
            if self.method == "wireguard":
                st.details.update(handshake_readable=True, peers=[
                    {"public_key": "PUBKEY_A", "allowed_ips": ["10.77.0.2/32"], "handshake_age_s": 30},
                    {"public_key": "PUBKEY_X", "allowed_ips": ["10.77.0.7/32"], "handshake_age_s": None}])
            return st
    adapters = {m: Devs(m, [CONNECTED]) for m in ("tailscale", "zerotier", "wireguard", "cloudflare", "https")}
    rm = _manager(tmp_path, adapters)
    now = time.time()
    rm.db.execute("INSERT INTO wireguard_peers (name, public_key, address, key_origin, enabled, created_at, updated_at) "
                  "VALUES ('A24', 'PUBKEY_A', '10.77.0.2', 'device', 1, ?, ?)", (now, now))
    asyncio.run(rm.check_all())
    zt = rm.devices("zerotier")
    assert zt[0]["name"] == "A24" and zt[0]["authorized"] == 0 and zt[0]["is_online"] == 1
    wg = {d["node_id"]: d for d in rm.devices("wireguard")}
    assert wg["PUBKEY_A"]["name"] == "A24" and wg["PUBKEY_A"]["is_online"] == 1 and wg["PUBKEY_A"]["authorized"] == 1
    assert wg["PUBKEY_X"]["name"] == "(not managed by NEXUS)" and wg["PUBKEY_X"]["is_online"] == 0


def test_cost_center(admin_client):
    client, _ = admin_client
    r = client.put("/api/remote/costs/cloudflare", json={"plan": "Free", "monthly_cost": 0, "currency": "USD",
                                                         "free_tier": True, "terms_checked_at": "2026-12-14",
                                                         "usage_type": "personal"})
    assert r.status_code == 200
    assert client.put("/api/remote/costs/cloudflare", json={"currency": "usd"}).status_code == 422
    assert client.put("/api/remote/costs/nope", json={}).status_code == 404
    c = client.get("/api/remote/costs").json()
    cf = next(m for m in c["methods"] if m["method"] == "cloudflare")
    assert cf["needs_domain"] is True and cf["entered"]["plan"] == "Free" and "never buys" in c["note"]
    wg = next(m for m in c["methods"] if m["method"] == "wireguard")
    assert wg["needs_public_ip"] is True and wg["third_party"].startswith("none")


def test_viewer_sees_no_remote_secrets_or_member_lists(settings):
    app = _app(settings)
    with TestClient(app) as client:
        rm = app.state.remote_manager
        rm.latest["zerotier"] = AdapterStatus("zerotier", CONNECTED, details={
            "central": {"members": [{"node_id": "1111111111"}]}, "devices": [{"node_id": "1111111111"}],
            "node_id": "abcdef0123"})
        rm.latest["cloudflare"] = AdapterStatus("cloudflare", CONNECTED, details={
            "log": [{"message": "x"}], "ingress": [{"service": "http://127.77.0.2:8000"}], "connector": {"pid": 1}})
        login(client, app, "viewer", "viewer")
        zt = client.get("/api/remote/zerotier").json()["live"]["details"]
        cf = client.get("/api/remote/cloudflare").json()["live"]["details"]
        assert "central" not in zt and "devices" not in zt and zt["node_id"] == "abcdef0123"
        assert not {"log", "ingress", "connector"} & set(cf)
