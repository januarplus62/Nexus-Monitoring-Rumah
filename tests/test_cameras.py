import asyncio
import base64
import hashlib
import os
import re
import stat
import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login

from cameras import camera_manager as cmm
from cameras import onvif_manager as om
from cameras import rtsp_manager
from cameras.camera_manager import CameraError, CameraManager, CameraNotFound
from cameras.rtsp_manager import (RtspCheck, build_url, check_rtsp, digest_authorization, parse_sdp,
                                  parse_www_authenticate)
from cameras.stream_manager import StreamLimitError, StreamManager, extract_frames, snapshot
from database.database import Database
from security.encryption import Cipher, DecryptionError
from security.secrets import SecretError, SecretStore, load_or_create_master_key

USER, PASSWORD, REALM, NONCE = "admin", "S3cret:@/pass", "RTSP SERVER", "a8630d7e64ed677d310d2a1ac4504292"
SDP = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H265/90000\r\nm=audio 0 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"


# ======================================================== encryption & secrets

def test_aes_gcm_roundtrip_purpose_and_tamper():
    c = Cipher(os.urandom(32))
    blob = c.encrypt("pässword", "camera-password")
    assert b"p\xc3\xa4ssword" not in blob and blob[0] == 1
    assert c.decrypt_str(blob, "camera-password") == "pässword"
    assert c.encrypt("x", "p") != c.encrypt("x", "p")            # random nonce
    with pytest.raises(DecryptionError):
        c.decrypt(blob, "other-purpose")
    with pytest.raises(DecryptionError):
        c.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), "camera-password")
    with pytest.raises(DecryptionError):
        Cipher(os.urandom(32)).decrypt(blob, "camera-password")
    with pytest.raises(ValueError):
        Cipher(b"short")


def test_master_key_file(tmp_path, monkeypatch):
    monkeypatch.delenv("NEXUS_MASTER_KEY", raising=False)
    k1 = load_or_create_master_key(tmp_path)
    path = tmp_path / "secrets" / "master.key"
    assert len(k1) == 32 and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "secrets").stat().st_mode) == 0o700
    assert load_or_create_master_key(tmp_path) == k1             # stable
    os.chmod(path, 0o644)
    with pytest.raises(SecretError, match="too open"):
        load_or_create_master_key(tmp_path)


def test_master_key_env(tmp_path, monkeypatch):
    key = os.urandom(32)
    monkeypatch.setenv("NEXUS_MASTER_KEY", base64.b64encode(key).decode())
    assert load_or_create_master_key(tmp_path) == key
    assert not (tmp_path / "secrets" / "master.key").exists()
    monkeypatch.setenv("NEXUS_MASTER_KEY", "not base64!!")
    with pytest.raises(SecretError):
        load_or_create_master_key(tmp_path)


def test_secret_store(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    s = SecretStore(db, Cipher(os.urandom(32)))
    s.set("zerotier.api_token", "tok-123")
    assert s.get("zerotier.api_token") == "tok-123" and s.names() == ["zerotier.api_token"]
    raw = db.query_one("SELECT value_enc FROM secrets")["value_enc"]
    assert b"tok-123" not in raw
    assert s.delete("zerotier.api_token") and s.get("zerotier.api_token") is None


# ======================================================== RTSP

def test_digest_rfc2617_vector():
    params = {"realm": "testrealm@host.com", "nonce": "dcd98b7102dd2f0e8b11d0f600bfb0c093", "qop": "auth,auth-int",
              "opaque": "5ccc069c403ebaf9f0171e9517f40e41"}
    h = digest_authorization("GET", "/dir/index.html", "Mufasa", "Circle Of Life", params, cnonce="0a4f113b")
    assert 'response="6629fae49393a05397450978507c4ef1"' in h and "nc=00000001" in h


def test_parse_challenge_and_sdp():
    scheme, p = parse_www_authenticate('Basic realm="x", Digest realm="RTSP SERVER", nonce="abc", stale="FALSE"')
    assert scheme == "digest" and p["realm"] == "RTSP SERVER" and p["nonce"] == "abc"
    assert parse_sdp(SDP) == {"video_codec": "H265", "audio_codec": "PCMA"}
    assert build_url("192.168.1.10", 554, "/1/2", "admin", "a:b@c") == "rtsp://admin:a%3Ab%40c@192.168.1.10:554/1/2"
    assert build_url("192.168.1.10", 554, None) == "rtsp://192.168.1.10:554/"


class FakeRtspServer:
    """Real TCP RTSP server that enforces Digest auth and knows one stream path."""

    def __init__(self, path="stream1"):
        self.path = path
        self.port = None
        self.server = None

    async def handle(self, reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                method, uri, _ = head.split("\r\n")[0].split(" ")
                cseq = re.search(r"CSeq: (\d+)", head).group(1)
                if method == "OPTIONS":
                    resp = f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: FakeCam\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n"
                else:
                    auth = re.search(r"Authorization: Digest (.*)", head)
                    ok = False
                    if auth:
                        f = dict(re.findall(r'(\w+)="?([^",]*)"?', auth.group(1)))
                        ha1 = hashlib.md5(f"{USER}:{REALM}:{PASSWORD}".encode()).hexdigest()
                        ha2 = hashlib.md5(f"DESCRIBE:{f['uri']}".encode()).hexdigest()
                        ok = f.get("username") == USER and f["response"] == hashlib.md5(
                            f"{ha1}:{NONCE}:{ha2}".encode()).hexdigest()
                    if not ok:
                        resp = (f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm="{REALM}",'
                                f' nonce="{NONCE}", stale="FALSE"\r\n\r\n')
                    elif not uri.endswith("/" + self.path):
                        resp = f"RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n"
                    else:
                        resp = (f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\n"
                                f"Content-Length: {len(SDP)}\r\n\r\n{SDP}")
                writer.write(resp.encode())
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a):
        self.server.close()
        await self.server.wait_closed()


def test_check_rtsp_against_fake_server():
    async def run():
        async with FakeRtspServer() as srv:
            anon = await check_rtsp("127.0.0.1", srv.port, "stream1")
            good = await check_rtsp("127.0.0.1", srv.port, "stream1", USER, PASSWORD)
            bad = await check_rtsp("127.0.0.1", srv.port, "stream1", USER, "wrong")
            missing = await check_rtsp("127.0.0.1", srv.port, "nope", USER, PASSWORD)
            port = srv.port
        refused = await check_rtsp("127.0.0.1", port)
        return anon, good, bad, missing, refused

    anon, good, bad, missing, refused = asyncio.run(run())
    assert anon.options_ok and anon.auth_required and anon.auth_ok is None and anon.server == "FakeCam"
    assert good.auth_ok is True and good.describe_status == 200 and good.video_codec == "H265"
    assert bad.auth_ok is False and "authentication failed" in bad.error
    assert missing.describe_status == 404 and "not found" in missing.error
    assert not refused.reachable and "refused" in refused.error
    for r in (good, bad, missing):
        assert PASSWORD not in str(r.as_dict())


# ======================================================== ONVIF

PROBE_MATCH = b"""<?xml version="1.0"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
<e:Body><d:ProbeMatches><d:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:1234</wsa:Address></wsa:EndpointReference>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz onvif://www.onvif.org/hardware/TC-C320N%20SPEC%3AI3%2FE%2FY%2F2.8mm onvif://www.onvif.org/name/Tiandy</d:Scopes>
<d:XAddrs>http://192.168.1.10:80/onvif/device_service </d:XAddrs></d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>"""


def test_parse_probe_match_and_scopes():
    m = om.parse_probe_match(PROBE_MATCH)
    assert m["xaddrs"] == ["http://192.168.1.10:80/onvif/device_service"]
    assert m["hardware"] == "TC-C320N SPEC:I3/E/Y/2.8mm" and m["name"] == "Tiandy" and m["ptz"] is True
    assert m["endpoint"] == "urn:uuid:1234"
    assert om.parse_probe_match(b"<x/>") is None


def test_parse_xml_rejects_dtd():
    with pytest.raises(om.OnvifError):
        om.parse_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


def _verify_wsse(body: str) -> bool:
    user = re.search(r"<Username>(.*?)</Username>", body)
    pw = re.search(r"#PasswordDigest\">(.*?)</Password>", body)
    nonce = re.search(r"#Base64Binary\">(.*?)</Nonce>", body)
    created = re.search(r"utility-1.0.xsd\">(.*?)</Created>", body)
    if not all((user, pw, nonce, created)) or user.group(1) != USER:
        return False
    expect = base64.b64encode(hashlib.sha1(base64.b64decode(nonce.group(1)) + created.group(1).encode()
                                           + PASSWORD.encode()).digest()).decode()
    return expect == pw.group(1)


def _soap(inner: str) -> str:
    return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
            f'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>{inner}</s:Body></s:Envelope>')


class FakeOnvifServer:
    def __init__(self):
        self.port = None

    def respond(self, body: str) -> tuple[int, str]:
        if "GetSystemDateAndTime" in body:
            t = time.gmtime(time.time() - 283)  # camera clock 283 s behind, like the real Tiandy units
            return 200, _soap(
                "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:UTCDateTime>"
                f"<tt:Time><tt:Hour>{t.tm_hour}</tt:Hour><tt:Minute>{t.tm_min}</tt:Minute><tt:Second>{t.tm_sec}</tt:Second></tt:Time>"
                f"<tt:Date><tt:Year>{t.tm_year}</tt:Year><tt:Month>{t.tm_mon}</tt:Month><tt:Day>{t.tm_mday}</tt:Day></tt:Date>"
                "</tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>")
        if not _verify_wsse(body):
            return 400, _soap("<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized"
                              "</s:Value></s:Subcode></s:Code></s:Fault>")
        if "GetDeviceInformation" in body:
            return 200, _soap("<tds:GetDeviceInformationResponse><tds:Manufacturer>Tiandy</tds:Manufacturer>"
                              "<tds:Model>TC-C320N</tds:Model><tds:FirmwareVersion>V1.2</tds:FirmwareVersion>"
                              "<tds:SerialNumber>SN1</tds:SerialNumber></tds:GetDeviceInformationResponse>")
        if "GetCapabilities" in body:
            return 200, _soap("<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Media>"
                              "<tt:XAddr>http://10.99.99.99/onvif/media</tt:XAddr></tt:Media></tds:Capabilities>"
                              "</tds:GetCapabilitiesResponse>")
        if "GetProfiles" in body:
            prof = ""
            for tok, w, h in (("p_main", 1920, 1080), ("p_sub", 640, 360)):
                prof += (f'<trt:Profiles token="{tok}"><tt:Name>{tok}</tt:Name><tt:VideoEncoderConfiguration>'
                         f"<tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>{w}</tt:Width>"
                         f"<tt:Height>{h}</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles>")
            return 200, _soap(f"<trt:GetProfilesResponse>{prof}</trt:GetProfilesResponse>")
        if "GetStreamUri" in body:
            tok = re.search(r"<trt:ProfileToken>(.*?)<", body).group(1)
            path = "1/1" if tok == "p_main" else "1/2"
            return 200, _soap(f"<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://10.99.99.99:554/{path}"
                              "</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse>")
        if "GetSnapshotUri" in body:
            return 200, _soap("<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>http://10.99.99.99/snap.jpg"
                              "</tt:Uri></trt:MediaUri></trt:GetSnapshotUriResponse>")
        return 400, _soap("<s:Fault/>")

    async def handle(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode()
        length = int(re.search(r"(?i)content-length: (\d+)", head).group(1))
        body = (await reader.readexactly(length)).decode()
        code, text = self.respond(body)
        data = text.encode()
        writer.write(f"HTTP/1.1 {code} X\r\nContent-Type: application/soap+xml\r\nContent-Length: {len(data)}\r\n"
                     f"Connection: close\r\n\r\n".encode() + data)
        await writer.drain()
        writer.close()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a):
        self.server.close()
        await self.server.wait_closed()


def test_onvif_query_with_wsse_and_clock_offset():
    async def run():
        async with FakeOnvifServer() as srv:
            x = f"http://127.0.0.1:{srv.port}/onvif/device_service"
            live = await om.check_onvif(x)
            res = await om.query_camera(x, USER, PASSWORD)
            with pytest.raises(om.OnvifAuthError):
                await om.query_camera(x, USER, "wrong")
            return live, res

    live, res = asyncio.run(run())
    assert live["ok"] and -290 < live["clock_offset_s"] < -275
    assert res["info"]["manufacturer"] == "Tiandy" and res["info"]["model"] == "TC-C320N"
    assert res["main"]["token"] == "p_main" and res["main"]["stream_uri"].endswith("/1/1")
    assert res["sub"]["token"] == "p_sub" and res["sub"]["width"] == 640
    assert res["snapshot_uri"] == "http://10.99.99.99/snap.jpg"


def test_onvif_rejects_hostname_xaddr():
    with pytest.raises(ValueError):
        om.OnvifClient("http://evil.example.com/onvif/device_service")


# ======================================================== FFmpeg stream pipeline (real ffmpeg, synthetic source)

LAVFI = ["-f", "lavfi", "-i", "testsrc=size=320x240:rate=10"]


def test_extract_frames():
    buf = bytearray(b"junk\xff\xd8AAA\xff\xd9\xff\xd8BB\xff\xd9\xff\xd8partial")
    assert extract_frames(buf) == [b"\xff\xd8AAA\xff\xd9", b"\xff\xd8BB\xff\xd9"]
    assert bytes(buf) == b"\xff\xd8partial"


def test_snapshot_real_ffmpeg():
    jpeg = asyncio.run(snapshot(LAVFI, width=160))
    assert jpeg.startswith(b"\xff\xd8") and jpeg.endswith(b"\xff\xd9")


def test_snapshot_error_is_redacted():
    with pytest.raises(Exception) as exc:
        asyncio.run(snapshot(["-rtsp_transport", "tcp", "-timeout", "1000000", "-i",
                              "rtsp://admin:topsecret@127.0.0.1:1/x"], timeout=8))
    assert "topsecret" not in str(exc.value)


def test_live_stream_sharing_limits_and_reaping():
    async def run():
        sm = StreamManager(max_streams=1, max_viewers=2, idle_timeout=0.2, fps=5, width=160)
        await sm.start(None)
        v1 = await sm.frames(1, "sub", LAVFI)
        v2 = await sm.frames(1, "sub", LAVFI)          # same stream shared
        with pytest.raises(StreamLimitError):
            await sm.frames(1, "sub", LAVFI)            # viewer limit
        with pytest.raises(StreamLimitError):
            await sm.frames(2, "sub", LAVFI)            # stream limit
        f1 = await v1.__anext__()
        f2 = await v2.__anext__()
        sessions = sm.sessions()
        await v1.aclose()
        await v2.aclose()
        await asyncio.sleep(0.3)
        await sm.reap()
        after = sm.sessions()
        await sm.stop()
        return f1, f2, sessions, after

    f1, f2, sessions, after = asyncio.run(run())
    assert f1.startswith(b"\xff\xd8") and f2.startswith(b"\xff\xd8")
    assert sessions == [{"camera_id": 1, "quality": "sub", "viewers": 2, "started": sessions[0]["started"],
                         "frames": sessions[0]["frames"], "error": None, "running": True}]
    assert after == []                                  # ffmpeg stopped after the last viewer left


# ======================================================== camera manager

@pytest.fixture
def cm(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    return CameraManager(db, Cipher(os.urandom(32)), offline_after=2)


def test_create_validation_and_secret_handling(cm):
    cam = cm.create({"name": "  CCTV   PRODUKSI 1 ", "ip": "192.168.1.100", "username": "admin",
                     "password": PASSWORD, "sub_stream_path": "/1/2", "main_stream_path": "1/1"})
    assert cam["name"] == "CCTV PRODUKSI 1" and cam["has_credentials"] and cam["sub_stream_path"] == "1/2"
    assert "password" not in cam and "password_enc" not in cam
    raw = cm.db.query_one("SELECT password_enc FROM cameras")["password_enc"]
    assert PASSWORD.encode() not in raw
    assert cm.credentials(cam["id"]) == ("admin", PASSWORD)
    url = cm.stream_url(cam["id"], "sub")
    assert url.startswith("rtsp://admin:") and url.endswith("@192.168.1.100:554/1/2")
    for bad in ({"name": "", "ip": "1.2.3.4"}, {"name": "x", "ip": "999.1.1.1"},
                {"name": "x", "ip": "1.2.3.4", "sub_stream_path": "rtsp://u:p@h/x"},
                {"name": "x", "ip": "1.2.3.4", "username": "a:b"},
                {"name": "x", "ip": "1.2.3.4", "onvif_xaddr": "http://evil.com/onvif"},
                {"name": "dup", "ip": "192.168.1.100"}):
        with pytest.raises(CameraError):
            cm.create(bad)
    cam = cm.update(cam["id"], {"clear_credentials": True})
    assert not cam["has_credentials"] and cm.credentials(cam["id"]) == (None, None)


def test_import_from_devices(cm):
    now = time.time()
    cat = {r["name"]: r["id"] for r in cm.db.query("SELECT id, name FROM device_categories")}
    for i, (ip, c) in enumerate((("192.168.1.10", "CCTV"), ("192.168.1.11", "IP Camera"), ("192.168.1.50", "Laptop"))):
        cm.db.execute("INSERT INTO devices(mac, ip, category_id, custom_name, first_seen, updated_at) VALUES (?,?,?,?,?,?)",
                      (f"aa:00:00:00:00:{i:02x}", ip, cat[c], "GUDANG" if i == 0 else None, now, now))
    found = {"192.168.1.10": {"xaddrs": ["http://192.168.1.10:80/onvif/device_service"],
                              "hardware": "TC-C320N", "ptz": True, "types": []}}
    created = cm.import_from_devices(found)
    assert sorted(c["ip"] for c in created) == ["192.168.1.10", "192.168.1.11"]
    first = next(c for c in created if c["ip"] == "192.168.1.10")
    assert first["name"] == "GUDANG" and first["model"] == "TC-C320N" and first["ptz"] and first["onvif_xaddr"]
    assert cm.import_from_devices(found) == []                # idempotent


def test_status_transitions_and_events(cm, monkeypatch):
    cam = cm.create({"name": "C1", "ip": "192.168.1.10"})
    plan = iter([
        (RtspCheck(reachable=True, options_ok=True, auth_required=True, describe_status=401, response_ms=5.0), True),
        (RtspCheck(error="RTSP port 554 timed out"), False),
        (RtspCheck(error="RTSP port 554 timed out"), False),
        (RtspCheck(error="RTSP port 554 refused the connection"), True),
        (RtspCheck(reachable=True, options_ok=True, auth_required=True, describe_status=401, response_ms=5.0), True),
    ])
    state = {}

    async def fake_rtsp(*a, **k):
        r, state["ping"] = next(plan)
        return r

    class P:
        def __init__(self, alive):
            self.alive, self.rtt_ms = alive, 1.0 if alive else None

    async def fake_ping(ip):
        return P(state["ping"])

    monkeypatch.setattr(cmm.rtsp_manager, "check_rtsp", fake_rtsp)
    monkeypatch.setattr(cmm, "ping", fake_ping)
    statuses, topics = [], []
    for _ in range(5):
        r = asyncio.run(cm.check(cam["id"]))
        statuses.append(r["status"])
        topics += [t for t, _ in r["events"]]
    # unknown -> online, one miss keeps online, second miss offline, ping-only -> degraded, back online
    assert statuses == ["online", "online", "offline", "degraded", "online"]
    assert topics == ["camera.online", "camera.offline", "camera.degraded", "camera.online"]
    hist = cm.history(cam["id"])
    assert len(hist) == 5 and hist[0]["status"] == "online"
    assert cm.get(cam["id"])["last_error"] is None


def test_stream_url_requires_path_and_credentials(cm):
    cam = cm.create({"name": "C", "ip": "192.168.1.20"})
    with pytest.raises(CameraError, match="substream path"):
        cm.stream_url(cam["id"], "sub")
    cm.update(cam["id"], {"sub_stream_path": "1/2"})
    cm.db.execute("UPDATE cameras SET auth_required = 1 WHERE id = ?", (cam["id"],))
    with pytest.raises(CameraError, match="credentials"):
        cm.stream_url(cam["id"], "sub")


# ======================================================== API

def test_camera_api(settings, monkeypatch):
    from api import cameras_api
    from app import create_app
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check
    with TestClient(app) as client:
        login(client, app)
        r = client.post("/api/cameras", json={"name": "CCTV PRODUKSI 1", "ip": "192.168.1.100", "username": "admin",
                                              "password": PASSWORD, "sub_stream_path": "1/2"})
        assert r.status_code == 201
        cam = r.json()
        assert cam["has_credentials"] and PASSWORD not in r.text
        assert client.post("/api/cameras", json={"name": "x", "ip": "bad"}).status_code == 400
        assert client.get("/api/cameras/999").status_code == 404
        assert PASSWORD not in client.get("/api/cameras").text
        nopath = client.post("/api/cameras", json={"name": "No path", "ip": "192.168.1.101"}).json()
        r = client.get(f"/api/cameras/{nopath['id']}/live")
        assert r.status_code == 400 and "substream path" in r.json()["detail"]

        # a stream whose source fails must return an error, not an empty 200 (synthetic failing source)
        monkeypatch.setattr(cameras_api, "rtsp_input", lambda url: ["-f", "lavfi", "-i", "nosuchfilter"])
        r = client.get(f"/api/cameras/{cam['id']}/live")
        assert r.status_code == 502 and PASSWORD not in r.text
        app.state.stream_manager._streams.clear()

        # live view through the real FFmpeg pipeline with a synthetic source
        monkeypatch.setattr(cameras_api, "rtsp_input", lambda url: LAVFI)
        from cameras import snapshot_source
        monkeypatch.setattr(snapshot_source, "rtsp_input", lambda url: LAVFI)
        with client.stream("GET", f"/api/cameras/{cam['id']}/live") as resp:
            assert resp.status_code == 200 and resp.headers["x-stream-quality"] == "sub"
            assert "multipart/x-mixed-replace" in resp.headers["content-type"]
            data = b""
            for chunk in resp.iter_bytes():
                data += chunk
                if data.count(b"\xff\xd9") >= 2:
                    break
        assert b"--nexusframe\r\nContent-Type: image/jpeg" in data
        snap = client.get(f"/api/cameras/{cam['id']}/snapshot")
        assert snap.status_code == 200 and snap.content.startswith(b"\xff\xd8")

        r = client.patch(f"/api/cameras/{cam['id']}", json={"password": "new-pass", "location": "Gudang"})
        assert r.status_code == 200 and r.json()["location"] == "Gudang"
        audit = app.state.audit.query()
        assert all(PASSWORD not in (a["detail"] or "") and "new-pass" not in (a["detail"] or "") for a in audit)
        assert {"camera.create", "camera.update", "camera.live_view", "camera.snapshot"} <= {a["action"] for a in audit}
        assert client.delete(f"/api/cameras/{cam['id']}").json() == {"deleted": cam["id"]}


def test_remote_clients_are_forced_to_substream():
    from api.cameras_api import is_local_client
    assert asyncio.run(is_local_client("127.0.0.1"))
    assert not asyncio.run(is_local_client("10.20.30.99"))    # Tailscale peer: remote
    assert not asyncio.run(is_local_client(None))


def test_bulk_credentials(cm):
    a = cm.create({"name": "A", "ip": "192.168.1.150"})
    b = cm.create({"name": "B", "ip": "192.168.1.151", "username": "old", "password": "old-pass"})
    c = cm.create({"name": "C", "ip": "192.168.1.152"})
    assert cm.set_credentials("admin", PASSWORD, only_missing=True) == [a["id"], c["id"]]
    assert cm.credentials(b["id"]) == ("old", "old-pass")
    assert cm.credentials(a["id"]) == ("admin", PASSWORD)
    assert cm.set_credentials(" admin ", PASSWORD, ids=[b["id"]]) == [b["id"]]
    assert cm.credentials(b["id"]) == ("admin", PASSWORD)
    raw = b"".join(r["password_enc"] for r in cm.db.query("SELECT password_enc FROM cameras"))
    assert PASSWORD.encode() not in raw
    for bad in (("a:b", PASSWORD), ("", PASSWORD), ("admin", ""), ("admin", "x" * 129)):
        with pytest.raises(CameraError):
            cm.set_credentials(*bad)
    with pytest.raises(CameraNotFound):
        cm.set_credentials("admin", PASSWORD, ids=[9999])


def test_bulk_credentials_api(settings, monkeypatch):
    from api import cameras_api
    from app import create_app
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check
    checked = []

    async def fake_check(cid):           # no real camera in the unit test: record the call, report a login result
        checked.append(cid)
        return {"status": "online", "rtsp": {"auth_ok": True}, "error": None, "events": []}
    app.state.camera_manager.check = fake_check
    discovered = []

    async def fake_discover(own, timeout=4.0):  # no multicast in unit tests: cameras without xaddr trigger one discovery
        discovered.append(own)
        return {}
    monkeypatch.setattr(cameras_api.onvif_manager, "discover", fake_discover)
    with TestClient(app) as client:
        login(client, app)
        ids = [client.post("/api/cameras", json={"name": f"C{i}", "ip": f"192.168.1.{160 + i}"}).json()["id"]
               for i in range(3)]
        r = client.post("/api/cameras/credentials", json={"username": "admin", "password": PASSWORD, "ids": ids[:2]})
        assert r.status_code == 200 and PASSWORD not in r.text
        body = r.json()
        assert body["updated"] == 2 and body["auth_ok"] == 2 and sorted(checked) == ids[:2]
        assert [x["onvif"] for x in body["results"]] == [None, None]       # no ONVIF address -> not queried
        assert len(discovered) == 1                                         # missing xaddr -> one WS-Discovery
        assert client.get(f"/api/cameras/{ids[0]}").json()["has_credentials"]
        assert not client.get(f"/api/cameras/{ids[2]}").json()["has_credentials"]
        assert client.post("/api/cameras/credentials", json={"username": "a:b", "password": "x"}).status_code == 400
        assert client.post("/api/cameras/credentials", json={"username": "a", "password": "x", "ids": [999]}).status_code == 404
        audit = [a for a in app.state.audit.query() if a["action"] == "camera.credentials"]
        assert audit and all(PASSWORD not in (a["detail"] or "") for a in audit)


def test_stopping_a_stream_is_not_reported_as_an_error(caplog):
    """Regression: ffmpeg exits 255 after a SIGTERM; a viewer closing the live window is not a camera error."""
    async def run():
        sm = StreamManager(max_streams=1, max_viewers=1, idle_timeout=0.1, fps=5, width=160)
        await sm.start(None)
        v = await sm.frames(1, "sub", LAVFI)
        await v.__anext__()
        await v.aclose()
        await asyncio.sleep(0.2)
        await sm.reap()
        await asyncio.sleep(0.2)
        await sm.stop()
    with caplog.at_level("INFO", logger="nexus.stream"):
        asyncio.run(run())
    assert not [r for r in caplog.records if r.levelname == "WARNING" and "ended" in r.getMessage()]
    assert any("stopped after" in r.getMessage() for r in caplog.records)


def _dvr_profiles(channels=3):
    """Like the real Tiandy DVR: one main profile per channel, then one sub profile per channel."""
    out = [{"token": f"main{c}", "source": f"vs{c}", "width": 1920, "height": 1080} for c in range(1, channels + 1)]
    out += [{"token": f"sub{c}", "source": f"vs{c}", "width": 704 if c < channels else 352, "height": 576}
            for c in range(1, channels + 1)]
    return out


def test_parse_profiles_reads_video_source_token():
    xml = _soap('<trt:GetProfilesResponse><trt:Profiles token="protoken_ch0002"><tt:Name>p</tt:Name>'
                '<tt:VideoSourceConfiguration token="v"><tt:SourceToken>vstoken_ch0002</tt:SourceToken>'
                '</tt:VideoSourceConfiguration></trt:Profiles></trt:GetProfilesResponse>')
    assert om.parse_profiles(om.parse_xml(xml))[0]["source"] == "vstoken_ch0002"


def test_select_channel_groups_profiles_by_video_source():
    dvr = _dvr_profiles()
    assert om.video_sources(dvr) == ["vs1", "vs2", "vs3"]
    assert [p["token"] for p in om.select_channel(dvr, 2)] == ["main2", "sub2"]
    # no channel on a recorder = channel 1, never "largest/smallest across all channels" (that mixed ch1 and ch3)
    assert [p["token"] for p in om.select_channel(dvr, None)] == ["main1", "sub1"]
    with pytest.raises(om.OnvifError, match="channel 4 does not exist"):
        om.select_channel(dvr, 4)
    cam = [{"token": "a", "source": "vs1"}, {"token": "b", "source": "vs1"}]
    assert om.select_channel(cam, None) == cam and om.select_channel(cam, 1) == cam
    with pytest.raises(om.OnvifError):
        om.select_channel(cam, 2)
    assert om.select_channel([{"token": "x"}], None) == [{"token": "x"}]       # device without source tokens


def test_dvr_channels_are_separate_cameras(cm):
    a = cm.create({"name": "DVR ch2", "ip": "192.168.1.210", "channel": 2})
    b = cm.create({"name": "DVR ch3", "ip": "192.168.1.210", "channel": 3})
    cm.create({"name": "DVR", "ip": "192.168.1.210"})                          # the recorder itself (no channel)
    assert a["channel"] == 2 and b["channel"] == 3
    with pytest.raises(CameraError, match="already exists"):
        cm.create({"name": "dup", "ip": "192.168.1.210", "channel": 2})
    with pytest.raises(CameraError, match="already exists"):
        cm.create({"name": "dup", "ip": "192.168.1.210"})
    for bad in (300, -1, "x"):
        with pytest.raises(CameraError, match="channel"):
            cm.create({"name": "bad", "ip": "192.168.1.211", "channel": bad})
    cm.update(a["id"], {"main_stream_path": "2/1", "sub_stream_path": "2/2"})
    moved = cm.update(a["id"], {"channel": 5})                                  # other channel: old paths are wrong
    assert moved["channel"] == 5 and moved["main_stream_path"] is None and moved["sub_stream_path"] is None
    assert cm.update(a["id"], {"channel": 0})["channel"] is None                # 0 clears


def test_onvif_query_uses_the_camera_channel(cm, monkeypatch):
    calls = []

    async def fake_query(xaddr, user, pw, timeout=6.0, channel=None):
        calls.append(channel)
        prof = om.select_channel(_dvr_profiles(), channel)
        for p in prof:
            p["stream_uri"] = f"rtsp://192.168.1.210:554/{p['source'][2:]}/{1 if p['token'].startswith('main') else 2}"
        return {"info": {"manufacturer": "Tiandy"}, "profiles": prof, "channels": 3, "main": prof[0], "sub": prof[1],
                "snapshot_uri": None, "clock_offset_s": 0.0}
    monkeypatch.setattr(om, "query_camera", fake_query)
    c = cm.create({"name": "R.PRODUKSI-3", "ip": "192.168.1.210", "channel": 3, "username": "admin",
                   "password": PASSWORD, "onvif_xaddr": "http://192.168.1.210/onvif/device_service"})
    r = asyncio.run(cm.onvif_query(c["id"]))
    assert calls == [3] and r["channels"] == 3
    assert r["camera"]["main_stream_path"] == "3/1" and r["camera"]["sub_stream_path"] == "3/2"
    assert r["camera"]["resolution_sub"] == "352x576"


# ------------------------------------------------------------------ RTSP format detection (no ONVIF)

def _sdp(fp: str, codec: str = "H265") -> str:
    fmtp = (f"sprop-vps={fp}v;sprop-sps={fp}s;sprop-pps={fp}p" if codec in ("H265", "HEVC")
            else f"packetization-mode=1;sprop-parameter-sets={fp}")
    return (f"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=x\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n"
            f"a=rtpmap:96 {codec}/90000\r\na=fmtp:96 {fmtp}\r\n")


class ScriptedRtspServer:
    """Digest-protected RTSP server with a path -> SDP table. default=None: unknown paths get 404 (strict);
    default=<sdp>: unknown paths get that SDP with 200, like recorders that fall back to their default stream."""

    def __init__(self, paths: dict[str, str], default: str | None = None):
        self.paths, self.default, self.describes = paths, default, []

    async def handle(self, reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                method, uri, _ = head.split("\r\n")[0].split(" ")
                cseq = re.search(r"CSeq: (\d+)", head).group(1)
                auth = re.search(r"Authorization: Digest (.*)", head)
                ok = False
                if auth:
                    f = dict(re.findall(r'(\w+)="?([^",]*)"?', auth.group(1)))
                    ha1 = hashlib.md5(f"{USER}:{REALM}:{PASSWORD}".encode()).hexdigest()
                    ha2 = hashlib.md5(f"{method}:{f['uri']}".encode()).hexdigest()
                    ok = f.get("username") == USER and f["response"] == hashlib.md5(
                        f"{ha1}:{NONCE}:{ha2}".encode()).hexdigest()
                if not ok:
                    resp = (f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm="{REALM}",'
                            f' nonce="{NONCE}"\r\n\r\n')
                else:
                    path = re.sub(r"^rtsp://[^/]+/", "", uri)
                    self.describes.append(path)
                    sdp = self.paths.get(path, self.default)
                    resp = (f"RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n" if sdp is None else
                            f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\n"
                            f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
                writer.write(resp.encode())
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a):
        self.server.close()
        await self.server.wait_closed()


def _detect(paths, default=None, channel=None, password=PASSWORD, **kw):
    async def run():
        async with ScriptedRtspServer(paths, default) as srv:
            res = await rtsp_manager.detect_stream_paths("127.0.0.1", srv.port, USER, password, channel, timeout=2, **kw)
            return res, srv.describes
    return asyncio.run(run())


def test_codec_names_are_normalized_including_hevc():
    assert rtsp_manager.normalize_codec("HEVC") == "H265" and rtsp_manager.normalize_codec("h265") == "H265"
    assert rtsp_manager.normalize_codec("H264") == "H264" and rtsp_manager.normalize_codec("JPEG") == "MJPEG"
    assert parse_sdp(_sdp("a", "HEVC"))["video_codec"] == "H265"
    assert rtsp_manager.sdp_fingerprint(_sdp("a")) != rtsp_manager.sdp_fingerprint(_sdp("b"))
    assert rtsp_manager.sdp_fingerprint("v=0\r\nm=video 0 RTP/AVP 26\r\n") is None


def test_detect_on_strict_server_finds_hikvision_paths():
    res, _ = _detect({"Streaming/Channels/101": _sdp("main", "H264"), "Streaming/Channels/102": _sdp("sub", "H264")})
    assert res["found"] and res["format"].startswith("Hikvision") and res["permissive"] is False
    assert (res["main_path"], res["sub_path"]) == ("Streaming/Channels/101", "Streaming/Channels/102")
    assert res["video_codec"] == "H264"


def test_detect_dahua_channel_and_single_stream_camera():
    res, _ = _detect({"cam/realmonitor?channel=3&subtype=0": _sdp("m3"), "cam/realmonitor?channel=3&subtype=1": _sdp("s3")},
                     channel=3)
    assert res["found"] and res["format"].startswith("Dahua") and res["sub_path"].endswith("subtype=1")
    res, _ = _detect({"axis-media/media.amp": _sdp("ax", "H264")})       # no substream: live uses the main stream
    assert res["found"] and res["format"] == "Axis" and res["sub_path"] == res["main_path"] == "axis-media/media.amp"


def test_detect_on_permissive_recorder_uses_sdp_fingerprints():
    """Like the Tiandy DVR here: every path answers 200; unknown paths deliver the default stream (= ch1 main)."""
    default = _sdp("d")
    table = {"1/1": default, "1/2": _sdp("s1"), "2/1": _sdp("m2"), "2/2": _sdp("s2"), "13/1": _sdp("m13"), "13/2": _sdp("s13")}
    res, seen = _detect(table, default)
    assert res["found"] and res["permissive"] and (res["main_path"], res["sub_path"]) == ("1/1", "1/2")
    res, _ = _detect(table, default, channel=13)
    assert res["format"].startswith("Tiandy") and (res["main_path"], res["sub_path"]) == ("13/1", "13/2")
    # an empty channel: every format falls back to the default stream -> nothing is accepted (no false positive)
    res, seen = _detect(table, default, channel=20)
    assert not res["found"] and "default stream" in res["error"] and res["tried"] == len(seen)


def test_detect_stops_at_the_first_rejected_login():
    res, seen = _detect({"stream1": _sdp("x")}, password="wrong")
    assert not res["found"] and "authentication failed" in res["error"] and res["tried"] == 1


def test_detect_honours_its_time_budget():
    res, _ = _detect({}, None, budget=0.0)
    assert not res["found"] and "stopped after" in res["error"]


def test_detect_unreachable_port():
    async def run():
        srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        srv.close()
        await srv.wait_closed()
        return await rtsp_manager.detect_stream_paths("127.0.0.1", port, USER, PASSWORD, timeout=1)
    res = asyncio.run(run())
    assert not res["found"] and "refused" in res["error"]


def test_camera_detect_stream_stores_paths(cm):
    async def run():
        async with ScriptedRtspServer({"stream1": _sdp("a"), "stream2": _sdp("b")}) as srv:
            c = cm.create({"name": "Tapo", "ip": "127.0.0.1", "rtsp_port": srv.port, "username": USER, "password": PASSWORD})
            r = await cm.detect_stream(c["id"])
            other = cm.create({"name": "none", "ip": "127.0.0.2", "rtsp_port": srv.port})
            with pytest.raises(CameraError):
                await cm.detect_stream(other["id"], budget=2)
            return r
    r = asyncio.run(run())
    assert r["camera"]["main_stream_path"] == "stream1" and r["camera"]["sub_stream_path"] == "stream2"
    assert r["camera"]["video_codec"] == "H265" and r["detection"]["format"].startswith("TP-Link")
    assert cm.stream_url(r["camera"]["id"], "sub").endswith("/stream2")


def test_h265_source_is_transcoded_to_mjpeg_frames(tmp_path):
    """H.265 support end to end: an HEVC stream goes through the same FFmpeg pipeline as live view."""
    import shutil
    import subprocess
    if not shutil.which("ffmpeg"):
        pytest.skip("ffmpeg not installed")
    src = tmp_path / "hevc.mp4"
    enc = subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=640x360:rate=10",
                          "-t", "2", "-c:v", "libx265", "-x265-params", "log-level=error", str(src)], capture_output=True)
    if enc.returncode != 0:
        pytest.skip("ffmpeg without an H.265 encoder")
    probe = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=codec_name",
                            "-of", "csv=p=0", str(src)], capture_output=True, text=True).stdout.strip()
    assert probe == "hevc"
    jpeg = asyncio.run(snapshot(["-i", str(src)], timeout=20, width=320))
    assert jpeg[:2] == b"\xff\xd8"

    async def live():
        sm = StreamManager(max_streams=1, max_viewers=1, idle_timeout=0.1, fps=5, width=320)
        await sm.start(None)
        it = await sm.frames(1, "sub", ["-re", "-i", str(src)])
        frame = await it.__anext__()
        await it.aclose()
        await sm.stop()
        return frame
    assert asyncio.run(live())[:2] == b"\xff\xd8"


# ======================================================== login protection (rejected passwords are not hammered)

class CountingRtspServer:
    """Digest camera that counts login attempts. Options: stale_once (first correct answer gets stale=true),
    lock_after (after N wrong logins every login gets 403, like a locked account)."""

    def __init__(self, password=PASSWORD, stale_once=False, lock_after=None):
        self.password, self.stale_once, self.lock_after = password, stale_once, lock_after
        self.logins = self.wrong = 0
        self.nonce = NONCE
        self.port = self.server = None

    async def handle(self, reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                method, uri, _ = head.split("\r\n")[0].split(" ")
                cseq = re.search(r"CSeq: (\d+)", head).group(1)
                challenge = f'WWW-Authenticate: Digest realm="{REALM}", nonce="{self.nonce}"'
                if method == "OPTIONS":
                    resp = f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n"
                elif not (auth := re.search(r"Authorization: Digest (.*)", head)):
                    resp = f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n{challenge}\r\n\r\n"
                else:
                    self.logins += 1
                    f = dict(re.findall(r'(\w+)="?([^",]*)"?', auth.group(1)))
                    ha1 = hashlib.md5(f"{USER}:{REALM}:{self.password}".encode()).hexdigest()
                    ha2 = hashlib.md5(f"DESCRIBE:{f['uri']}".encode()).hexdigest()
                    ok = f["response"] == hashlib.md5(f"{ha1}:{f['nonce']}:{ha2}".encode()).hexdigest()
                    if self.lock_after is not None and self.wrong >= self.lock_after:
                        resp = f"RTSP/1.0 403 Forbidden\r\nCSeq: {cseq}\r\n\r\n"
                    elif ok and self.stale_once:
                        self.stale_once, self.nonce = False, "fresh-nonce-0002"
                        resp = (f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest '
                                f'realm="{REALM}", nonce="{self.nonce}", stale=true\r\n\r\n')
                    elif ok and f["nonce"] == self.nonce:
                        resp = (f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\n"
                                f"Content-Length: {len(SDP)}\r\n\r\n{SDP}")
                    else:
                        self.wrong += 1
                        resp = f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n{challenge}\r\n\r\n"
                writer.write(resp.encode())
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a):
        self.server.close()
        await self.server.wait_closed()


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


def _cam_on(cm, port, password="wrong-pass"):
    cam = cm.create({"name": "GUDANG", "ip": "127.0.0.1", "username": USER, "password": password,
                     "sub_stream_path": "1/2"})
    cm.db.execute("UPDATE cameras SET rtsp_port = ? WHERE id = ?", (port, cam["id"]))
    return cam["id"]


def test_stale_nonce_is_answered_once_and_realm_recorded():
    async def run():
        async with CountingRtspServer(stale_once=True) as srv:
            r = await check_rtsp("127.0.0.1", srv.port, "1/2", USER, PASSWORD)
            return r, srv.logins
    r, logins = asyncio.run(run())
    assert r.auth_ok is True and r.describe_status == 200 and logins == 2
    assert r.auth_realm == REALM and r.auth_scheme == "digest"


def test_locked_account_is_reported_apart_from_a_wrong_password():
    async def run():
        async with CountingRtspServer(lock_after=1) as srv:
            wrong = await check_rtsp("127.0.0.1", srv.port, "1/2", USER, "bad")
            locked = await check_rtsp("127.0.0.1", srv.port, "1/2", USER, PASSWORD)
            return wrong, locked
    wrong, locked = asyncio.run(run())
    assert wrong.auth_ok is False and not wrong.auth_locked and "authentication failed" in wrong.error
    assert locked.auth_ok is False and locked.auth_locked and "locked" in locked.error
    assert PASSWORD not in str(locked.as_dict())


def test_rejected_password_is_not_retried_every_check(cm):
    clock = cm.clock = Clock()

    async def run():
        async with CountingRtspServer() as srv:
            cid = _cam_on(cm, srv.port)
            first = await cm.check(cid)
            assert srv.logins == 1 and first["status"] == "degraded"
            assert "authentication failed" in first["error"] and "paused until" in first["error"]
            assert [t for t, _ in first["events"]] == ["camera.degraded", "camera.auth_failed"]
            for _ in range(5):                                   # 5 more routine checks: no login sent
                r = await cm.check(cid)
                assert r["status"] == "degraded" and "paused until" in r["error"]
                assert r["events"] == []
            assert srv.logins == 1
            cam = cm.get(cid)
            assert cam["auth_ok"] is False and cam["login_paused_until"] == pytest.approx(clock.t + 1800)
            with pytest.raises(CameraError, match="paused"):      # wall / detector must not log in either
                cm.ensure_login_allowed(cid)
            clock.t += 1801                                      # backoff over: exactly one retry, then 1 h
            await cm.check(cid)
            assert srv.logins == 2 and cm.auth_pause(cid) == pytest.approx(clock.t + 3600)
            await cm.check(cid)
            assert srv.logins == 2
            cm.update(cid, {"password": PASSWORD})               # new password: pause lifted at once
            assert cm.auth_pause(cid) is None
            ok = await cm.check(cid)
            assert srv.logins == 3 and ok["status"] == "online" and cm.get(cid)["auth_ok"] is True
    asyncio.run(run())


def test_backoff_doubles_to_six_hours_and_survives_restart(cm):
    clock = cm.clock = Clock()
    for expect in (1800, 3600, 7200, 14400, 21600, 21600):
        assert cm._pause_login(7) == pytest.approx(clock.t + expect)
    fresh = CameraManager(cm.db, cm.cipher)               # restart: auth_ok = 0 in the DB restores a 30 min pause
    fresh.clock = clock
    cid = cm.create({"name": "X", "ip": "192.168.1.77", "username": USER, "password": "p"})["id"]
    cm.db.execute("UPDATE cameras SET auth_ok = 0 WHERE id = ?", (cid,))
    assert fresh.get(cid)["login_paused_until"] == pytest.approx(clock.t + 1800)


def test_password_test_saves_nothing_and_is_rate_limited(cm):
    clock = cm.clock = Clock()

    async def run():
        async with CountingRtspServer() as srv:
            cid = _cam_on(cm, srv.port, password="old-pass")
            bad = await cm.test_credentials(cid, USER, "nope")
            assert bad["ok"] is False and "authentication failed" in bad["error"] and bad["realm"] == REALM
            with pytest.raises(cmm.CameraRateLimited):            # < 20 s since the last test
                await cm.test_credentials(cid, USER, PASSWORD)
            for i in range(4):
                clock.t += 21
                res = await cm.test_credentials(cid, USER, PASSWORD)
                assert res["ok"] is True and res["error"] is None
            clock.t += 21
            with pytest.raises(cmm.CameraRateLimited):            # 5 tests in 10 minutes used up
                await cm.test_credentials(cid, USER, PASSWORD)
            assert srv.logins == 5
            assert cm.credentials(cid) == (USER, "old-pass")      # a test never changes what is stored
    asyncio.run(run())


def test_bulk_only_failed_and_verify_first_api(settings, monkeypatch):
    from app import create_app
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check

    async def run_server():
        srv = CountingRtspServer()
        await srv.__aenter__()
        return srv
    loop = asyncio.new_event_loop()
    srv = loop.run_until_complete(run_server())
    import threading
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    try:
        with TestClient(app) as client:
            login(client, app)
            cm = app.state.camera_manager
            ids = []
            for i in range(3):
                cid = client.post("/api/cameras", json={"name": f"K{i}", "ip": "127.0.0.1", "rtsp_port": srv.port,
                                                        "channel": i + 1, "sub_stream_path": "1/2",
                                                        "username": USER, "password": "old"}).json()["id"]
                ids.append(cid)
            # cameras 0 and 1 were rejected earlier; camera 2 works with its own (different) password
            cm.db.execute(f"UPDATE cameras SET auth_ok = 0 WHERE id IN ({ids[0]}, {ids[1]})")
            cm.db.execute("UPDATE cameras SET auth_ok = 1 WHERE id = ?", (ids[2],))
            r = client.post("/api/cameras/credentials", json={
                "username": USER, "password": "still-wrong", "only_failed": True, "verify_first": True,
                "onvif": False})
            body = r.json()
            assert r.status_code == 200 and body["updated"] == 0 and body["auth_failed"] == 2
            assert sorted(x["id"] for x in body["not_saved"]) == ids[:2] and "still-wrong" not in r.text
            assert cm.credentials(ids[0]) == (USER, "old")                    # nothing saved
            assert srv.logins == 2                                            # one login per target camera
            cm.clock = lambda: time.time() + 30                               # past the 20 s test gap
            r = client.post("/api/cameras/credentials", json={
                "username": USER, "password": PASSWORD, "only_failed": True, "verify_first": True, "onvif": False})
            body = r.json()
            assert body["updated"] == 2 and body["not_saved"] == [] and body["auth_ok"] == 2
            assert cm.credentials(ids[0]) == (USER, PASSWORD) and cm.credentials(ids[2]) == (USER, "old")
            assert all(client.get(f"/api/cameras/{i}").json()["login_paused_until"] is None for i in ids[:2])
            # single-camera test endpoint: nothing stored, audited without the password, rate limited
            t1 = client.post(f"/api/cameras/{ids[2]}/credentials/test", json={"username": USER, "password": "zzz9"})
            assert t1.status_code == 200 and t1.json()["ok"] is False
            t2 = client.post(f"/api/cameras/{ids[2]}/credentials/test", json={"username": USER, "password": "zzz9"})
            assert t2.status_code == 429 and "Retry-After" in t2.headers
            assert client.post("/api/cameras/9999/credentials/test",
                               json={"username": USER, "password": "x"}).status_code == 404
            audit = [a for a in app.state.audit.query() if a["action"].startswith("camera.credentials")]
            assert any(a["action"] == "camera.credentials.test" for a in audit)
            assert all(PASSWORD not in (a["detail"] or "") and "zzz9" not in (a["detail"] or "") for a in audit)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(5)


# ======================================================== ffmpeg process handling (regressions)
def _fake_ffmpeg(tmp_path, body: str):
    path = tmp_path / "ffmpeg"
    path.write_text("#!" + __import__("sys").executable + "\n" + body)
    path.chmod(0o755)
    return str(path)


def test_cancelled_snapshot_kills_ffmpeg(tmp_path, monkeypatch):
    from cameras import stream_manager as sm
    pidfile = tmp_path / "pid"
    monkeypatch.setattr(sm, "ffmpeg_path", lambda: _fake_ffmpeg(
        tmp_path, f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\ntime.sleep(30)\n"))

    async def scenario():
        task = asyncio.create_task(snapshot(["-i", "x"], timeout=12))
        for _ in range(100):
            if pidfile.exists() and pidfile.read_text():
                break
            await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(scenario())
    pid = int(pidfile.read_text())
    with pytest.raises(ProcessLookupError):           # gone (killed and reaped), not an orphan
        os.kill(pid, 0)


def test_live_stream_survives_a_chatty_stderr(tmp_path, monkeypatch):
    """ffmpeg that logs a lot (e.g. H.265 decode errors) must not block on a full stderr pipe."""
    from cameras import stream_manager as sm
    jpeg = b"\xff\xd8" + b"x" * 100 + b"\xff\xd9"
    monkeypatch.setattr(sm, "ffmpeg_path", lambda: _fake_ffmpeg(tmp_path, (
        "import sys\n"
        "for _ in range(6000): sys.stderr.write('[hevc] Could not find ref with POC 12\\n' * 2)\n"
        "sys.stderr.flush()\n"
        f"sys.stdout.buffer.write({jpeg!r}); sys.stdout.buffer.flush()\n")))

    async def scenario():
        m = StreamManager()
        try:
            it = await m.frames(1, "sub", ["-i", "x"])
            return await asyncio.wait_for(it.__anext__(), 10)
        finally:
            await m.stop()
    assert asyncio.run(scenario()) == jpeg
