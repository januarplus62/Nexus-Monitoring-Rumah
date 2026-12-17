"""Video wall: shared thumbnail cache, one request per refresh, stale snapshot URIs, permissions, audit throttling."""
import asyncio
import base64
import threading
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from cameras.snapshot_source import SnapshotSource, StaleSnapshot, http_snapshot
from cameras.thumbnail_service import ThumbnailService
from tests.conftest import login

JPEG = b"\xff\xd8\xff\xe0fake-jpeg\xff\xd9"


def test_thumbnails_refresh_only_wanted_cameras_and_share_the_cache():
    async def run():
        calls = []

        async def grab(cid):
            calls.append(cid)
            return JPEG + bytes([cid]), "http"
        svc = ThumbnailService(grab, interval=1.0, idle_after=0.6)
        svc.want([1, 2], 1.0)
        svc.want([2], 1.0)                                   # a second wall showing camera 2: no second loop
        await asyncio.sleep(0.1)
        assert sorted(svc.status()["active"]) == [1, 2] and calls.count(2) == 1
        f = svc.frames([1, 2, 3], {})
        assert f[1]["seq"] == 1 and base64.b64decode(f[1]["jpeg"]).endswith(b"\x01")
        assert f[3]["pending"] and f[3]["jpeg"] is None        # never requested: nothing cached
        same = svc.frames([1], {1: 1})
        assert same[1]["jpeg"] is None and same[1]["seq"] == 1  # browser already shows seq 1: not sent again
        await asyncio.sleep(1.3)                               # nobody asks any more: loops stop by themselves
        assert svc.status()["active"] == []
        await svc.stop()
    asyncio.run(run())


def test_thumbnail_errors_are_reported_and_retried_slowly():
    async def run():
        async def grab(cid):
            raise RuntimeError("RTSP port 554 timed out")
        svc = ThumbnailService(grab, interval=1.0, idle_after=5)
        svc.want([7])
        await asyncio.sleep(0.1)
        f = svc.frames([7], {})[7]
        assert f["error"] and "timed out" in f["error"] and f["jpeg"] is None and not f["pending"]
        assert svc.stats["errors"] == 1
        await asyncio.sleep(0.5)
        assert svc.stats["errors"] == 1                        # >= 5 s back-off after a failure
        svc.forget(7)
        assert svc.frames([7], {})[7]["pending"]
        await svc.stop()
    asyncio.run(run())


def test_fastest_wall_sets_the_pace():
    svc = ThumbnailService(lambda cid: None, interval=2.0)
    svc._intervals[1] = {5.0: svc.clock(), 1.0: svc.clock()}
    svc._intervals[2] = {10.0: svc.clock() - 999}             # old request: default pace again
    assert svc._pace(1) == 1.0 and svc._pace(2) == 2.0 and svc._pace(3) == 2.0


class _Snap(BaseHTTPRequestHandler):
    modified = None

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        if _Snap.modified:
            self.send_header("Last-Modified", _Snap.modified)
        self.send_header("Content-Length", str(len(JPEG)))
        self.end_headers()
        self.wfile.write(JPEG)

    def log_message(self, *a):
        pass


@pytest.fixture
def snap_server():
    srv = HTTPServer(("127.0.0.1", 0), _Snap)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_stored_snapshot_is_detected_and_rtsp_is_used(snap_server, monkeypatch):
    """Like the Tiandy DVR: its snapshot URI serves a file with a fixed Last-Modified minutes in the past."""
    uri = f"http://127.0.0.1:{snap_server}/jpeg/trade_ftp/ch1_snapex.jpg"
    _Snap.modified = formatdate(time.time(), usegmt=True)
    assert asyncio.run(http_snapshot(uri, "127.0.0.1", None, None)) == JPEG      # fresh: accepted
    _Snap.modified = formatdate(time.time() - 900, usegmt=True)
    with pytest.raises(StaleSnapshot):
        asyncio.run(http_snapshot(uri, "127.0.0.1", None, None))

    class FakeCM:
        def ensure_login_allowed(self, cid):
            return None

        def credentials(self, cid):
            return None, None

        def stream_url(self, cid, quality):
            return "rtsp://127.0.0.1:1/x"
    rtsp_calls = []

    async def fake_snapshot(args, width=None):
        rtsp_calls.append(width)
        return b"\xff\xd8rtsp\xff\xd9"
    from cameras import snapshot_source
    monkeypatch.setattr(snapshot_source, "snapshot", fake_snapshot)
    src = SnapshotSource(FakeCM())
    cam = {"id": 4, "ip": "127.0.0.1", "snapshot_uri": uri}
    assert asyncio.run(src.grab(cam)) == (b"\xff\xd8rtsp\xff\xd9", "rtsp")
    assert src.is_stale(4, uri)
    asyncio.run(src.grab(cam))                                  # remembered: the stale URI is not asked again
    assert rtsp_calls == [640, 640]
    _Snap.modified = None
    assert asyncio.run(src.grab({"id": 5, "ip": "127.0.0.1", "snapshot_uri": uri})) == (JPEG, "http")


def test_wall_api(settings, monkeypatch):
    from app import create_app
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check
    grabbed = []

    async def grab(cid):
        grabbed.append(cid)
        return JPEG, "http"
    app.state.thumbnails.grab = grab
    with TestClient(app) as client:
        login(client, app)
        ids = [client.post("/api/cameras", json={"name": f"C{i}", "ip": f"192.168.1.{170 + i}"}).json()["id"] for i in range(3)]
        q = {"ids": ",".join(map(str, ids + [999])), "interval": 2}
        r = client.get("/api/cameras/wall", params=q)
        assert r.status_code == 200 and "999" not in r.json()["frames"]          # unknown camera ignored
        deadline = time.time() + 5
        while time.time() < deadline:
            frames = client.get("/api/cameras/wall", params=q).json()["frames"]
            if all(frames[str(i)]["seq"] >= 1 for i in ids):
                break
            time.sleep(0.05)
        assert all(base64.b64decode(frames[str(i)]["jpeg"]) == JPEG for i in ids)
        known = ",".join(f"{i}:{frames[str(i)]['seq']}" for i in ids)
        again = client.get("/api/cameras/wall", params={**q, "known": known}).json()["frames"]
        assert all(again[str(i)]["jpeg"] is None or again[str(i)]["seq"] > frames[str(i)]["seq"] for i in ids)
        assert client.get("/api/cameras/wall", params={"ids": "x"}).status_code == 422
        assert client.get("/api/cameras/wall", params={"ids": ",".join(str(i) for i in range(1, 40))}).status_code == 422
        assert client.get("/api/cameras/wall", params={"ids": "1", "interval": 0.1}).status_code == 422
        audit = [a for a in app.state.audit.query() if a["action"] == "camera.wall"]
        assert len(audit) == 1                                  # many refreshes, one audit line
        assert client.delete(f"/api/cameras/{ids[0]}").status_code == 200
        assert ids[0] not in app.state.thumbnails.status()["active"]

        viewer = TestClient(app)
        login(viewer, app, username="walluser", role="viewer")
        assert viewer.get("/api/cameras/wall", params={"ids": str(ids[1])}).status_code == 200      # viewer has cameras.live
        from api import cameras_api
        async def remote(ip):
            return False
        import pytest as _p
        mp = _p.MonkeyPatch()
        mp.setattr(cameras_api, "is_local_client", remote)
        r = client.get("/api/cameras/wall", params={"ids": str(ids[1]), "interval": 1})
        assert r.json()["interval"] == cameras_api.REMOTE_WALL_INTERVAL      # remote viewers are slowed down
        async def local(ip):
            return True
        mp.setattr(cameras_api, "is_local_client", local)
        assert client.get("/api/cameras/wall", params={"ids": str(ids[1]), "interval": 1}).json()["interval"] == 1
        mp.undo()
        anon = TestClient(app)
        assert anon.get("/api/cameras/wall", params={"ids": str(ids[1])}).status_code == 401


def _ipv6_loopback() -> bool:
    import socket
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback(), reason="no IPv6 loopback")
def test_http_snapshot_from_an_ipv6_camera():
    import socket

    class V6Server(HTTPServer):
        address_family = socket.AF_INET6
    srv = V6Server(("::1", 0), _Snap)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _Snap.modified = None
        port = srv.server_address[1]
        # the camera reports some other host; NEXUS must talk to its known (IPv6) address, in brackets
        assert asyncio.run(http_snapshot(f"http://camera.local:{port}/snap.jpg", "::1", None, None)) == JPEG
    finally:
        srv.shutdown()
