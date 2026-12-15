"""Person detection: model loading, infrared detection, motion gating, wall + live integration.

Camera pictures of real people are not stored in the repository (privacy); detection accuracy on the real cameras
is measured end-to-end and recorded in the local (unpublished) progress log.
"""
import asyncio
import base64
import time

import pytest
from fastapi.testclient import TestClient

from cameras import person_detector as pd
from cameras.thumbnail_service import ThumbnailService
from tests.conftest import login

cv2 = pytest.importorskip("cv2")
np = pytest.importorskip("numpy")
needs_model = pytest.mark.skipif(not pd.MODEL_FILE.is_file(), reason="model file not downloaded")


def jpeg(img) -> bytes:
    ok, buf = cv2.imencode(".jpg", img)
    assert ok
    return buf.tobytes()


def scene(seed=1, colour=True):
    rng = np.random.default_rng(seed)
    img = np.zeros((360, 640, 3), np.uint8)
    img[:] = (180, 120, 40) if colour else (128, 128, 128)
    for _ in range(12):
        x, y = rng.integers(0, 600), rng.integers(0, 320)
        c = tuple(int(v) for v in rng.integers(0, 255, 3)) if colour else (int(rng.integers(0, 255)),) * 3
        cv2.rectangle(img, (int(x), int(y)), (int(x) + 40, int(y) + 30), c, -1)
    return img


@needs_model
def test_real_model_loads_and_reports_infrared():
    d = pd.PersonDetector()
    ok, err = d.available()
    assert ok and err is None
    colour = asyncio.run(d.analyze(jpeg(scene(colour=True)), "a"))
    grey = asyncio.run(d.analyze(jpeg(cv2.cvtColor(cv2.cvtColor(scene(), cv2.COLOR_BGR2GRAY), cv2.COLOR_GRAY2BGR)), "b"))
    assert colour["infrared"] is False and grey["infrared"] is True       # night/IR pictures carry no colour
    assert colour["persons"] == [] and grey["persons"] == []              # boxes and colour blocks are not people
    assert colour["width"] == 640 and colour["ms"] > 0
    st = d.status()
    assert st["available"] and st["runs"] == 2 and st["avg_ms"] > 0
    d.close()


def test_missing_or_tampered_model_is_reported_not_faked(tmp_path):
    d = pd.PersonDetector(model_path=tmp_path / "nope.onnx")
    ok, err = d.available()
    assert not ok and "model file missing" in err
    with pytest.raises(pd.DetectorUnavailable):
        asyncio.run(d.analyze(b"\xff\xd8", 1))
    bad = tmp_path / "bad.onnx"
    bad.write_bytes(b"not a model")
    ok, err = pd.PersonDetector(model_path=bad).available()
    assert not ok and "checksum" in err


@needs_model
def test_weak_detections_need_movement(monkeypatch):
    d = pd.PersonDetector()
    assert d.available()[0]
    box = (200.0, 100.0, 80.0, 160.0)                                    # x, y, w, h in pixels of a 640x360 picture
    monkeypatch.setattr(d, "_detect", lambda img: [(box, 0.40), ((20.0, 20.0, 60.0, 120.0), 0.80)])
    still = scene(3)
    first = asyncio.run(d.analyze(jpeg(still), "cam"))
    # no previous picture yet: the weak one is not shown, the strong one is (movement unknown)
    assert [p["score"] for p in first["persons"]] == [0.8] and first["persons"][0]["moving"] is None
    again = asyncio.run(d.analyze(jpeg(still), "cam"))
    assert [(p["score"], p["moving"]) for p in again["persons"]] == [(0.8, False)]   # weak + still = dropped
    moved = still.copy()
    cv2.rectangle(moved, (210, 120), (270, 240), (255, 255, 255), -1)               # something moves inside the weak box
    third = asyncio.run(d.analyze(jpeg(moved), "cam"))
    weak = [p for p in third["persons"] if p["score"] == 0.4]
    assert weak and weak[0]["moving"] is True
    assert weak[0]["x"] == pytest.approx(200 / 640, abs=1e-3) and weak[0]["h"] == pytest.approx(160 / 360, abs=1e-3)
    other = asyncio.run(d.analyze(jpeg(moved), "other-camera"))                     # motion history is per camera
    assert [p["score"] for p in other["persons"]] == [0.8]
    d.close()


def test_wall_pictures_carry_their_own_detection():
    async def run():
        pics = iter(range(1, 100))

        async def grab(cid):
            return b"\xff\xd8" + bytes([next(pics)]), "http"
        seen = []

        async def analyze(data, key):
            seen.append((key, data[-1]))
            if data[-1] == 2:
                raise RuntimeError("model crashed")
            return {"persons": [{"x": 0.1, "y": 0.1, "w": 0.2, "h": 0.5, "score": 0.9, "moving": True}],
                    "infrared": data[-1] % 2 == 1, "frame": data[-1]}
        svc = ThumbnailService(grab, interval=0.2, idle_after=5, analyze=analyze)
        svc.want([4])                                       # a wall without detection: no analysis
        await asyncio.sleep(0.05)
        assert seen == [] and svc.frames([4], {})[4]["detect"] is None
        svc.want([4], detect=True)
        deadline = time.time() + 3
        while svc.stats.get("detect_errors", 0) < 1 or len(seen) < 3:
            assert time.time() < deadline
            await asyncio.sleep(0.05)
        f = svc.frames([4], {})[4]
        pic = base64.b64decode(f["jpeg"])[-1]
        assert f["detect"]["frame"] == pic                  # the boxes belong to exactly this picture
        assert seen[0][0] == ("wall", 4)
        assert svc.stats["detect_errors"] == 1              # a failing detection never hides the picture
        await svc.stop()
    asyncio.run(run())


@needs_model
def test_detect_api(settings, monkeypatch):
    from api import cameras_api
    from app import create_app
    from tests.test_cameras import LAVFI
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check

    async def grab(cid):
        return jpeg(scene(cid)), "http"
    app.state.thumbnails.grab = grab
    monkeypatch.setattr(cameras_api, "is_local_client", lambda ip: asyncio.sleep(0, True))
    with TestClient(app) as client:
        login(client, app)
        st = client.get("/api/cameras/detector").json()
        assert st["available"] is True and st["model"] == "yolox_tiny.onnx"
        cam = client.post("/api/cameras", json={"name": "D1", "ip": "192.168.1.181", "sub_stream_path": "1/2"}).json()
        q = {"ids": str(cam["id"]), "detect": "true", "interval": 1}
        assert client.get("/api/cameras/wall", params=q).json()["detect"] is True
        deadline = time.time() + 10
        while True:
            f = client.get("/api/cameras/wall", params=q).json()["frames"][str(cam["id"])]
            if f["seq"] and f["detect"]:
                break
            assert time.time() < deadline
            time.sleep(0.1)
        assert f["detect"]["persons"] == [] and f["detect"]["infrared"] is False
        no = client.get("/api/cameras/wall", params={"ids": str(cam["id"])}).json()
        assert no["detect"] is False

        r = client.get(f"/api/cameras/{cam['id']}/detect")
        assert r.status_code == 409 and "open Live" in r.json()["detail"]          # no stream: nothing invented
        assert client.get("/api/cameras/999/detect").status_code == 404

        monkeypatch.setattr(cameras_api, "rtsp_input", lambda url: LAVFI)
        with client.stream("GET", f"/api/cameras/{cam['id']}/live") as resp:
            assert resp.status_code == 200
            for _ in resp.iter_bytes():
                break
            a = client.get(f"/api/cameras/{cam['id']}/detect").json()
            b = client.get(f"/api/cameras/{cam['id']}/detect").json()
        assert a["persons"] == [] and a["frame_seq"] >= 1 and a["quality"] == "sub"
        assert b["ts"] == a["ts"] or b["frame_seq"] >= a["frame_seq"]               # shared result within 0.4 s
        app.state.stream_manager._streams.clear()

        anon = TestClient(app)
        assert anon.get(f"/api/cameras/{cam['id']}/detect").status_code == 401



def test_detection_can_be_switched_off(settings):
    import dataclasses
    from app import create_app
    off = dataclasses.replace(settings, extra={**settings.extra, "cameras": {"person_detection": 0}})
    app = create_app(off)
    assert app.state.detector is None and app.state.thumbnails.analyze is None
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})
    with TestClient(app) as client:
        login(client, app)
        assert client.get("/api/cameras/detector").json()["available"] is False
        cam = client.post("/api/cameras", json={"name": "D2", "ip": "192.168.1.182"}).json()
        assert client.get(f"/api/cameras/{cam['id']}/detect").status_code == 503
        assert client.get("/api/cameras/wall", params={"ids": str(cam["id"]), "detect": "true"}).json()["detect"] is False


def test_detection_budget_slows_refresh_not_pairing():
    async def run():
        calls = {}

        async def grab(cid):
            calls[cid] = calls.get(cid, 0) + 1
            return b"\xff\xd8" + bytes([cid]), "http"

        async def analyze(data, key):
            return {"persons": [], "infrared": False}
        svc = ThumbnailService(grab, interval=0.1, idle_after=5, analyze=analyze, detect_per_second=4)
        svc.want([1, 2, 3, 4], detect=True)                 # 4 cameras / 4 per second = each camera once a second
        await asyncio.sleep(2.05)
        assert all(2 <= n <= 3 for n in calls.values()), calls
        await svc.stop()
        plain = ThumbnailService(grab, interval=0.1, idle_after=5, analyze=analyze, detect_per_second=4)
        calls.clear()
        plain.want([5, 6, 7, 8])                             # no detection asked: the normal pace applies
        await asyncio.sleep(1.0)
        assert all(n >= 4 for n in calls.values()), calls      # 0.2 s minimum gap: ~5 per second
        await plain.stop()
    asyncio.run(run())
