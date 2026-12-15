import time

from fastapi.testclient import TestClient

from tests.conftest import login

from app import create_app


def test_health_and_status_endpoints(settings):
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)
        r = client.get("/api/health")
        assert r.status_code == 200 and r.json()["status"] == "ok"

        h = client.get("/api/system/health").json()
        assert h["memory"]["total"] > 0 and h["cpu_count"] > 0

        st = client.get("/api/system/status").json()
        assert st["running"] is True
        assert st["database"]["schema_version"] >= 2
        assert {j["name"] for j in st["jobs"]} >= {"system_health", "db_maintenance"}

        ev = client.get("/api/system/events", params={"prefix": "system"}).json()
        assert any(e["topic"] == "system.started" for e in ev)

        assert client.get("/api/system/events", params={"limit": 10000}).status_code == 422
        assert client.get("/docs").status_code == 404     # API docs disabled


def test_websocket_receives_live_events(settings):
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)
        with client.websocket_connect("/ws") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello"
            ws.send_json({"type": "ping"})
            # next messages: pong and/or system.health events (interval 1s)
            deadline = time.time() + 5
            seen = set()
            while time.time() < deadline and not {"pong", "system.health"} <= seen:
                msg = ws.receive_json()
                seen.add(msg["type"] if msg["type"] != "event" else msg["topic"])
            assert "pong" in seen and "system.health" in seen


def test_maintenance_creates_backup(settings):
    app = create_app(settings)
    with TestClient(app):
        deadline = time.time() + 5
        while time.time() < deadline and not list(settings.backup_dir.glob("nexus-*.db")):
            time.sleep(0.1)
    assert list(settings.backup_dir.glob("nexus-*.db"))
