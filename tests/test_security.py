import asyncio
import io
import time

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocketDisconnect

from database.database import Database
from security.authentication import (AuthConfig, AuthError, AuthService, PolicyError, check_password_policy)
from security.rate_limit import RateLimiter
from tests.conftest import ADMIN_PASSWORD, login

PW = "Another-Strong-Pass-7"
FAST = dict(argon2_time_cost=1, argon2_memory_kib=8192)


@pytest.fixture
def auth(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    return AuthService(db, AuthConfig(**FAST, max_failed_attempts=3, lockout_seconds=60))


# ======================================================== unit: passwords, users, login

@pytest.mark.parametrize("pw,ok", [("short", False), ("x" * 257, False), ("aaaaaaaaaaaaaa", False),
                                   ("password1234", False), ("myadminPassword!9", False), (PW, True)])
def test_password_policy(pw, ok):
    if ok:
        check_password_policy(pw, "admin")
    else:
        with pytest.raises(PolicyError):
            check_password_policy(pw, "admin")


def test_argon2id_hash_and_rehash(auth):
    u = auth.create_user("alice", PW, "operator")
    stored = auth.db.query_one("SELECT password_hash FROM users WHERE id = ?", (u["id"],))["password_hash"]
    assert stored.startswith("$argon2id$") and PW not in stored
    stronger = AuthService(auth.db, AuthConfig(argon2_time_cost=2, argon2_memory_kib=8192))
    stronger.authenticate("alice", PW, "1.1.1.1")
    rehashed = auth.db.query_one("SELECT password_hash FROM users WHERE id = ?", (u["id"],))["password_hash"]
    assert "t=2" in rehashed and rehashed != stored


def test_login_lockout_and_history(auth):
    auth.create_user("alice", PW, "viewer")
    for _ in range(2):
        with pytest.raises(AuthError) as e:
            auth.authenticate("alice", "wrong-password-x", "10.0.0.1")
        assert e.value.reason == "bad_credentials"
    with pytest.raises(AuthError) as e:
        auth.authenticate("alice", "wrong-password-x", "10.0.0.1")
    assert e.value.reason == "locked" and e.value.retry_after == 60
    with pytest.raises(AuthError) as e:  # correct password while locked is still refused
        auth.authenticate("alice", PW, "10.0.0.1")
    assert e.value.reason == "locked"
    auth.db.execute("UPDATE users SET locked_until = ? WHERE username = 'alice'", (time.time() - 1,))
    assert auth.authenticate("alice", PW, "10.0.0.1")["username"] == "alice"
    reasons = [h["reason"] for h in auth.login_history()]
    assert reasons == ["ok", "locked", "locked", "bad_credentials", "bad_credentials"]
    assert auth.failed_logins_since(0) == {"10.0.0.1": 4}


def test_unknown_user_and_disabled(auth):
    with pytest.raises(AuthError) as e:
        auth.authenticate("ghost", PW, "10.0.0.2")
    assert e.value.reason == "bad_credentials"
    auth.create_user("admin", PW, "admin")
    u = auth.create_user("bob", PW, "viewer")
    auth.update_user(u["id"], is_active=False)
    with pytest.raises(AuthError) as e:
        auth.authenticate("bob", PW, "10.0.0.2")
    assert e.value.reason == "disabled"


def test_rate_limit_per_username_covers_unknown_names(auth):
    auth.cfg.login_user_limit = 3
    auth.user_limiter = RateLimiter(3, 300)
    for _ in range(3):
        with pytest.raises(AuthError):
            auth.authenticate("ghost", "x" * 12, f"10.0.1.{_}")
    with pytest.raises(AuthError) as e:
        auth.authenticate("ghost", "x" * 12, "10.0.1.9")
    assert e.value.reason == "rate_limited" and e.value.retry_after > 0


def test_last_admin_protection(auth):
    a = auth.create_user("admin", PW, "admin")
    with pytest.raises(PolicyError):
        auth.update_user(a["id"], role="viewer")
    with pytest.raises(PolicyError):
        auth.update_user(a["id"], is_active=False)
    with pytest.raises(PolicyError):
        auth.delete_user(a["id"])
    auth.create_user("admin2", PW + "x", "admin")
    auth.update_user(a["id"], role="operator")  # allowed now


def test_sessions_expiry_csrf_and_password_change(auth):
    u = auth.create_user("alice", PW, "operator")
    token, csrf, sid = auth.create_session(u["id"], "1.2.3.4", "ua")
    p = auth.resolve_session(token)
    assert p.username == "alice" and p.can("devices.manage") and not p.can("users.manage")
    assert auth.csrf_valid(p, csrf) and not auth.csrf_valid(p, "nope") and not auth.csrf_valid(p, None)
    assert auth.csrf_for(token) == csrf
    stored = auth.db.query_one("SELECT token_hash FROM sessions WHERE id = ?", (sid,))["token_hash"]
    assert token not in stored
    # idle timeout
    auth.db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (time.time() - 3600, sid))
    auth._last_touch.clear()
    assert auth.resolve_session(token) is None
    # absolute expiry
    t2, _, s2 = auth.create_session(u["id"], None, None)
    auth.db.execute("UPDATE sessions SET expires_at = ? WHERE id = ?", (time.time() - 1, s2))
    assert auth.resolve_session(t2) is None
    # password change revokes other sessions
    t3, _, s3 = auth.create_session(u["id"], None, None)
    t4, _, s4 = auth.create_session(u["id"], None, None)
    with pytest.raises(PolicyError):
        auth.set_password(u["id"], PW + "!", current_password="wrong", keep_session_id=s3)
    auth.set_password(u["id"], PW + "!", current_password=PW, keep_session_id=s3)
    assert auth.resolve_session(t3) is not None and auth.resolve_session(t4) is None
    with pytest.raises(PolicyError):
        auth.set_password(u["id"], PW + "!", current_password=PW + "!")  # must differ


def test_api_tokens_least_privilege(auth):
    auth.create_user("admin", PW, "admin")
    u = auth.create_user("op1", PW, "operator")
    with pytest.raises(PolicyError):
        auth.create_token(u["id"], "too-high", role="admin")
    token, info = auth.create_token(u["id"], "android", role="viewer", days=1)
    assert token.startswith("nxs_") and info["role"] == "viewer" and token not in str(info)
    p = auth.resolve_token(token, "100.1.1.1")
    assert p.auth == "token" and p.can("view") and not p.can("devices.manage")
    assert auth.csrf_valid(p, None)                       # bearer tokens are not CSRF-able
    auth.db.execute("UPDATE api_tokens SET expires_at = ? WHERE id = ?", (time.time() - 1, info["id"]))
    assert auth.resolve_token(token) is None
    token2, info2 = auth.create_token(u["id"], "t2", days=0)
    assert auth.resolve_token(token2) is not None
    auth.update_user(u["id"], role="viewer")              # role change revokes tokens
    assert auth.resolve_token(token2) is None
    assert auth.resolve_token("garbage") is None and auth.resolve_token("nxs_" + "a" * 43) is None


def test_rate_limiter_window():
    rl = RateLimiter(2, 10)
    assert rl.hit("k", 0) and rl.hit("k", 1) and not rl.hit("k", 2)
    assert rl.retry_after("k", 2) == 9
    assert rl.hit("k", 10.5)                              # oldest hit expired


# ======================================================== API integration

def _app(settings, **sec):
    from app import create_app
    settings.extra.setdefault("security", {}).update(sec)
    app = create_app(settings)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})

    async def no_check():
        return {}
    app.state.camera_manager.check_all = no_check
    return app


PUBLIC = {("GET", "/api/health"), ("GET", "/api/auth/status"), ("POST", "/api/auth/login"),
          ("POST", "/api/auth/login/2fa")}   # second login step: needs the challenge from a correct password


def iter_routes(routes):
    """Flatten routes, including FastAPI 0.168+ `_IncludedRouter` wrappers."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from iter_routes(inner.routes)
        else:
            yield r


def _concrete(path: str) -> str:
    return path.replace("{device_id}", "1").replace("{camera_id}", "1").replace("{user_id}", "1") \
        .replace("{session_id}", "1").replace("{token_id}", "1").replace("{ip}", "192.168.1.1").replace("{method}", "tailscale")


def test_every_route_requires_authentication(settings):
    app = _app(settings)
    checked = 0
    with TestClient(app) as client:
        for route in iter_routes(app.routes):
            if not isinstance(route, APIRoute) or not route.path.startswith("/api"):
                continue
            for method in route.methods - {"HEAD", "OPTIONS"}:
                if (method, route.path) in PUBLIC:
                    continue
                r = client.request(method, _concrete(route.path), json={})
                assert r.status_code == 401, f"{method} {route.path} returned {r.status_code} without login"
                checked += 1
        assert checked > 50
        ws_routes = [r for r in iter_routes(app.routes) if isinstance(r, WebSocketRoute)]
        assert ws_routes
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws") as ws:
                ws.receive_json()


def test_login_flow_cookie_csrf_and_logout(settings):
    app = _app(settings)
    with TestClient(app) as client:
        assert client.get("/api/auth/status").json()["setup_required"] is True
        app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
        r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password-1"})
        assert r.status_code == 401 and r.json()["detail"] == "invalid username or password"
        r = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-password-1"})
        assert r.status_code == 401 and r.json()["detail"] == "invalid username or password"  # no user enumeration
        r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
        assert r.status_code == 200
        cookie = r.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
        csrf = r.json()["csrf_token"]
        assert client.get("/api/devices").status_code == 200
        # state change without CSRF header -> 403; with it -> OK
        assert client.post("/api/network/scan").status_code == 403
        assert client.post("/api/network/scan", headers={"X-CSRF-Token": csrf}).status_code == 200
        # cross-origin request is rejected even with a valid token
        r = client.post("/api/network/scan", headers={"X-CSRF-Token": csrf, "Origin": "http://evil.example"})
        assert r.status_code == 403
        # CSRF token can be recovered after a page reload
        assert client.get("/api/auth/me").json()["csrf_token"] == csrf
        assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/devices").status_code == 401


def test_lockout_returns_429(settings):
    app = _app(settings, max_failed_attempts=3, lockout_minutes=1)
    with TestClient(app) as client:
        app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
        codes = [client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password-1"}).status_code
                 for _ in range(4)]
        assert codes == [401, 401, 429, 429]
        r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
        assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
        topics = [e["topic"] for e in app.state.engine.events.recent(50, "security")]
        assert "security.account_locked" in topics and topics.count("security.login_failed") >= 4


def test_roles_least_privilege(settings):
    app = _app(settings)
    with TestClient(app) as client:
        app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
        login(client, app, "viewer1", "viewer", PW)
        assert client.get("/api/devices").status_code == 200
        assert client.get("/api/cameras").status_code == 200
        assert client.post("/api/network/scan").status_code == 403
        assert client.patch("/api/devices/1", json={"notes": "x"}).status_code == 403
        assert client.post("/api/cameras", json={"name": "x", "ip": "1.2.3.4"}).status_code == 403
        assert client.get("/api/users").status_code == 403
        assert client.get("/api/security/audit").status_code == 403
        assert client.get("/api/wifi/networks", params={"rescan": True}).status_code == 403

    with TestClient(app) as client:
        login(client, app, "op1", "operator", PW)
        assert client.post("/api/network/scan").status_code == 200
        assert client.get("/api/users").status_code == 403
        assert client.post("/api/cameras", json={"name": "C", "ip": "192.168.1.77"}).status_code == 201


def test_user_admin_and_forced_password_change(settings):
    app = _app(settings)
    with TestClient(app) as admin:
        login(admin, app)
        r = admin.post("/api/users", json={"username": "newop", "password": PW, "role": "operator"})
        assert r.status_code == 201 and r.json()["must_change_password"] is True
        uid = r.json()["id"]
        assert admin.post("/api/users", json={"username": "weak", "password": "short"}).status_code == 400
        me_id = admin.get("/api/auth/me").json()["user"]["id"]
        assert admin.patch(f"/api/users/{me_id}", json={"role": "viewer"}).status_code == 400
        assert admin.delete(f"/api/users/{me_id}").status_code == 400

    with TestClient(app) as user:
        r = user.post("/api/auth/login", json={"username": "newop", "password": PW})
        assert r.status_code == 200 and r.json()["user"]["must_change_password"] is True
        user.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        assert user.get("/api/devices").status_code == 403          # blocked until changed
        assert user.post("/api/auth/password", json={"current_password": PW, "new_password": "short"}).status_code == 400
        assert user.post("/api/auth/password", json={"current_password": PW,
                                                     "new_password": PW + "-new"}).status_code == 200
        assert user.get("/api/devices").status_code == 200

    with TestClient(app) as admin:
        login(admin, app)
        sessions = admin.get(f"/api/users/{uid}/sessions").json()
        assert len(sessions) == 1
        assert admin.patch(f"/api/users/{uid}", json={"is_active": False}).status_code == 200
        audit = admin.get("/api/security/audit").json()
        assert {"user.create", "user.update", "auth.password_change"} <= {a["action"] for a in audit}
        summary = admin.get("/api/security/summary").json()
        assert summary["admins"] == 1 and "grants no NEXUS rights" in summary["network_vs_app_auth"]


def test_bearer_token_api(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        r = client.post("/api/auth/tokens", json={"name": "android", "role": "viewer", "days": 30})
        assert r.status_code == 201
        token, tid = r.json()["token"], r.json()["info"]["id"]
        assert token not in str(client.get("/api/auth/tokens").json())
    with TestClient(app) as bot:
        h = {"Authorization": f"Bearer {token}"}
        assert bot.get("/api/devices", headers=h).status_code == 200
        assert bot.post("/api/network/scan", headers=h).status_code == 403     # viewer token
        assert bot.post("/api/auth/tokens", headers=h, json={"name": "x"}).status_code == 403
        assert bot.get("/api/devices", headers={"Authorization": "Bearer nxs_forged"}).status_code == 401
    with TestClient(app) as client:
        login(client, app)
        assert client.delete(f"/api/auth/tokens/{tid}").status_code == 200
    with TestClient(app) as bot:
        assert bot.get("/api/devices", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_websocket_auth_origin_and_event_filtering(settings):
    app = _app(settings)
    with TestClient(app) as client:
        app.state.auth.create_user("admin", ADMIN_PASSWORD, "admin")
        login(client, app, "viewer1", "viewer", PW)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws", headers={"Origin": "http://evil.example"}) as ws:
                ws.receive_json()
        with client.websocket_connect("/ws") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello" and hello["user"]["role"] == "viewer"
            # a security event must not reach a viewer, a normal event must
            client.portal.call(app.state.engine.events.publish, "security.login_failed", {"username": "x"})
            client.portal.call(app.state.engine.events.publish, "device.new", {"ip": "1.2.3.4"})
            seen = []
            deadline = time.time() + 5
            while time.time() < deadline and "device.new" not in seen:
                msg = ws.receive_json()
                seen.append(msg.get("topic"))
            assert "device.new" in seen and "security.login_failed" not in seen


def test_security_headers_body_limit_and_rate_limit(settings):
    app = _app(settings, api_rate_limit_per_minute=60)
    with TestClient(app) as client:
        r = client.get("/api/health")
        for h in ("x-content-type-options", "x-frame-options", "content-security-policy", "referrer-policy"):
            assert h in r.headers
        r = client.post("/api/auth/login", content=b"x" * (2 * 1024 * 1024), headers={"content-type": "application/json"})
        assert r.status_code == 413
        codes = [client.get("/api/auth/status").status_code for _ in range(70)]
        assert 429 in codes and codes[0] == 200
        assert client.get("/api/health").status_code == 200        # liveness never rate limited


def test_cli_create_admin(tmp_path, monkeypatch, capsys):
    from security import manage
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NEXUS_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert manage.main(["create-admin", "--password-stdin"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO(ADMIN_PASSWORD + "\n"))
    assert manage.main(["create-admin", "--password-stdin"]) == 0
    assert manage.main(["list-users"]) == 0
    out = capsys.readouterr().out
    assert "administrator 'admin' created" in out and "admin                admin" in out
    assert ADMIN_PASSWORD not in out


def test_auth_status_reports_idle_logout_time(settings):
    """The dashboard's automatic logout uses the server's own session idle time."""
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        st = client.get("/api/auth/status").json()
        assert st["idle_logout_seconds"] == app.state.auth.cfg.session_idle_seconds == 1800


# ------------------------------------------------------------------ regressions (scan findings 8, 9)
def test_parallel_failed_attempt_is_not_lost(auth, monkeypatch):
    """Another wrong attempt finishing during the (slow) Argon2 check must still count toward the lockout."""
    auth.create_user("racer", "Correct-Horse-42!", "viewer")
    real_verify = auth._verify

    def verify_while_another_attempt_fails(stored, password):
        auth.db.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username = 'racer'")
        return real_verify(stored, password)
    monkeypatch.setattr(auth, "_verify", verify_while_another_attempt_fails)
    with pytest.raises(AuthError) as e:
        auth.authenticate("racer", "wrong-password-1", "10.0.0.1")
    assert e.value.reason == "bad_credentials"
    assert auth.db.query_one("SELECT failed_attempts FROM users WHERE username = 'racer'")["failed_attempts"] == 2
    with pytest.raises(AuthError) as e:                     # 3rd failure (max_failed_attempts=3) locks
        auth.authenticate("racer", "wrong-password-2", "10.0.0.1")
    assert e.value.reason == "locked"
    row = auth.db.query_one("SELECT failed_attempts, locked_until FROM users WHERE username = 'racer'")
    assert row["failed_attempts"] == 0 and row["locked_until"] > time.time()


def test_session_touch_cache_is_bounded(auth, monkeypatch):
    from security import authentication
    monkeypatch.setattr(authentication, "LAST_TOUCH_MAX", 5)
    auth.create_user("toucher", "Correct-Horse-42!", "viewer")
    uid = auth.db.query_one("SELECT id FROM users WHERE username = 'toucher'")["id"]
    old = time.time() - auth.cfg.session_idle_seconds - 10
    auth._last_touch.update({-i: old for i in range(1, 50)})           # long-gone sessions
    token, _, sid = auth.create_session(uid, "10.0.0.1", "ua")
    assert auth.resolve_session(token) is not None
    assert sid in auth._last_touch and len(auth._last_touch) <= 5
    auth._last_touch.update({-i: old for i in range(1, 50)})
    auth.purge_sessions()
    assert set(auth._last_touch) == {sid}
