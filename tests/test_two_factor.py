"""Two-factor authentication: RFC 6238 vectors, replay protection, recovery codes, QR, encrypted storage,
two-step login API, lockout, admin reset, permissions."""
import base64
import os
import re

import pytest
from fastapi.testclient import TestClient

from database.database import Database
from security import two_factor as tf
from security.authentication import AuthService, AuthConfig
from security.encryption import Cipher
from tests.conftest import login

PW = "Correct-Horse-Battery-9"


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def test_rfc6238_vectors_and_drift():
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert tf.totp(secret, 59, digits=8) == "94287082"
    assert tf.totp(secret, 1111111109, digits=8) == "07081804"
    assert tf.totp(secret, 1234567890, digits=8) == "89005924"
    assert tf.totp(secret, 20000000000, digits=8) == "65353130"
    s = tf.new_secret()
    assert len(s) == 32 and re.fullmatch(r"[A-Z2-7]+", s)
    t = 1_800_000_015.0
    now_step = int(t // 30)
    assert tf.match_step(s, tf.totp(s, t), t) == now_step
    assert tf.match_step(s, tf.totp(s, t - 30), t) == now_step - 1            # phone 30 s behind: accepted
    assert tf.match_step(s, tf.totp(s, t + 30), t) == now_step + 1
    assert tf.match_step(s, tf.totp(s, t - 90), t) is None                    # too old
    assert tf.match_step(s, tf.totp(s, t), t, after_step=now_step) is None    # replay refused
    assert tf.match_step(s, "12345", t) is None and tf.match_step(s, "abcdef", t) is None
    assert tf.match_step(s, tf.totp(s, t)[:3] + " " + tf.totp(s, t)[3:], t) == now_step   # "123 456" typed with a space


def test_otpauth_uri_and_qr_decodes():
    cv2 = pytest.importorskip("cv2")
    np = pytest.importorskip("numpy")
    uri = tf.otpauth_uri("JBSWY3DPEHPK3PXP", "admin")
    assert uri == "otpauth://totp/NEXUS:admin?secret=JBSWY3DPEHPK3PXP&issuer=NEXUS&algorithm=SHA1&digits=6&period=30"
    svg = tf.qr_svg(uri, scale=4)
    assert svg.startswith("<svg") and "JBSWY3DPEHPK3PXP" not in svg            # only drawn, never as text
    size = int(re.search(r'viewBox="0 0 (\d+) ', svg).group(1))
    img = np.full((size, size), 255, np.uint8)
    for x, y, w, h in re.findall(r"M(\d+),(\d+)h(\d+)v(\d+)", svg):
        x, y, w, h = map(int, (x, y, w, h))
        img[y:y + h, x:x + w] = 0
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(cv2.resize(img, (size * 2, size * 2), interpolation=cv2.INTER_NEAREST))
    assert text == uri


def _service(tmp_path, t=1_800_000_015.0):
    db = Database(tmp_path / "n.db")
    db.migrate()
    auth = AuthService(db, AuthConfig(argon2_time_cost=1, argon2_memory_kib=8 * 1024))
    clock = Clock(t)
    svc = tf.TwoFactorService(db, Cipher(os.urandom(32)), clock=clock)
    auth.second_factor = svc.enabled
    user = auth.create_user("budi", PW, "operator")
    return db, auth, svc, clock, user


def test_enrolment_replay_recovery_and_storage(tmp_path):
    db, auth, svc, clock, user = _service(tmp_path)
    uid = user["id"]
    setup = svc.begin_setup(uid, "budi")
    secret = setup["secret"]
    assert setup["uri"].startswith("otpauth://totp/NEXUS:budi?secret=") and "<svg" in setup["qr_svg"]
    assert not svc.enabled(uid)                                               # pending only
    with pytest.raises(tf.TwoFactorError):
        svc.confirm_setup(uid, "000000" if tf.totp(secret, clock.t) != "000000" else "111111")
    codes = svc.confirm_setup(uid, tf.totp(secret, clock.t))
    assert len(codes) == 10 and len(set(codes)) == 10 and all(re.fullmatch(r"[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}", c) for c in codes)
    assert svc.status(uid) == {"enabled": True, "enabled_at": clock.t, "recovery_codes_left": 10}
    with pytest.raises(tf.TwoFactorError):
        svc.begin_setup(uid, "budi")                                          # already on

    # stored encrypted, recovery codes only hashed
    row = db.query_one("SELECT totp_secret_enc, totp_pending_enc FROM users WHERE id = ?", (uid,))
    assert secret.encode() not in bytes(row["totp_secret_enc"]) and row["totp_pending_enc"] is None
    hashes = [r["code_hash"] for r in db.query("SELECT code_hash FROM recovery_codes WHERE user_id = ?", (uid,))]
    assert not any(c.replace("-", "") in h for c in codes for h in hashes)

    # the code used for enrolment cannot be replayed; the next step's code works once
    assert svc.verify(uid, tf.totp(secret, clock.t)) is None
    clock.t += 30
    assert svc.verify(uid, tf.totp(secret, clock.t)) == "totp"
    assert svc.verify(uid, tf.totp(secret, clock.t)) is None
    # recovery code: accepted in any case/format once
    assert svc.verify(uid, codes[0].upper().replace("-", " "), "10.0.0.9") == "recovery"
    assert svc.verify(uid, codes[0]) is None
    assert svc.status(uid)["recovery_codes_left"] == 9
    assert db.query_one("SELECT used_ip FROM recovery_codes WHERE used_at IS NOT NULL")["used_ip"] == "10.0.0.9"
    new = svc.regenerate_recovery(uid)
    assert svc.verify(uid, codes[1]) is None and svc.verify(uid, new[0]) == "recovery"
    svc.disable(uid)
    assert not svc.enabled(uid) and svc.status(uid)["recovery_codes_left"] == 0
    assert db.query_one("SELECT COUNT(*) n FROM recovery_codes")["n"] == 0


def test_pending_setup_expires_and_challenge_rules(tmp_path):
    db, auth, svc, clock, user = _service(tmp_path)
    s = svc.begin_setup(user["id"], "budi")["secret"]
    clock.t += tf.PENDING_TTL + 1
    with pytest.raises(tf.TwoFactorError, match="expired"):
        svc.confirm_setup(user["id"], tf.totp(s, clock.t))
    tok = svc.create_challenge(user, "10.0.0.5", "ua")
    assert svc.take_challenge(tok, "10.0.0.6") is None                       # bound to the client IP
    for left in range(tf.CHALLENGE_TRIES - 1, -1, -1):
        assert svc.take_challenge(tok, "10.0.0.5")["tries_left"] == left
    assert svc.take_challenge(tok, "10.0.0.5") is None                       # tries used up
    tok = svc.create_challenge(user, "10.0.0.5", "ua")
    tok2 = svc.create_challenge(user, "10.0.0.5", "ua")
    assert svc.take_challenge(tok, "10.0.0.5") is None                       # replaced by the newer login
    clock.t += tf.CHALLENGE_TTL + 1
    assert svc.take_challenge(tok2, "10.0.0.5") is None                      # expired


def test_password_step_does_not_reset_lockout(tmp_path):
    db, auth, svc, clock, user = _service(tmp_path)
    s = svc.begin_setup(user["id"], "budi")["secret"]
    svc.confirm_setup(user["id"], tf.totp(s, clock.t))
    from security.authentication import AuthError
    for i in range(auth.cfg.max_failed_attempts - 1):
        assert auth.authenticate("budi", PW, "10.0.0.5")["second_factor"] is True
        with pytest.raises(AuthError, match="bad_2fa"):
            auth.finish_second_factor(user["id"], False, "10.0.0.5")
    assert auth.authenticate("budi", PW, "10.0.0.5")["second_factor"] is True   # correct password: counter kept
    with pytest.raises(AuthError, match="locked"):
        auth.finish_second_factor(user["id"], False, "10.0.0.5")
    with pytest.raises(AuthError, match="locked"):
        auth.authenticate("budi", PW, "10.0.0.5")
    reasons = [r["reason"] for r in auth.login_history(user["id"])]
    assert reasons.count("bad_2fa") == auth.cfg.max_failed_attempts - 1 and "ok" not in reasons


def test_two_step_login_api(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        login(client, app)                                                   # admin
        app.state.auth.create_user("budi", PW, "operator")
        svc = app.state.two_factor
        clock = Clock(1_800_000_015.0)
        svc.clock = clock

    with TestClient(app) as budi:
        r = budi.post("/api/auth/login", json={"username": "budi", "password": PW})
        assert r.status_code == 200 and "user" in r.json()                  # no 2FA yet: normal login
        csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
        assert budi.get("/api/auth/2fa").json() == {"enabled": False, "enabled_at": None, "recovery_codes_left": 0}
        assert budi.post("/api/auth/2fa/setup", json={"password": "wrong-password-1"}, headers=csrf).status_code == 400
        setup = budi.post("/api/auth/2fa/setup", json={"password": PW}, headers=csrf)
        assert setup.status_code == 200 and setup.headers["cache-control"] == "no-store"
        secret = setup.json()["secret"]
        assert budi.post("/api/auth/2fa/enable", json={"code": "000000" if tf.totp(secret, clock.t) != "000000" else "111111"},
                         headers=csrf).status_code == 400
        en = budi.post("/api/auth/2fa/enable", json={"code": tf.totp(secret, clock.t)}, headers=csrf).json()
        codes = en["recovery_codes"]
        assert en["enabled"] and len(codes) == 10
        assert budi.post("/api/auth/logout", headers=csrf).status_code == 200

        # step 1: password -> challenge, no session cookie
        clock.t += 30
        r = budi.post("/api/auth/login", json={"username": "budi", "password": PW})
        body = r.json()
        assert body["two_factor_required"] and "user" not in body and "nexus_session" not in r.cookies
        assert budi.get("/api/auth/me").status_code == 401
        # wrong code
        bad = budi.post("/api/auth/login/2fa", json={"challenge": body["challenge"], "code": "000000" if tf.totp(secret, clock.t) != "000000" else "111111"})
        assert bad.status_code == 401 and "4 tries left" in bad.json()["detail"]
        # right code -> session
        ok = budi.post("/api/auth/login/2fa", json={"challenge": body["challenge"], "code": tf.totp(secret, clock.t)})
        assert ok.status_code == 200 and ok.json()["user"]["username"] == "budi"
        assert budi.get("/api/auth/me").status_code == 200
        # the challenge is single use
        assert budi.post("/api/auth/login/2fa", json={"challenge": body["challenge"], "code": tf.totp(secret, clock.t)}).status_code == 401
        csrf = {"X-CSRF-Token": ok.json()["csrf_token"]}
        budi.post("/api/auth/logout", headers=csrf)

        # same code again (replay within the same 30 s) is refused
        ch = budi.post("/api/auth/login", json={"username": "budi", "password": PW}).json()["challenge"]
        assert budi.post("/api/auth/login/2fa", json={"challenge": ch, "code": tf.totp(secret, clock.t)}).status_code == 401
        # recovery code works, reports what is left, raises a security notification
        rc = budi.post("/api/auth/login/2fa", json={"challenge": ch, "code": codes[0]})
        assert rc.status_code == 200 and rc.json()["recovery_codes_left"] == 9
        csrf = {"X-CSRF-Token": rc.json()["csrf_token"]}

        # disabling needs password AND a code
        assert budi.post("/api/auth/2fa/disable", json={"password": PW, "code": "123456"}, headers=csrf).status_code == 400
        assert budi.post("/api/auth/2fa/recovery-codes", json={"password": PW, "code": codes[1]}, headers=csrf).status_code == 200
        assert budi.get("/api/auth/2fa").json()["recovery_codes_left"] == 10

    audit = [(a["action"], a["success"]) for a in app.state.engine.db.query("SELECT action, success FROM audit_logs ORDER BY id")]
    for action in ("auth.2fa_setup", "auth.2fa_enable", "auth.2fa_recovery_codes"):
        assert (action, 1) in audit
    assert ("auth.2fa_disable", 0) in audit
    hist = [r["reason"] for r in app.state.auth.login_history()]
    assert "ok_recovery_code" in hist and "bad_2fa" in hist

    # admin resets 2FA (lost phone); a viewer may not; admin cannot reset own via this route
    with TestClient(app) as admin:
        login(admin, app)
        uid = next(u["id"] for u in admin.get("/api/users").json() if u["username"] == "budi")
        assert next(u for u in admin.get("/api/users").json() if u["username"] == "budi")["two_factor"] is True
        me = admin.get("/api/auth/me").json()["user"]["id"]
        assert admin.delete(f"/api/users/{me}/2fa").status_code == 400
        assert admin.delete(f"/api/users/{uid}/2fa").status_code == 200
        assert next(u for u in admin.get("/api/users").json() if u["username"] == "budi")["two_factor"] is False
    with TestClient(app) as viewer:
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.delete(f"/api/users/{uid}/2fa").status_code == 403
    with TestClient(app) as budi:
        assert "user" in budi.post("/api/auth/login", json={"username": "budi", "password": PW}).json()   # 1 step again
    assert any(n["title"] == "Login memakai kode cadangan 2FA" for n in
               app.state.engine.db.query("SELECT title FROM notifications"))


def test_cli_reset_2fa(settings, monkeypatch, capsys):
    from security import manage
    from app import create_app
    app = create_app(settings)
    with TestClient(app):
        u = app.state.auth.create_user("budi", PW, "operator")
        s = app.state.two_factor.begin_setup(u["id"], "budi")["secret"]
        import time
        app.state.two_factor.confirm_setup(u["id"], tf.totp(s, time.time()))
        assert app.state.two_factor.enabled(u["id"])
    monkeypatch.setattr(manage, "load_settings", lambda: settings)
    assert manage.main(["reset-2fa", "budi"]) == 0
    assert "removed" in capsys.readouterr().out
    assert not app.state.two_factor.enabled(u["id"])
