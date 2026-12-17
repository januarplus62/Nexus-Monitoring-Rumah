"""Application authentication (separate from network/VPN authentication:
being on the LAN or the tailnet grants nothing by itself).

* Passwords: Argon2id, automatic rehash when parameters change.
* Login: per-account lockout after repeated failures, per-IP and per-username
  rate limits, constant work for unknown users, login history.
* Sessions: random 256-bit token in an HttpOnly cookie; only its SHA-256 is
  stored. Idle and absolute expiry. Each session has its own CSRF token.
* API tokens: for non-browser clients, shown once, stored hashed, optional
  lower role than the owner (least privilege), expiry and revocation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from database.database import Database
from security.rate_limit import RateLimiter

log = logging.getLogger("nexus.auth")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD = 12
MAX_PASSWORD = 256
TOKEN_PREFIX = "nxs_"
LAST_TOUCH_MAX = 1000          # bound of the in-memory "session refreshed at" cache (pruned when exceeded)
COMMON_PASSWORDS = {
    "password1234", "123456789012", "qwertyuiop12", "administrator", "admin1234567", "passwordpassword",
    "letmein12345", "welcome12345", "iloveyou1234", "1q2w3e4r5t6y", "qwerty123456", "abc123456789",
}


class AuthError(Exception):
    """Login failed. `reason` is for logs/history only; clients get a generic message."""

    def __init__(self, reason: str, retry_after: int = 0) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


class PolicyError(ValueError):
    pass


@dataclass
class Principal:
    user_id: int
    username: str
    role: str
    permissions: frozenset[str]
    auth: str                      # "session" | "token"
    session_id: int | None = None
    token_id: int | None = None
    csrf_hash: str | None = None
    must_change_password: bool = False

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def public(self) -> dict[str, Any]:
        return {"id": self.user_id, "username": self.username, "role": self.role,
                "permissions": sorted(self.permissions), "auth": self.auth,
                "must_change_password": self.must_change_password}


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def check_password_policy(password: str, username: str | None = None) -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise PolicyError(f"password must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise PolicyError(f"password must be at most {MAX_PASSWORD} characters")
    if username and username.lower() in password.lower():
        raise PolicyError("password must not contain the username")
    if password.lower() in COMMON_PASSWORDS or len(set(password)) < 5:
        raise PolicyError("password is too common or too repetitive")


@dataclass
class AuthConfig:
    argon2_time_cost: int = 2
    argon2_memory_kib: int = 47104      # 46 MiB
    argon2_parallelism: int = 1
    session_idle_seconds: int = 1800
    session_absolute_seconds: int = 12 * 3600
    max_failed_attempts: int = 5
    lockout_seconds: int = 900
    login_ip_limit: int = 20            # attempts per IP per window
    login_user_limit: int = 10          # attempts per username per window (covers unknown names)
    login_window_seconds: int = 300
    token_default_days: int = 90
    max_sessions_per_user: int = 10


class AuthService:
    def __init__(self, db: Database, config: AuthConfig | None = None, csrf_key: bytes | None = None) -> None:
        self.db = db
        self.cfg = config or AuthConfig()
        # CSRF token = HMAC(csrf_key, session token): reproducible for the page, useless to other sites
        self._csrf_key = csrf_key or secrets.token_bytes(32)
        self.hasher = PasswordHasher(time_cost=self.cfg.argon2_time_cost, memory_cost=self.cfg.argon2_memory_kib,
                                     parallelism=self.cfg.argon2_parallelism, type=Type.ID)
        # cap concurrent hashing so a login flood cannot exhaust RAM (46 MiB each)
        self._hash_slots = threading.BoundedSemaphore(2)
        self._dummy_hash = self.hasher.hash(secrets.token_hex(16))
        self.ip_limiter = RateLimiter(self.cfg.login_ip_limit, self.cfg.login_window_seconds)
        self.user_limiter = RateLimiter(self.cfg.login_user_limit, self.cfg.login_window_seconds)
        self._last_touch: dict[int, float] = {}
        # user_id -> True when the account has a second factor (set by app.py; None = no 2FA support wired)
        self.second_factor = None

    # ------------------------------------------------------------ passwords
    def hash_password(self, password: str) -> str:
        with self._hash_slots:
            return self.hasher.hash(password)

    def _verify(self, stored: str, password: str) -> bool:
        with self._hash_slots:
            try:
                return self.hasher.verify(stored, password)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False

    # ------------------------------------------------------------ users
    def _role_id(self, role: str) -> int:
        row = self.db.query_one("SELECT id FROM roles WHERE name = ?", (role,))
        if not row:
            raise PolicyError(f"unknown role: {role}")
        return row["id"]

    def user_count(self) -> int:
        return self.db.query_one("SELECT COUNT(*) n FROM users")["n"]

    def create_user(self, username: str, password: str, role: str = "viewer",
                    must_change_password: bool = False) -> dict[str, Any]:
        if not USERNAME_RE.match(username or ""):
            raise PolicyError("username must be 3-32 characters: letters, digits, _ . -")
        check_password_policy(password, username)
        role_id = self._role_id(role)
        if self.db.query_one("SELECT 1 FROM users WHERE username = ?", (username,)):
            raise PolicyError("username already exists")
        now = time.time()
        uid = self.db.execute(
            "INSERT INTO users(username, password_hash, role_id, must_change_password, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?)", (username, self.hash_password(password), role_id, int(must_change_password), now, now))
        return self.get_user(uid)

    def get_user(self, user_id: int) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT u.id, u.username, r.name AS role, u.is_active, u.must_change_password, u.failed_attempts,"
            " u.locked_until, u.last_login, u.created_at, u.updated_at, u.totp_enabled FROM users u JOIN roles r ON r.id = u.role_id"
            " WHERE u.id = ?", (user_id,))
        if not row:
            raise LookupError(f"user {user_id} not found")
        row["is_active"] = bool(row["is_active"])
        row["must_change_password"] = bool(row["must_change_password"])
        row["two_factor"] = bool(row.pop("totp_enabled"))
        row["locked"] = bool(row["locked_until"] and row["locked_until"] > time.time())
        return row

    def list_users(self) -> list[dict[str, Any]]:
        return [self.get_user(r["id"]) for r in self.db.query("SELECT id FROM users ORDER BY username")]

    def _active_admins(self, exclude: int | None = None) -> int:
        return self.db.query_one(
            "SELECT COUNT(*) n FROM users u JOIN roles r ON r.id = u.role_id WHERE r.name = 'admin' AND u.is_active = 1"
            " AND u.id != ?", (exclude or -1,))["n"]

    def update_user(self, user_id: int, *, role: str | None = None, is_active: bool | None = None,
                    unlock: bool = False) -> dict[str, Any]:
        user = self.get_user(user_id)
        updates: dict[str, Any] = {}
        demoting = role is not None and role != "admin" and user["role"] == "admin"
        disabling = is_active is False and user["role"] == "admin"
        if (demoting or disabling) and self._active_admins(exclude=user_id) == 0:
            raise PolicyError("cannot remove or disable the last active administrator")
        if role is not None:
            updates["role_id"] = self._role_id(role)
        if is_active is not None:
            updates["is_active"] = int(is_active)
        if unlock:
            updates.update(failed_attempts=0, locked_until=None)
        if not updates:
            raise PolicyError("no changes supplied")
        updates["updated_at"] = time.time()
        with self.db.transaction() as conn:
            conn.execute(f"UPDATE users SET {', '.join(f'{k} = ?' for k in updates)} WHERE id = ?",
                         [*updates.values(), user_id])
            if is_active is False or (role is not None and role != user["role"]):
                # privileges changed: end sessions and revoke tokens (a token must never outrank its owner)
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
                conn.execute("UPDATE api_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))
        return self.get_user(user_id)

    def delete_user(self, user_id: int) -> dict[str, Any]:
        user = self.get_user(user_id)
        if user["role"] == "admin" and self._active_admins(exclude=user_id) == 0:
            raise PolicyError("cannot delete the last active administrator")
        self.db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return user

    def set_password(self, user_id: int, new_password: str, *, current_password: str | None = None,
                     keep_session_id: int | None = None, must_change: bool = False) -> None:
        row = self.db.query_one("SELECT username, password_hash FROM users WHERE id = ?", (user_id,))
        if not row:
            raise LookupError(f"user {user_id} not found")
        if current_password is not None and not self._verify(row["password_hash"], current_password):
            raise PolicyError("current password is incorrect")
        check_password_policy(new_password, row["username"])
        if self._verify(row["password_hash"], new_password):
            raise PolicyError("new password must differ from the current one")
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET password_hash = ?, must_change_password = ?, failed_attempts = 0,"
                         " locked_until = NULL, updated_at = ? WHERE id = ?",
                         (self.hash_password(new_password), int(must_change), time.time(), user_id))
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
                         (user_id, keep_session_id or -1))

    # ------------------------------------------------------------ login
    def _history(self, username: str, user_id: int | None, ip: str | None, ua: str | None, ok: bool, reason: str) -> None:
        self.db.execute("INSERT INTO login_history(ts, user_id, username, client_ip, user_agent, success, reason)"
                        " VALUES (?,?,?,?,?,?,?)", (time.time(), user_id, username[:64], ip, (ua or "")[:256], int(ok), reason))

    def _record_failure(self, user_id: int, now: float) -> float | None:
        """Count one failed attempt atomically; returns locked_until when this attempt locks the account.
        The increment happens inside the database, so parallel wrong attempts are all counted (a read-modify-write
        from a row read earlier would let them overwrite each other)."""
        with self.db.transaction() as conn:
            rows = conn.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?"
                                " RETURNING failed_attempts", (user_id,)).fetchall()   # fetchall: statement done before COMMIT
            if not rows or rows[0][0] < self.cfg.max_failed_attempts:
                return None
            locked_until = now + self.cfg.lockout_seconds
            conn.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?", (locked_until, user_id))
            return locked_until

    def authenticate(self, username: str, password: str, client_ip: str | None = None,
                     user_agent: str | None = None) -> dict[str, Any]:
        """Verify credentials. Raises AuthError. Returns the user row on success."""
        uname = (username or "").strip()[:64]
        ip_key, user_key = f"ip:{client_ip}", f"user:{uname.lower()}"
        if self.ip_limiter.blocked(ip_key) or self.user_limiter.blocked(user_key):
            retry = max(self.ip_limiter.retry_after(ip_key), self.user_limiter.retry_after(user_key))
            self._history(uname, None, client_ip, user_agent, False, "rate_limited")
            raise AuthError("rate_limited", retry)
        self.ip_limiter.hit(ip_key)
        self.user_limiter.hit(user_key)

        row = self.db.query_one(
            "SELECT u.*, r.name AS role FROM users u JOIN roles r ON r.id = u.role_id WHERE u.username = ?", (uname,))
        now = time.time()
        if row is None:
            self._verify(self._dummy_hash, password or "")  # same work as a real check
            self._history(uname, None, client_ip, user_agent, False, "bad_credentials")
            raise AuthError("bad_credentials")
        if row["locked_until"] and row["locked_until"] > now:
            self._verify(self._dummy_hash, password or "")
            self._history(uname, row["id"], client_ip, user_agent, False, "locked")
            raise AuthError("locked", int(row["locked_until"] - now) + 1)
        if not self._verify(row["password_hash"], password or ""):
            locked_until = self._record_failure(row["id"], now)
            self._history(uname, row["id"], client_ip, user_agent, False, "locked" if locked_until else "bad_credentials")
            raise AuthError("locked" if locked_until else "bad_credentials",
                            self.cfg.lockout_seconds if locked_until else 0)
        if not row["is_active"]:
            self._history(uname, row["id"], client_ip, user_agent, False, "disabled")
            raise AuthError("disabled")
        rehash = self.hasher.check_needs_rehash(row["password_hash"])
        if self.second_factor and self.second_factor(row["id"]):
            # password correct, login not complete: failure counters are reset only after the second factor,
            # so guessing codes still ends in the normal lockout
            if rehash:
                self.db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (self.hash_password(password), row["id"]))
            return {"id": row["id"], "username": row["username"], "role": row["role"], "second_factor": True}
        updates = {"failed_attempts": 0, "locked_until": None, "last_login": now}
        if rehash:
            updates["password_hash"] = self.hash_password(password)
        self.db.execute(f"UPDATE users SET {', '.join(f'{k} = ?' for k in updates)} WHERE id = ?",
                        [*updates.values(), row["id"]])
        self.user_limiter.reset(user_key)
        self._history(uname, row["id"], client_ip, user_agent, True, "ok")
        return {"id": row["id"], "username": row["username"], "role": row["role"]}

    def finish_second_factor(self, user_id: int, ok: bool, client_ip: str | None = None, user_agent: str | None = None,
                             method: str = "totp") -> dict[str, Any]:
        """Second login step result. Success completes the login (counters reset, history "ok"); a wrong code counts
        as a failed attempt toward the account lockout. Raises AuthError when the login must not complete."""
        row = self.db.query_one("SELECT u.*, r.name AS role FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?",
                                (user_id,))
        if row is None:
            raise AuthError("bad_credentials")
        now = time.time()
        if row["locked_until"] and row["locked_until"] > now:
            self._history(row["username"], user_id, client_ip, user_agent, False, "locked")
            raise AuthError("locked", int(row["locked_until"] - now) + 1)
        if not row["is_active"]:
            self._history(row["username"], user_id, client_ip, user_agent, False, "disabled")
            raise AuthError("disabled")
        if not ok:
            locked_until = self._record_failure(user_id, now)
            self._history(row["username"], user_id, client_ip, user_agent, False, "locked" if locked_until else "bad_2fa")
            raise AuthError("locked" if locked_until else "bad_2fa", self.cfg.lockout_seconds if locked_until else 0)
        self.db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = ? WHERE id = ?", (now, user_id))
        self.user_limiter.reset(f"user:{row['username'].lower()}")
        self._history(row["username"], user_id, client_ip, user_agent, True, "ok" if method == "totp" else "ok_recovery_code")
        return {"id": row["id"], "username": row["username"], "role": row["role"]}

    def verify_password(self, user_id: int, password: str) -> bool:
        row = self.db.query_one("SELECT password_hash FROM users WHERE id = ?", (user_id,))
        return bool(row) and self._verify(row["password_hash"], password or "")

    def is_new_location(self, user_id: int, client_ip: str | None) -> bool:
        """True if this successful login is the first one from this IP while the user has logged in successfully
        from another address before (a user's very first login is not a "new location")."""
        r = self.db.query_one("SELECT COUNT(*) total, SUM(client_ip IS ?) here FROM login_history"
                              " WHERE user_id = ? AND success = 1", (client_ip, user_id))
        return (r["here"] or 0) <= 1 and (r["total"] or 0) > (r["here"] or 0)

    def login_history(self, user_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        if user_id is None:
            return self.db.query("SELECT * FROM login_history ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
        return self.db.query("SELECT * FROM login_history WHERE user_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
                             (user_id, limit))

    def failed_logins_since(self, since: float) -> dict[str, int]:
        rows = self.db.query("SELECT client_ip, COUNT(*) n FROM login_history WHERE success = 0 AND ts >= ?"
                             " GROUP BY client_ip", (since,))
        return {r["client_ip"] or "-": r["n"] for r in rows}

    # ------------------------------------------------------------ sessions
    def csrf_for(self, session_token: str) -> str:
        return hmac.new(self._csrf_key, session_token.encode(), hashlib.sha256).hexdigest()

    def create_session(self, user_id: int, client_ip: str | None, user_agent: str | None) -> tuple[str, str, int]:
        token = secrets.token_urlsafe(32)
        csrf = self.csrf_for(token)
        now = time.time()
        with self.db.transaction() as conn:
            sid = conn.execute(
                "INSERT INTO sessions(token_hash, csrf_hash, user_id, created_at, last_seen, expires_at, client_ip,"
                " user_agent) VALUES (?,?,?,?,?,?,?,?)",
                (sha256(token), sha256(csrf), user_id, now, now, now + self.cfg.session_absolute_seconds, client_ip,
                 (user_agent or "")[:256])).lastrowid
            # keep only the newest N active sessions per user
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0 AND id NOT IN ("
                         " SELECT id FROM sessions WHERE user_id = ? AND revoked = 0 ORDER BY created_at DESC LIMIT ?)",
                         (user_id, user_id, self.cfg.max_sessions_per_user))
        return token, csrf, sid

    def _principal(self, row: dict[str, Any], auth: str, **kw) -> Principal:
        return Principal(user_id=row["user_id"], username=row["username"], role=row["role"],
                         permissions=frozenset(json.loads(row["permissions"])), auth=auth,
                         must_change_password=bool(row.get("must_change_password")), **kw)

    def resolve_session(self, token: str | None) -> Principal | None:
        if not token or len(token) > 128:
            return None
        row = self.db.query_one(
            "SELECT s.id AS sid, s.user_id, s.csrf_hash, s.last_seen, s.expires_at, u.username, u.is_active,"
            " u.must_change_password, r.name AS role, r.permissions FROM sessions s JOIN users u ON u.id = s.user_id"
            " JOIN roles r ON r.id = u.role_id WHERE s.token_hash = ? AND s.revoked = 0", (sha256(token),))
        now = time.time()
        if not row or not row["is_active"]:
            return None
        if now > row["expires_at"] or now - row["last_seen"] > self.cfg.session_idle_seconds:
            self.db.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (row["sid"],))
            return None
        if now - self._last_touch.get(row["sid"], 0) > 60:  # limit writes: refresh idle timer once a minute
            self.db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, row["sid"]))
            self._last_touch[row["sid"]] = now
            if len(self._last_touch) > LAST_TOUCH_MAX:
                self._prune_last_touch(now)
        return self._principal(row, "session", session_id=row["sid"], csrf_hash=row["csrf_hash"])

    @staticmethod
    def csrf_valid(principal: Principal, csrf_token: str | None) -> bool:
        if principal.auth != "session":
            return True
        if not csrf_token or not principal.csrf_hash:
            return False
        return hmac.compare_digest(sha256(csrf_token), principal.csrf_hash)

    def revoke_session(self, session_id: int, user_id: int | None = None) -> bool:
        if user_id is None:
            return bool(self.db.execute("UPDATE sessions SET revoked = 1 WHERE id = ? AND revoked = 0", (session_id,)))
        return bool(self.db.execute("UPDATE sessions SET revoked = 1 WHERE id = ? AND user_id = ? AND revoked = 0",
                                    (session_id, user_id)))

    def list_sessions(self, user_id: int | None = None) -> list[dict[str, Any]]:
        now = time.time()
        sql = ("SELECT s.id, s.user_id, u.username, s.created_at, s.last_seen, s.expires_at, s.client_ip, s.user_agent"
               " FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.revoked = 0 AND s.expires_at > ?"
               " AND s.last_seen > ?")
        params: list[Any] = [now, now - self.cfg.session_idle_seconds]
        if user_id is not None:
            sql += " AND s.user_id = ?"
            params.append(user_id)
        return self.db.query(sql + " ORDER BY s.last_seen DESC", params)

    def _prune_last_touch(self, now: float) -> None:
        """Forget refresh times older than the idle timeout: such a session is expired or will be written anyway."""
        for sid in [k for k, t in self._last_touch.items() if now - t > self.cfg.session_idle_seconds]:
            del self._last_touch[sid]

    def purge_sessions(self) -> int:
        self._prune_last_touch(time.time())
        cutoff = time.time() - 7 * 86400
        return self.db.execute("DELETE FROM sessions WHERE (revoked = 1 OR expires_at < ?) AND last_seen < ?",
                               (time.time(), cutoff))

    # ------------------------------------------------------------ API tokens
    def create_token(self, user_id: int, name: str, role: str | None = None,
                     days: int | None = None) -> tuple[str, dict[str, Any]]:
        name = " ".join((name or "").split())
        if not 1 <= len(name) <= 64:
            raise PolicyError("token name must be 1-64 characters")
        owner = self.get_user(user_id)
        order = {"viewer": 0, "operator": 1, "admin": 2}
        role = role or owner["role"]
        if role not in order or order[role] > order[owner["role"]]:
            raise PolicyError("token role cannot exceed the owner's role")
        days = self.cfg.token_default_days if days is None else days
        if not 0 <= days <= 3650:
            raise PolicyError("days must be 0-3650 (0 = no expiry)")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = time.time()
        tid = self.db.execute(
            "INSERT INTO api_tokens(user_id, name, prefix, token_hash, role_id, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?)", (user_id, name, token[:10], sha256(token), self._role_id(role), now,
                                        now + days * 86400 if days else None))
        return token, self.get_token(tid)

    def get_token(self, token_id: int) -> dict[str, Any]:
        row = self.db.query_one("SELECT t.id, t.user_id, t.name, t.prefix, r.name AS role, t.created_at, t.expires_at,"
                                " t.last_used, t.last_ip, t.revoked FROM api_tokens t JOIN roles r ON r.id = t.role_id"
                                " WHERE t.id = ?", (token_id,))
        if not row:
            raise LookupError(f"token {token_id} not found")
        row["revoked"] = bool(row["revoked"])
        return row

    def list_tokens(self, user_id: int | None = None) -> list[dict[str, Any]]:
        ids = self.db.query("SELECT id FROM api_tokens" + (" WHERE user_id = ?" if user_id is not None else "") +
                            " ORDER BY created_at DESC", (user_id,) if user_id is not None else ())
        return [self.get_token(r["id"]) for r in ids]

    def revoke_token(self, token_id: int, user_id: int | None = None) -> bool:
        if user_id is None:
            return bool(self.db.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ? AND revoked = 0", (token_id,)))
        return bool(self.db.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ? AND user_id = ? AND revoked = 0",
                                    (token_id, user_id)))

    def resolve_token(self, token: str | None, client_ip: str | None = None) -> Principal | None:
        if not token or not token.startswith(TOKEN_PREFIX) or len(token) > 128:
            return None
        row = self.db.query_one(
            "SELECT t.id AS tid, t.user_id, t.expires_at, t.last_used, u.username, u.is_active, u.must_change_password,"
            " r.name AS role, r.permissions FROM api_tokens t JOIN users u ON u.id = t.user_id"
            " JOIN roles r ON r.id = t.role_id WHERE t.token_hash = ? AND t.revoked = 0", (sha256(token),))
        now = time.time()
        if not row or not row["is_active"] or (row["expires_at"] and now > row["expires_at"]):
            return None
        if now - (row["last_used"] or 0) > 60:
            self.db.execute("UPDATE api_tokens SET last_used = ?, last_ip = ? WHERE id = ?", (now, client_ip, row["tid"]))
        row["must_change_password"] = 0  # tokens are not interactive
        return self._principal(row, "token", token_id=row["tid"])
