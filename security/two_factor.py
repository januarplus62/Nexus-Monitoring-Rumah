"""Two-factor authentication (TOTP, RFC 6238) with one-time recovery codes.

- Secrets are random 160-bit values, stored only AES-256-GCM encrypted (purpose-bound), never logged.
- Codes: 6 digits, 30 s steps, ±1 step accepted for clock drift; a step that was used once is never accepted again
  (replay protection via users.totp_last_step).
- Recovery codes: 10 random codes of 60 bits, shown once, stored as SHA-256 hashes, each usable once.
- Login is two steps: the password step returns a short-lived challenge (5 min, 5 tries, bound to the client IP)
  instead of a session; only a valid code turns the challenge into a session.
Implemented with the standard library (hmac/hashlib/base64) so no extra dependency is needed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from typing import Any
from urllib.parse import quote

from database.database import Database
from security.encryption import Cipher

STEP = 30
DIGITS = 6
DRIFT_STEPS = 1
PURPOSE = "totp-secret"
RECOVERY_COUNT = 10
CHALLENGE_TTL = 300
CHALLENGE_TRIES = 5
PENDING_TTL = 900
ISSUER = "NEXUS"
_B32 = "abcdefghijklmnopqrstuvwxyz234567"


class TwoFactorError(ValueError):
    pass


# ------------------------------------------------------------------ RFC 4226 / 6238
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.upper().replace(" ", "")
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(secret_b32: str, counter: int, digits: int = DIGITS) -> str:
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32: str, at: float, digits: int = DIGITS) -> str:
    return hotp(secret_b32, int(at // STEP), digits)


def match_step(secret_b32: str, code: str, at: float, after_step: int | None = None) -> int | None:
    """The time step the code belongs to (within ±DRIFT_STEPS), or None. Steps <= after_step are refused (replay)."""
    code = "".join(ch for ch in (code or "") if not ch.isspace())
    if len(code) != DIGITS or not code.isdigit():
        return None
    now = int(at // STEP)
    for step in range(now - DRIFT_STEPS, now + DRIFT_STEPS + 1):
        if after_step is not None and step <= after_step:
            continue
        if hmac.compare_digest(hotp(secret_b32, step), code):
            return step
    return None


def otpauth_uri(secret_b32: str, account: str, issuer: str = ISSUER) -> str:
    label = quote(f"{issuer}:{account}", safe=":@")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")


def qr_svg(text: str, scale: int = 5, border: int = 4) -> str:
    """Compact SVG QR code (one path), generated locally with reportlab's encoder: the secret never leaves the server."""
    from reportlab.graphics.barcode.qr import QrCodeWidget
    w = QrCodeWidget(text, barLevel="M")
    w.qr.make()
    mods = w.qr.modules
    n = len(mods)
    size = (n + 2 * border) * scale
    d = []
    for r, row in enumerate(mods):
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                d.append(f"M{(start + border) * scale},{(r + border) * scale}h{(c - start) * scale}v{scale}h-{(c - start) * scale}z")
            else:
                c += 1
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
            f'shape-rendering="crispEdges" role="img" aria-label="Kode QR 2FA"><rect width="100%" height="100%" fill="#fff"/>'
            f'<path fill="#000" d="{"".join(d)}"/></svg>')


def new_recovery_code() -> str:
    raw = "".join(secrets.choice(_B32) for _ in range(12))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def _norm_recovery(code: str) -> str:
    return "".join(ch for ch in (code or "").lower() if ch in _B32)


def _hash_recovery(user_id: int, code: str) -> str:
    return hashlib.sha256(f"nexus-recovery:{user_id}:{_norm_recovery(code)}".encode()).hexdigest()


# ------------------------------------------------------------------ service
class TwoFactorService:
    def __init__(self, db: Database, cipher: Cipher, clock=time.time) -> None:
        self.db = db
        self.cipher = cipher
        self.clock = clock
        self._challenges: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------ status
    def status(self, user_id: int) -> dict[str, Any]:
        row = self.db.query_one("SELECT totp_enabled, totp_enabled_at, totp_pending_at FROM users WHERE id = ?", (user_id,))
        if not row:
            raise LookupError(f"user {user_id} not found")
        left = self.db.query_one("SELECT COUNT(*) n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user_id,))["n"]
        return {"enabled": bool(row["totp_enabled"]), "enabled_at": row["totp_enabled_at"],
                "recovery_codes_left": left if row["totp_enabled"] else 0}

    def enabled(self, user_id: int) -> bool:
        row = self.db.query_one("SELECT totp_enabled FROM users WHERE id = ?", (user_id,))
        return bool(row and row["totp_enabled"])

    def enabled_map(self) -> dict[int, bool]:
        return {r["id"]: bool(r["totp_enabled"]) for r in self.db.query("SELECT id, totp_enabled FROM users")}

    # ------------------------------------------------------------ enrolment
    def begin_setup(self, user_id: int, username: str) -> dict[str, Any]:
        """New pending secret (replaces an unfinished one). 2FA stays as it is until confirm_setup succeeds."""
        if self.enabled(user_id):
            raise TwoFactorError("two-factor authentication is already enabled; disable it first")
        secret = new_secret()
        self.db.execute("UPDATE users SET totp_pending_enc = ?, totp_pending_at = ? WHERE id = ?",
                        (self.cipher.encrypt(secret, f"{PURPOSE}:{user_id}"), self.clock(), user_id))
        uri = otpauth_uri(secret, username)
        return {"secret": secret, "uri": uri, "qr_svg": qr_svg(uri), "expires_in": PENDING_TTL}

    def confirm_setup(self, user_id: int, code: str) -> list[str]:
        row = self.db.query_one("SELECT totp_pending_enc, totp_pending_at, totp_enabled FROM users WHERE id = ?", (user_id,))
        if not row or not row["totp_pending_enc"] or self.clock() - (row["totp_pending_at"] or 0) > PENDING_TTL:
            raise TwoFactorError("no pending setup (or it expired after 15 minutes); start again")
        if row["totp_enabled"]:
            raise TwoFactorError("two-factor authentication is already enabled")
        secret = self.cipher.decrypt_str(row["totp_pending_enc"], f"{PURPOSE}:{user_id}")
        step = match_step(secret, code, self.clock())
        if step is None:
            raise TwoFactorError("the code is not correct; check the phone's clock and try the newest code")
        codes = [new_recovery_code() for _ in range(RECOVERY_COUNT)]
        now = self.clock()
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_enabled_at = ?, totp_last_step = ?,"
                         " totp_pending_enc = NULL, totp_pending_at = NULL, updated_at = ? WHERE id = ?",
                         (self.cipher.encrypt(secret, f"{PURPOSE}:{user_id}"), now, step, now, user_id))
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany("INSERT INTO recovery_codes(user_id, code_hash, created_at) VALUES (?,?,?)",
                             [(user_id, _hash_recovery(user_id, c), now) for c in codes])
        return codes

    def regenerate_recovery(self, user_id: int) -> list[str]:
        if not self.enabled(user_id):
            raise TwoFactorError("two-factor authentication is not enabled")
        codes = [new_recovery_code() for _ in range(RECOVERY_COUNT)]
        now = self.clock()
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany("INSERT INTO recovery_codes(user_id, code_hash, created_at) VALUES (?,?,?)",
                             [(user_id, _hash_recovery(user_id, c), now) for c in codes])
        return codes

    def disable(self, user_id: int) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_enabled_at = NULL,"
                         " totp_last_step = NULL, totp_pending_enc = NULL, totp_pending_at = NULL, updated_at = ?"
                         " WHERE id = ?", (self.clock(), user_id))
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))

    # ------------------------------------------------------------ verification
    def verify(self, user_id: int, code: str, client_ip: str | None = None) -> str | None:
        """Check a TOTP code or a recovery code. Returns "totp" / "recovery" on success, None otherwise.
        A successful TOTP step is recorded so the same code cannot be used again; a recovery code is consumed."""
        row = self.db.query_one("SELECT totp_secret_enc, totp_enabled, totp_last_step FROM users WHERE id = ?", (user_id,))
        if not row or not row["totp_enabled"] or not row["totp_secret_enc"]:
            return None
        cleaned = "".join(ch for ch in (code or "") if not ch.isspace())
        if cleaned.isdigit():
            secret = self.cipher.decrypt_str(row["totp_secret_enc"], f"{PURPOSE}:{user_id}")
            step = match_step(secret, cleaned, self.clock(), after_step=row["totp_last_step"])
            if step is None:
                return None
            # compare-and-set: two parallel requests with the same code cannot both succeed
            with self.db.transaction() as conn:
                n = conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?"
                                 " AND (totp_last_step IS NULL OR totp_last_step < ?)", (step, user_id, step)).rowcount
            return "totp" if n == 1 else None
        if len(_norm_recovery(cleaned)) != 12:
            return None
        with self.db.transaction() as conn:
            n = conn.execute("UPDATE recovery_codes SET used_at = ?, used_ip = ? WHERE user_id = ? AND code_hash = ?"
                             " AND used_at IS NULL", (self.clock(), client_ip, user_id, _hash_recovery(user_id, cleaned))).rowcount
        return "recovery" if n == 1 else None

    # ------------------------------------------------------------ login challenge
    def create_challenge(self, user: dict[str, Any], client_ip: str | None, user_agent: str | None) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self._lock:
            for k in [k for k, v in self._challenges.items() if v["expires"] < now]:
                del self._challenges[k]
            # one open challenge per user: a new password login replaces the previous one
            for k in [k for k, v in self._challenges.items() if v["user"]["id"] == user["id"]]:
                del self._challenges[k]
            self._challenges[hashlib.sha256(token.encode()).hexdigest()] = {
                "user": user, "ip": client_ip, "ua": user_agent, "expires": now + CHALLENGE_TTL, "tries": 0}
        return token

    def take_challenge(self, token: str, client_ip: str | None) -> dict[str, Any] | None:
        """The pending login for this challenge (counts a try), or None if unknown/expired/used up/other IP."""
        key = hashlib.sha256((token or "").encode()).hexdigest()
        with self._lock:
            ch = self._challenges.get(key)
            if ch and ch["expires"] < self.clock():
                del self._challenges[key]
                ch = None
            if not ch or ch["ip"] != client_ip:
                return None
            ch["tries"] += 1
            if ch["tries"] > CHALLENGE_TRIES:
                del self._challenges[key]
                return None
            return {**ch, "key": key, "tries_left": CHALLENGE_TRIES - ch["tries"]}

    def finish_challenge(self, key: str) -> None:
        with self._lock:
            self._challenges.pop(key, None)
