"""NEXUS user administration CLI (run on the server; needs no running service).

  .venv/bin/python -m security.manage create-admin [--username admin]
  .venv/bin/python -m security.manage reset-password USERNAME
  .venv/bin/python -m security.manage unlock USERNAME
  .venv/bin/python -m security.manage list-users

Passwords are read with getpass (never echoed, never in shell history), or
from stdin with --password-stdin for automated installs.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import load_settings  # noqa: E402
from database.database import Database  # noqa: E402
from security.audit import AuditLog  # noqa: E402
from security.authentication import AuthService, PolicyError, check_password_policy  # noqa: E402


def _read_password(args, username: str) -> str:
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
        check_password_policy(pw, username)
        return pw
    for _ in range(3):
        pw = getpass.getpass("New password (min 12 characters): ")
        try:
            check_password_policy(pw, username)
        except PolicyError as exc:
            print(f"  rejected: {exc}", file=sys.stderr)
            continue
        if getpass.getpass("Repeat password: ") != pw:
            print("  passwords do not match", file=sys.stderr)
            continue
        return pw
    raise SystemExit("too many invalid attempts")


def _user_id(auth: AuthService, username: str) -> int:
    row = auth.db.query_one("SELECT id FROM users WHERE username = ?", (username,))
    if not row:
        raise SystemExit(f"user not found: {username}")
    return row["id"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="security.manage", description="NEXUS user administration")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin", help="create an administrator account")
    c.add_argument("--username", default="admin")
    c.add_argument("--password-stdin", action="store_true")
    r = sub.add_parser("reset-password", help="set a new password (user must change it at next login)")
    r.add_argument("username")
    r.add_argument("--password-stdin", action="store_true")
    u = sub.add_parser("unlock", help="clear a lockout")
    u.add_argument("username")
    f = sub.add_parser("reset-2fa", help="remove a user's two-factor authentication (lost phone and recovery codes)")
    f.add_argument("username")
    sub.add_parser("list-users")
    args = ap.parse_args(argv)

    settings = load_settings()
    settings.ensure_dirs()
    db = Database(settings.db_path)
    db.migrate()
    auth = AuthService(db)
    audit = AuditLog(db)

    try:
        if args.cmd == "create-admin":
            pw = _read_password(args, args.username)
            user = auth.create_user(args.username, pw, "admin")
            audit.record("user.create", target=f"user:{user['id']}", detail={"username": user["username"],
                         "role": "admin", "via": "cli"}, username="cli")
            print(f"administrator '{user['username']}' created")
        elif args.cmd == "reset-password":
            uid = _user_id(auth, args.username)
            pw = _read_password(args, args.username)
            auth.set_password(uid, pw, must_change=True)
            audit.record("user.password_reset", target=f"user:{uid}", detail={"via": "cli"}, username="cli")
            print(f"password reset for '{args.username}' (must be changed at next login; sessions revoked)")
        elif args.cmd == "unlock":
            uid = _user_id(auth, args.username)
            auth.update_user(uid, unlock=True)
            audit.record("user.update", target=f"user:{uid}", detail={"unlock": True, "via": "cli"}, username="cli")
            print(f"'{args.username}' unlocked")
        elif args.cmd == "reset-2fa":
            uid = _user_id(auth, args.username)
            with db.transaction() as conn:          # no key needed: the encrypted secret is simply removed
                conn.execute("UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_enabled_at = NULL,"
                             " totp_last_step = NULL, totp_pending_enc = NULL, totp_pending_at = NULL WHERE id = ?", (uid,))
                conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (uid,))
            audit.record("user.2fa_reset", target=f"user:{uid}", detail={"via": "cli"}, username="cli")
            print(f"two-factor authentication removed for '{args.username}' (enable it again in Settings & Akun)")
        elif args.cmd == "list-users":
            for u in auth.list_users():
                flags = [f for f, on in (("2fa", u["two_factor"]), ("disabled", not u["is_active"]), ("locked", u["locked"]),
                                         ("must-change-password", u["must_change_password"])) if on]
                print(f"{u['username']:20} {u['role']:9} {' '.join(flags)}")
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
