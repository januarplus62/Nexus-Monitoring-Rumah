"""NEXUS database administration (used by scripts/install.sh and scripts/backup.sh).

    .venv/bin/python -m database.manage migrate          apply pending migrations
    .venv/bin/python -m database.manage backup [--dest DIR] [--keep N]
    .venv/bin/python -m database.manage check            integrity + schema version
    .venv/bin/python -m database.manage init-secrets     create the master key if missing
    .venv/bin/python -m database.manage restore FILE     restore a backup (NEXUS must be stopped first)

Run it as the NEXUS service user so new files get the right owner.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from config import ConfigError, load_settings
from database.database import Database, DatabaseError


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="database.manage", description="NEXUS database administration")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="create the database / apply pending migrations")
    b = sub.add_parser("backup", help="online, verified backup (SQLite backup API)")
    b.add_argument("--dest", type=Path, help="backup directory (default: backup_dir from the configuration)")
    b.add_argument("--keep", type=int, help="number of backups to keep (default: backup_keep)")
    sub.add_parser("check", help="integrity check and schema version")
    sub.add_parser("init-secrets", help="create the master encryption key if it does not exist")
    r = sub.add_parser("restore", help="restore a verified backup; the current database is backed up first")
    r.add_argument("file", type=Path)
    args = ap.parse_args(argv)
    try:
        settings = load_settings()
        settings.ensure_dirs()
        db = Database(settings.db_path)
        if args.cmd == "migrate":
            applied = db.migrate()
            print(f"database {settings.db_path}: schema version {db.schema_version()}"
                  + (f" (applied: {', '.join(applied)})" if applied else " (up to date)"))
        elif args.cmd == "backup":
            if not settings.db_path.exists():
                print(f"error: database {settings.db_path} does not exist", file=sys.stderr)
                return 1
            keep = settings.backup_keep if args.keep is None else args.keep
            if keep < 1:
                print("error: --keep must be at least 1", file=sys.stderr)
                return 1
            print(db.backup(args.dest or settings.backup_dir, keep=keep))
        elif args.cmd == "check":
            if not settings.db_path.exists():
                print(f"error: database {settings.db_path} does not exist", file=sys.stderr)
                return 1
            result = db.integrity_check()
            print(f"integrity: {result}; schema version: {db.schema_version()}")
            return 0 if result == "ok" else 1
        elif args.cmd == "init-secrets":
            from security.secrets import load_or_create_master_key
            load_or_create_master_key(settings.data_dir)
            print(f"master key present: {settings.data_dir / 'secrets' / 'master.key'} (back it up separately)")
        elif args.cmd == "restore":
            if _nexus_running(settings.host, settings.port):
                print("error: NEXUS is running — stop it first: sudo systemctl stop nexus", file=sys.stderr)
                return 1
            safety = db.restore(args.file, settings.backup_dir)
            applied = db.migrate()          # an older backup is brought to the current schema
            print(f"restored {args.file} -> {settings.db_path}; schema version {db.schema_version()}"
                  + (f" (migrated: {', '.join(applied)})" if applied else "")
                  + (f"; previous database saved as {safety}" if safety else ""))
    except (ConfigError, DatabaseError, OSError, RuntimeError) as exc:   # RuntimeError: SecretError
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def _nexus_running(host: str, port: int) -> bool:
    import urllib.request
    host = "127.0.0.1" if host in ("0.0.0.0", "", "*") else ("::1" if host == "::" else host)
    url = f"http://{'[' + host + ']' if ':' in host else host}:{port}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return bool(r.headers.get("X-Nexus-Instance"))
    except OSError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
