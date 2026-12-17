"""SQLite database engine: connections, migrations, transactions, backup,
retention and recovery.

Each call opens a short-lived connection (cheap in SQLite) so the class is safe
to use from worker threads (asyncio.to_thread). WAL mode allows concurrent
readers while one writer is active.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence

log = logging.getLogger("nexus.database")

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_MIGRATION_RE = re.compile(r"^(\d{3,})_[a-z0-9_]+\.sql$")

# table -> timestamp column, for retention
HISTORY_TABLES = {
    "device_history": "ts",
    "wifi_history": "ts",
    "traffic_history": "ts",
    "camera_history": "ts",
    "camera_uptime_slots": "slot",
    "remote_events": "ts",
    "connection_tests": "ts",
    "notification_deliveries": "created_at",
    "recovery_events": "ts",
    "serversec_ssh_events": "ts",
    "serversec_events": "ts",
    "serversec_bans": "ts",
    "serversec_conn_samples": "ts",
}
AUDIT_MIN_RETENTION_DAYS = 365


class DatabaseError(RuntimeError):
    pass


class Database:
    def __init__(self, path: Path, migrations_dir: Path = MIGRATIONS_DIR) -> None:
        self.path = Path(path)
        self.migrations_dir = migrations_dir

    # -- connections -------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new_file = not self.path.exists()
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA synchronous = NORMAL")
        if new_file:
            conn.execute("PRAGMA journal_mode = WAL")
            os.chmod(self.path, 0o600)
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE ... COMMIT, rolled back on any exception."""
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # -- convenience -------------------------------------------------------
    def query(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def query_one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> int:
        """Execute one write statement in its own transaction; returns lastrowid."""
        with self.transaction() as conn:
            cur = conn.execute(sql, params)
            return cur.lastrowid or cur.rowcount

    # -- migrations --------------------------------------------------------
    def _available_migrations(self) -> list[tuple[int, str, Path]]:
        found = []
        for p in sorted(self.migrations_dir.glob("*.sql")):
            m = _MIGRATION_RE.match(p.name)
            if not m:
                raise DatabaseError(f"invalid migration file name: {p.name}")
            found.append((int(m.group(1)), p.name, p))
        versions = [v for v, _, _ in found]
        if len(versions) != len(set(versions)):
            raise DatabaseError("duplicate migration version numbers")
        return found

    def applied_migrations(self) -> dict[int, dict[str, Any]]:
        with self.connection() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                " version INTEGER PRIMARY KEY, name TEXT NOT NULL,"
                " checksum TEXT NOT NULL, applied_at REAL NOT NULL)"
            )
            rows = conn.execute("SELECT * FROM schema_migrations").fetchall()
        return {r["version"]: dict(r) for r in rows}

    def migrate(self) -> list[str]:
        """Apply pending migrations in order, each atomically. Returns names applied."""
        applied = self.applied_migrations()
        done: list[str] = []
        for version, name, path in self._available_migrations():
            sql = path.read_text(encoding="utf-8")
            checksum = hashlib.sha256(sql.encode()).hexdigest()
            if version in applied:
                if applied[version]["checksum"] != checksum:
                    raise DatabaseError(f"migration {name} was modified after being applied")
                continue
            conn = self.connect()
            try:
                # executescript runs the whole script; explicit BEGIN/COMMIT makes it atomic
                conn.executescript(
                    "BEGIN IMMEDIATE;\n" + sql + "\n;"
                    f"INSERT INTO schema_migrations(version,name,checksum,applied_at) "
                    f"VALUES ({version}, '{name}', '{checksum}', {time.time()});\nCOMMIT;"
                )
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise DatabaseError(f"migration {name} failed: {exc}") from exc
            finally:
                conn.close()
            log.info("applied migration %s", name)
            done.append(name)
        return done

    def schema_version(self) -> int:
        applied = self.applied_migrations()
        return max(applied) if applied else 0

    # -- integrity, backup, recovery ----------------------------------------
    @staticmethod
    def check_file_integrity(path: Path) -> str:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return conn.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            conn.close()

    def integrity_check(self) -> str:
        with self.connection() as conn:
            return conn.execute("PRAGMA integrity_check").fetchone()[0]

    def backup(self, backup_dir: Path, keep: int = 7) -> Path:
        """Online backup via the SQLite backup API, verified, then pruned to `keep` files."""
        backup_dir = Path(backup_dir)
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_dir, 0o700)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        dest = backup_dir / f"nexus-{stamp}.db"
        n = 1
        while dest.exists():
            dest = backup_dir / f"nexus-{stamp}-{n}.db"
            n += 1
        src = self.connect()
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
            # backup files are standalone: no WAL/SHM side files
            dst.execute("PRAGMA journal_mode = DELETE")
        finally:
            dst.close()
            src.close()
        os.chmod(dest, 0o600)
        result = self.check_file_integrity(dest)
        if result != "ok":
            dest.unlink(missing_ok=True)
            raise DatabaseError(f"backup integrity check failed: {result}")
        backups = sorted(backup_dir.glob("nexus-*.db"), key=lambda p: p.stat().st_mtime)
        for old in backups[:-keep] if keep > 0 else []:
            old.unlink(missing_ok=True)
        log.info("database backup created", extra={"ctx": {"file": str(dest)}})
        return dest

    def restore(self, backup_file: Path, backup_dir: Path | None = None) -> Path | None:
        """Restore from a verified backup. The current DB is backed up first (if readable)."""
        backup_file = Path(backup_file)
        if not backup_file.is_file():
            raise DatabaseError(f"backup not found: {backup_file}")
        result = self.check_file_integrity(backup_file)
        if result != "ok":
            raise DatabaseError(f"backup is corrupt: {result}")
        safety = None
        if self.path.exists() and backup_dir is not None:
            try:
                safety = self.backup(backup_dir, keep=10_000)
            except (sqlite3.Error, DatabaseError) as exc:
                log.warning("pre-restore backup failed: %s", exc)
        src = sqlite3.connect(f"file:{backup_file}?mode=ro", uri=True)
        dst = self.connect()
        try:
            src.backup(dst)
        finally:
            src.close()
            dst.close()
        log.info("database restored", extra={"ctx": {"from": str(backup_file)}})
        return safety

    # -- retention ---------------------------------------------------------
    def purge_old(self, retention_days: int, now: float | None = None) -> dict[str, int]:
        if retention_days <= 0:
            raise ValueError("retention_days must be positive")
        now = now or time.time()
        cutoff = now - retention_days * 86400
        audit_cutoff = now - max(retention_days, AUDIT_MIN_RETENTION_DAYS) * 86400
        removed: dict[str, int] = {}
        with self.transaction() as conn:
            for table, col in HISTORY_TABLES.items():
                removed[table] = conn.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,)).rowcount
            removed["notifications"] = conn.execute(
                "DELETE FROM notifications WHERE is_read = 1 AND ts < ?", (cutoff,)).rowcount
            removed["audit_logs"] = conn.execute(
                "DELETE FROM audit_logs WHERE ts < ?", (audit_cutoff,)).rowcount
        return removed

    def stats(self) -> dict[str, Any]:
        with self.connection() as conn:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            counts = {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables}
            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        return {
            "path": str(self.path),
            "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "journal_mode": journal,
            "schema_version": self.schema_version(),
            "row_counts": counts,
        }
