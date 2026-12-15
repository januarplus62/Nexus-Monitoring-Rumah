import sqlite3
import stat
import time

import pytest

from database.database import Database, DatabaseError
from database.models import REQUIRED_TABLES, SettingsRepo, TestResultRepo


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "nexus.db")
    d.migrate()
    return d


def test_migrate_creates_required_tables(db):
    names = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    missing = set(REQUIRED_TABLES) - names
    assert not missing, missing
    assert db.schema_version() >= 2
    assert db.query_one("PRAGMA journal_mode")["journal_mode"] == "wal"
    assert stat.S_IMODE(db.path.stat().st_mode) == 0o600


def test_migrate_is_idempotent_and_seeds(db):
    assert db.migrate() == []
    assert {r["name"] for r in db.query("SELECT name FROM roles")} == {"admin", "operator", "viewer"}
    assert db.query_one("SELECT COUNT(*) c FROM device_categories")["c"] == 10
    methods = db.query("SELECT method, priority, enabled, status FROM remote_connections ORDER BY priority")
    assert [m["method"] for m in methods] == ["tailscale", "zerotier", "wireguard", "cloudflare", "https"]
    assert all(m["enabled"] == 0 and m["status"] == "NOT CONFIGURED" for m in methods)


def test_indexes_exist(db):
    idx = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='index'")}
    for name in ("idx_device_history_dev_ts", "idx_traffic_iface_ts", "idx_audit_ts", "idx_notifications_unread"):
        assert name in idx


def test_modified_migration_detected(tmp_path):
    mig = tmp_path / "migs"
    mig.mkdir()
    (mig / "001_a.sql").write_text("CREATE TABLE a(x);")
    d = Database(tmp_path / "x.db", migrations_dir=mig)
    assert d.migrate() == ["001_a.sql"]
    (mig / "001_a.sql").write_text("CREATE TABLE a(x, y);")
    with pytest.raises(DatabaseError, match="modified"):
        d.migrate()


def test_failed_migration_is_atomic(tmp_path):
    mig = tmp_path / "migs"
    mig.mkdir()
    (mig / "001_a.sql").write_text("CREATE TABLE a(x); CREATE TABLE broken(;")
    d = Database(tmp_path / "x.db", migrations_dir=mig)
    with pytest.raises(DatabaseError):
        d.migrate()
    assert d.query_one("SELECT name FROM sqlite_master WHERE name='a'") is None
    assert d.schema_version() == 0


def test_foreign_keys_enforced(db):
    now = time.time()
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO device_history(device_id, ts, event) VALUES (999, ?, 'x')", (now,))
    dev = db.execute("INSERT INTO devices(mac, ip, first_seen, updated_at) VALUES ('aa:bb:cc:dd:ee:ff','192.168.1.5',?,?)",
                     (now, now))
    db.execute("INSERT INTO device_history(device_id, ts, event) VALUES (?, ?, 'online')", (dev, now))
    db.execute("DELETE FROM devices WHERE id = ?", (dev,))
    assert db.query_one("SELECT COUNT(*) c FROM device_history")["c"] == 0   # cascade


def test_check_constraints(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO notifications(ts, category, severity, title) VALUES (?, 'x', 'apocalyptic', 't')",
                   (time.time(),))


def test_transaction_rollback(db):
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute("INSERT INTO system_settings(key,value,updated_at) VALUES ('k','1',0)")
            raise RuntimeError("abort")
    assert db.query_one("SELECT * FROM system_settings WHERE key='k'") is None


def test_backup_prune_and_restore(db, tmp_path):
    bdir = tmp_path / "backups"
    repo = SettingsRepo(db)
    repo.set("marker", "before")
    files = [db.backup(bdir, keep=2) for _ in range(3)]
    remaining = sorted(bdir.glob("nexus-*.db"))
    assert len(remaining) == 2 and files[0] not in remaining
    assert Database.check_file_integrity(files[-1]) == "ok"
    assert stat.S_IMODE(files[-1].stat().st_mode) == 0o600
    assert not list(bdir.glob("*-wal")) and not list(bdir.glob("*-shm"))

    repo.set("marker", "after")
    safety = db.restore(files[-1], backup_dir=bdir)
    assert repo.get("marker") == "before"
    assert safety is not None and safety.exists()


def test_restore_rejects_corrupt_backup(db, tmp_path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database" * 100)
    with pytest.raises((DatabaseError, sqlite3.DatabaseError)):
        db.restore(bad)


def test_retention(db):
    now = time.time()
    old, new = now - 100 * 86400, now - 86400
    for ts in (old, new):
        db.execute("INSERT INTO wifi_history(ts, interface, status) VALUES (?, 'wlan0', 'connected')", (ts,))
        db.execute("INSERT INTO notifications(ts, category, severity, title, is_read) VALUES (?, 'c', 'info', 't', 1)", (ts,))
        db.execute("INSERT INTO audit_logs(ts, action) VALUES (?, 'login')", (ts,))
    db.execute("INSERT INTO notifications(ts, category, severity, title, is_read) VALUES (?, 'c', 'info', 'unread', 0)", (old,))
    removed = db.purge_old(90, now=now)
    assert removed["wifi_history"] == 1
    assert removed["notifications"] == 1            # unread old notification kept
    assert removed["audit_logs"] == 0                # audit kept >= 365 days
    assert db.query_one("SELECT COUNT(*) c FROM notifications")["c"] == 2


def test_settings_and_test_repo(db):
    s = SettingsRepo(db)
    s.set("a", {"x": 1})
    s.set("a", {"x": 2})
    assert s.get("a") == {"x": 2} and s.get("missing", 5) == 5
    t = TestResultRepo(db)
    t.record("core", "db", "PASS", expected="ok", actual="ok")
    with pytest.raises(ValueError):
        t.record("core", "db", "SUCCESS")
    assert t.latest("core")[0]["status"] == "PASS"


def test_stats(db):
    st = db.stats()
    assert st["schema_version"] >= 2 and st["row_counts"]["roles"] == 3


def test_migration_012_removes_power_monitoring(tmp_path):
    """Power Monitoring was added (011) and removed again (012): nothing of it may remain, and notification channel
    filters that named its categories must stay valid."""
    import json
    import sqlite3
    from pathlib import Path
    from notifications.notification_manager import validate_settings
    db = Database(tmp_path / "p.db")
    db.migrate()
    tables = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert not tables & {"electricity_meters", "meter_readings", "token_transactions", "electricity_usage",
                         "power_device_registry", "power_integration_logs"}
    # state as it was between 011 and 012 on the production server
    db.execute("UPDATE roles SET permissions = ? WHERE name = 'operator'",
               (json.dumps(["view", "devices.manage", "power.view", "power.manage"]),))
    db.execute("INSERT INTO system_settings(key, value, updated_at) VALUES ('power.settings', '{}', 0)")
    settings = {"channels": {"telegram": {"enabled": True, "chat_id": "1", "min_severity": "info",
                                          "categories": ["camera.offline", "power.token"]},
                             "webhook": {"enabled": False, "min_severity": "warning", "categories": []}}}
    db.execute("INSERT INTO system_settings(key, value, updated_at) VALUES ('notifications.settings', ?, 0)",
               (json.dumps(settings),))
    db.execute("INSERT INTO notifications(ts, category, severity, title, message, source, last_ts) "
               "VALUES (0, 'power.purchase', 'info', 't', 'm', 'power', 0)")
    sql = (Path(__file__).resolve().parents[1] / "database/migrations/012_remove_power_monitoring.sql").read_text()
    conn = sqlite3.connect(tmp_path / "p.db")
    conn.executescript(sql)
    conn.close()
    assert json.loads(db.query_one("SELECT permissions FROM roles WHERE name = 'operator'")["permissions"]) == \
        ["view", "devices.manage"]
    assert db.query_one("SELECT COUNT(*) n FROM system_settings WHERE key LIKE 'power.%'")["n"] == 0
    assert db.query_one("SELECT COUNT(*) n FROM notifications WHERE category LIKE 'power.%'")["n"] == 0
    stored = json.loads(db.query_one("SELECT value FROM system_settings WHERE key = 'notifications.settings'")["value"])
    assert stored["channels"]["telegram"]["categories"] == ["camera.offline"]
    assert stored["channels"]["telegram"]["chat_id"] == "1"
    validate_settings(stored)                      # still valid with the remaining categories
