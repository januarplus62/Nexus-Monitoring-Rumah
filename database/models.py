"""Schema constants and small repositories shared by all modules."""
from __future__ import annotations

import json
import time
from typing import Any

from database.database import Database

REQUIRED_TABLES = (
    "users", "roles", "devices", "device_categories", "device_history",
    "network_interfaces", "wifi_history", "traffic_history", "cameras",
    "camera_history", "remote_connections", "remote_devices", "remote_events",
    "firewall_rules", "notifications", "audit_logs", "system_settings",
    "connection_tests",
)

TEST_STATUSES = ("PASS", "FAIL", "WARNING", "NOT CONFIGURED")
REMOTE_STATUSES = ("CONNECTED", "DISCONNECTED", "DEGRADED", "NOT CONFIGURED", "ERROR")
SEVERITIES = ("info", "warning", "critical")


class SettingsRepo:
    """Key/value application settings (non-secret; secrets use security/secrets.py)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, key: str, default: Any = None) -> Any:
        row = self.db.query_one("SELECT value FROM system_settings WHERE key = ?", (key,))
        return json.loads(row["value"]) if row else default

    def set(self, key: str, value: Any) -> None:
        if not key or len(key) > 128:
            raise ValueError("invalid settings key")
        self.db.execute(
            "INSERT INTO system_settings(key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, json.dumps(value), time.time()),
        )

    def all(self) -> dict[str, Any]:
        return {r["key"]: json.loads(r["value"]) for r in self.db.query("SELECT key, value FROM system_settings")}


class TestResultRepo:
    """Stores acceptance/connection test results with evidence (connection_tests)."""

    __test__ = False  # not a pytest test class

    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, category: str, test_name: str, status: str, *, description: str = "",
               expected: str = "", actual: str = "", error: str = "", evidence: str = "",
               recommendation: str = "", duration_ms: float | None = None) -> int:
        if status not in TEST_STATUSES:
            raise ValueError(f"invalid test status: {status}")
        return self.db.execute(
            "INSERT INTO connection_tests(ts, category, test_name, description, status, expected, actual,"
            " error, evidence, recommendation, duration_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), category, test_name, description, status, expected, actual, error,
             evidence, recommendation, duration_ms),
        )

    def latest(self, category: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        if category:
            return self.db.query(
                "SELECT * FROM connection_tests WHERE category = ? ORDER BY ts DESC LIMIT ?", (category, limit))
        return self.db.query("SELECT * FROM connection_tests ORDER BY ts DESC LIMIT ?", (limit,))
