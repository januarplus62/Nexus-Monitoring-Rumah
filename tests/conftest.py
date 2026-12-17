import os
import sys
import tempfile
from pathlib import Path

import pytest

# Importing app.py builds the module-level app from the real configuration. Point it at a throw-away directory so
# the test run never reads or writes production data, logs or the master key (they belong to the service user).
_ISOLATED = Path(tempfile.mkdtemp(prefix="nexus-tests-"))
os.environ["NEXUS_DATA_DIR"] = str(_ISOLATED / "data")
os.environ["NEXUS_LOG_DIR"] = str(_ISOLATED / "logs")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import Settings  # noqa: E402


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
        db_path=tmp_path / "data" / "nexus.db",
        backup_dir=tmp_path / "data" / "backups",
        health_interval=1,
        # cheap Argon2 parameters keep the test suite fast; production defaults are in config/nexus.yaml
        extra={"security": {"argon2_time_cost": 1, "argon2_memory_mib": 8},
               "remote": {"check_interval": 0},    # no background VPN/tunnel commands during tests
               "news": {"enabled": 0},              # no background RSS fetches from the internet during tests
               "weather": {"enabled": 0},           # no background weather/BMKG requests during tests
               # no background reads of this machine's sockets, /proc, /etc and /opt/nexus-security during tests
               "server_security": {"enabled": 0, "socket": str(tmp_path / "nexus-sec.sock"),
                                   "status_json": str(tmp_path / "status.json")}},
    )
    s.ensure_dirs()
    return s


ADMIN_PASSWORD = "Correct-Horse-Battery-9"


def login(client, app, username: str = "admin", role: str = "admin", password: str = ADMIN_PASSWORD) -> dict:
    """Create (if needed) and log in a user; sets the CSRF header on the client."""
    auth = app.state.auth
    if not auth.db.query_one("SELECT 1 FROM users WHERE username = ?", (username,)):
        auth.create_user(username, password, role)
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return r.json()
