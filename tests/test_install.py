"""Tahap 13: installer scripts, systemd unit template, database CLI and health check."""
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SH = sorted(SCRIPTS.glob("*.sh"))


def test_all_spec_scripts_exist_and_are_executable():
    names = {p.name for p in SH}
    assert {"install.sh", "install_tailscale.sh", "check_tailscale.sh", "install_dependencies.sh",
            "backup.sh", "health_check.sh"} <= names
    for p in SH:
        assert os.access(p, os.X_OK), p
        assert p.read_text().startswith("#!/usr/bin/env bash\n")
        assert "set -euo pipefail" in p.read_text() or p.name in ("check_tailscale.sh", "check_updates.sh")


@pytest.mark.parametrize("script", SH, ids=lambda p: p.name)
def test_bash_syntax(script):
    subprocess.run(["bash", "-n", str(script)], check=True)


def test_check_updates_offline_reports_and_changes_nothing(tmp_path):
    before = (ROOT / "requirements.txt").read_bytes()
    out = tmp_path / "report.txt"
    r = subprocess.run([str(SCRIPTS / "check_updates.sh"), "--offline", "--output", str(out)],
                       capture_output=True, text=True, timeout=120)
    # 1 = a FAIL on this machine (for example the service is not installed); the report must still be complete
    assert r.returncode in (0, 1), r.stderr
    assert "== Summary ==" in r.stdout and r.stdout == out.read_text()
    assert ("FAIL 0" in r.stdout) == (r.returncode == 0)
    assert (ROOT / "requirements.txt").read_bytes() == before


def test_check_updates_rejects_unknown_option():
    assert subprocess.run([str(SCRIPTS / "check_updates.sh"), "--nope"], capture_output=True).returncode == 2


def test_scripts_never_touch_firewall_forwarding_or_routes():
    forbidden = ("ufw ", "nft ", "iptables", "sysctl -w", "ip_forward", "ip route add", "--advertise-routes",
                 "--advertise-exit-node", "tailscale up", "tailscale set")
    for p in SH:
        code = "\n".join(l for l in p.read_text().splitlines()
                         if not l.lstrip().startswith("#") and "info " not in l and "echo " not in l)
        for f in forbidden:
            assert f not in code, f"{p.name} runs '{f}'"


def _render(tmp_path, name="nexus.service.in", **extra):
    vals = {"INSTALL_DIR": str(ROOT), "USER": "nexus", "GROUP": "nexus", "DATA_DIR": str(ROOT / "data"),
            "LOG_DIR": str(ROOT / "logs"), "STATE_DIR": str(ROOT / "data/tailscale-user"),
            "TAILSCALED": "/usr/sbin/tailscaled", **extra}
    text = (SCRIPTS / "systemd" / name).read_text()
    for k, v in vals.items():
        text = text.replace(f"@{k}@", v)
    assert "@" not in "".join(l for l in text.splitlines() if not l.startswith("#"))
    out = tmp_path / name.replace(".in", "")
    out.write_text(text)
    return out, text


def test_unit_template_requirements(tmp_path):
    _, text = _render(tmp_path)
    for line in ("Type=notify", "WatchdogSec=120", "Restart=on-failure", "StartLimitBurst=5", "KillSignal=SIGTERM",
                 "TimeoutStopSec=30", "StandardOutput=journal", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                 "ProtectSystem=strict", "WantedBy=multi-user.target", "ExecStartPost=", "health_check.sh",
                 "After=network-online.target", "User=nexus"):
        assert line in text, line
    assert "User=root" not in text and "AmbientCapabilities=CAP" not in text


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd-analyze not available")
@pytest.mark.parametrize("name", ["nexus.service.in", "nexus-tailscaled.service.in"])
def test_units_pass_systemd_analyze_verify(tmp_path, name):
    unit, _ = _render(tmp_path, name)
    r = subprocess.run(["systemd-analyze", "verify", str(unit)], capture_output=True, text=True)
    # a missing service account on the test machine is the only acceptable remark
    remarks = [l for l in (r.stdout + r.stderr).splitlines() if l.strip() and "nexus" not in l.split(":")[-1]]
    assert r.returncode == 0 or not remarks, r.stdout + r.stderr


def _env(tmp_path):
    cfg = tmp_path / "nexus.yaml"
    cfg.write_text("host: 127.0.0.1\nport: 8123\nsecurity:\n  argon2_time_cost: 1\n  argon2_memory_mib: 8\n")
    return {**os.environ, "NEXUS_CONFIG": str(cfg), "NEXUS_DATA_DIR": str(tmp_path / "data"),
            "NEXUS_LOG_DIR": str(tmp_path / "logs"), "NEXUS_BACKUP_KEEP": "2"}


def _manage(tmp_path, *args):
    return subprocess.run([sys.executable, "-m", "database.manage", *args], cwd=ROOT, env=_env(tmp_path),
                          capture_output=True, text=True)


def test_database_manage_cli(tmp_path):
    r = _manage(tmp_path, "check")
    assert r.returncode == 1 and "does not exist" in r.stderr
    r = _manage(tmp_path, "migrate")
    assert r.returncode == 0 and "applied: 001_initial.sql" in r.stdout
    assert "up to date" in _manage(tmp_path, "migrate").stdout
    assert _manage(tmp_path, "check").stdout.startswith("integrity: ok; schema version: ")
    r = _manage(tmp_path, "init-secrets")
    key = tmp_path / "data" / "secrets" / "master.key"
    assert r.returncode == 0 and key.exists() and (key.stat().st_mode & 0o777) == 0o600
    before = key.read_bytes()
    _manage(tmp_path, "init-secrets")
    assert key.read_bytes() == before                         # never regenerated (would orphan secrets)
    files = [_manage(tmp_path, "backup").stdout.strip() for _ in range(3)]
    assert all(Path(f).exists() is (i > 0) for i, f in enumerate(files))   # keep=2 pruned the oldest
    assert (Path(files[-1]).stat().st_mode & 0o777) == 0o600
    assert _manage(tmp_path, "backup", "--keep", "0").returncode == 1


def test_backup_script_with_key(tmp_path):
    _manage(tmp_path, "migrate"); _manage(tmp_path, "init-secrets")
    r = subprocess.run([str(SCRIPTS / "backup.sh"), "--dest", str(tmp_path / "bk"), "--with-key"], cwd=ROOT,
                       env=_env(tmp_path), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    keys = list((tmp_path / "bk").glob("*.master.key"))
    assert len(keys) == 1 and (keys[0].stat().st_mode & 0o777) == 0o600
    assert keys[0].read_bytes() == (tmp_path / "data/secrets/master.key").read_bytes()


class _H(BaseHTTPRequestHandler):
    nexus = True

    def do_GET(self):
        self.send_response(200)
        if _H.nexus:
            self.send_header("X-Nexus-Instance", "abc")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_health_check_script_requires_nexus_identity():
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/api/health"
    try:
        _H.nexus = True
        r = subprocess.run([str(SCRIPTS / "health_check.sh"), "--url", url], capture_output=True, text=True)
        assert r.returncode == 0 and r.stdout.startswith("OK   NEXUS API answers")
        _H.nexus = False                                       # something else answers on the port
        r = subprocess.run([str(SCRIPTS / "health_check.sh"), "--url", url], capture_output=True, text=True)
        assert r.returncode == 1 and "not as NEXUS" in r.stdout
    finally:
        srv.shutdown(); srv.server_close()
    r = subprocess.run([str(SCRIPTS / "health_check.sh"), "--url", "http://127.0.0.1:9/x", "--wait", "2", "--quiet"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout == ""
    assert subprocess.run([str(SCRIPTS / "health_check.sh"), "--wait", "x"], capture_output=True).returncode == 2


def test_installer_refuses_without_root_and_dry_run_changes_nothing(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("must run as non-root")
    r = subprocess.run([str(SCRIPTS / "install.sh")], capture_output=True, text=True)
    assert r.returncode == 1 and "run as root" in r.stderr
    assert subprocess.run([str(SCRIPTS / "install.sh"), "--user", "Bad Name"], capture_output=True).returncode == 2
    unit = Path("/etc/systemd/system/nexus.service")
    before = unit.read_bytes() if unit.exists() else None
    r = subprocess.run([str(SCRIPTS / "install.sh"), "--dry-run", "--force-os", "--skip-deps"], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "DRY RUN" in r.stdout and "would run: systemctl enable nexus.service" in r.stdout
    assert (unit.read_bytes() if unit.exists() else None) == before


def test_database_restore_cli(tmp_path):
    _env(tmp_path)
    _manage(tmp_path, "migrate")
    bk = Path(_manage(tmp_path, "backup").stdout.strip())
    import sqlite3
    con = sqlite3.connect(tmp_path / "data" / "nexus.db")
    con.execute("INSERT INTO system_settings(key, value, updated_at) VALUES ('after.backup', '1', 0)")
    con.commit(); con.close()
    r = _manage(tmp_path, "restore", str(bk))
    assert r.returncode == 0 and "previous database saved as" in r.stdout, r.stderr
    con = sqlite3.connect(tmp_path / "data" / "nexus.db")
    assert con.execute("SELECT COUNT(*) FROM system_settings WHERE key = 'after.backup'").fetchone()[0] == 0
    con.close()
    assert _manage(tmp_path, "restore", str(tmp_path / "missing.db")).returncode == 1


def test_database_restore_refused_while_nexus_answers(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _H)
    _H.nexus = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        (tmp_path / "nexus.yaml").write_text("x: 1\n")
        env = {**_env(tmp_path), "NEXUS_PORT": str(srv.server_address[1])}
        r = subprocess.run([sys.executable, "-m", "database.manage", "restore", "/nonexistent"], cwd=ROOT, env=env,
                           capture_output=True, text=True)
        assert r.returncode == 1 and "NEXUS is running" in r.stderr
    finally:
        srv.shutdown(); srv.server_close()
