"""setup.sh: one-command installation. The real installation runs in GitHub Actions (job "install" in tests.yml)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SETUP = ROOT / "setup.sh"


def _run(*args, script=SETUP):
    return subprocess.run(["bash", str(script), *args], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)


def test_setup_syntax_and_help():
    assert os.access(SETUP, os.X_OK)
    subprocess.run(["bash", "-n", str(SETUP)], check=True)
    r = _run("--help")
    assert r.returncode == 0 and "--dry-run" in r.stdout and "set -euo" not in r.stdout


@pytest.mark.parametrize("args", [("--nope",), ("--admin", "a b"), ("--target", "relatif"), ("--target", "/opt/a b"),
                                  ("--target", "/opt/../etc/x"), ("--target", "/home/x/nexus"), ("--target", "/opt"),
                                  ("--target", "/opt/x;reboot")])
def test_setup_rejects_bad_options(args):
    assert _run(*args, "--dry-run").returncode == 2


@pytest.mark.skipif(os.geteuid() == 0, reason="must run as non-root")
def test_setup_needs_root():
    r = _run("--yes")
    assert r.returncode == 1 and "sudo bash setup.sh" in r.stderr


def test_setup_alone_is_refused(tmp_path):
    shutil.copy(SETUP, tmp_path / "setup.sh")
    r = _run("--dry-run", script=tmp_path / "setup.sh")
    assert r.returncode == 1 and "tidak lengkap" in r.stderr


def test_first_install_preview_works_without_venv(tmp_path):
    """The preview is the first thing a new user runs: it must not need the .venv it is about to create."""
    copy = tmp_path / "nexus"
    shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".venv", "data", "logs", ".git", "__pycache__", "images"))
    r = _run("--dry-run", "--force-os", "--skip-deps", script=copy / "scripts" / "install.sh")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "would run: systemctl enable nexus.service" in r.stdout
    assert not any((copy / d).exists() for d in (".venv", "data", "logs"))
