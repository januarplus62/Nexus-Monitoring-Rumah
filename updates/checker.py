"""Update check (read-only) and the request side of the one-click updater.

The check compares, in a background thread:
  * the code: the installed commit with the latest commit of the branch on GitHub (`git ls-remote`, no download);
  * the Python dependencies: installed packages of the virtual environment with a newer release on PyPI
    (`pip list --outdated`), split into the packages listed in requirements.txt and the rest.

Nothing is installed here. The update itself is done by the root worker (scripts/update/nexus-update.sh),
started by systemd when the dashboard creates the trigger file. This module never runs as root and never
runs code from the update folder.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
UPDATE_DIR = Path(os.environ.get("NEXUS_UPDATE_DIR", "/var/lib/nexus-update"))
GIT_TIMEOUT = 30
PIP_TIMEOUT = 240

_lock = threading.Lock()
_check: dict[str, Any] = {"state": "idle"}


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements(repo: Path = REPO_DIR) -> dict[str, str]:
    """Direct dependencies pinned in requirements.txt: normalised name -> pinned version."""
    pins: dict[str, str] = {}
    try:
        lines = (repo / "requirements.txt").read_text(encoding="utf-8").splitlines()
    except OSError:
        return pins
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
        if m:
            pins[_norm(m.group(1))] = m.group(3)
    return pins


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", f"safe.directory={REPO_DIR}", "-C", str(REPO_DIR), *args],
                          capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False)


def code_status() -> dict[str, Any]:
    out: dict[str, Any] = {"branch": None, "installed": None, "latest": None, "local_changes": None,
                           "update_available": False, "error": None}
    try:
        head = _git("rev-parse", "HEAD")
        branch = _git("rev-parse", "--abbrev-ref", "HEAD")
        if head.returncode != 0 or branch.returncode != 0:
            out["error"] = "folder NEXUS bukan repositori git"
            return out
        out["installed"] = head.stdout.strip()
        out["branch"] = branch.stdout.strip()
        dirty = _git("status", "--porcelain")
        out["local_changes"] = bool(dirty.stdout.strip()) if dirty.returncode == 0 else None
        remote = _git("ls-remote", "origin", f"refs/heads/{out['branch']}")
        if remote.returncode != 0 or not remote.stdout.strip():
            out["error"] = "tidak bisa menghubungi GitHub"
            return out
        out["latest"] = remote.stdout.split()[0]
        out["update_available"] = out["latest"] != out["installed"]
    except (OSError, subprocess.SubprocessError):
        out["error"] = "git tidak tersedia atau tidak merespons"
    return out


def python_status() -> dict[str, Any]:
    out: dict[str, Any] = {"required_outdated": [], "other_outdated": 0, "error": None}
    pins = requirements()
    env = {**os.environ, "PIP_NO_CACHE_DIR": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    try:
        res = subprocess.run([sys.executable, "-m", "pip", "list", "--outdated", "--format=json",
                              "--disable-pip-version-check"],
                             capture_output=True, text=True, timeout=PIP_TIMEOUT, check=False, env=env)
        if res.returncode != 0:
            out["error"] = "pemeriksaan PyPI gagal (internet atau PyPI tidak bisa dihubungi)"
            return out
        rows = json.loads(res.stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        out["error"] = "pemeriksaan dependensi gagal"
        return out
    for row in rows:
        name = _norm(str(row.get("name", "")))
        item = {"name": row.get("name"), "installed": row.get("version"), "latest": row.get("latest_version")}
        if name in pins:
            item["pinned"] = pins[name]
            out["required_outdated"].append(item)
        else:
            out["other_outdated"] += 1
    out["required_outdated"].sort(key=lambda r: str(r["name"]).lower())
    return out


def _run_check() -> None:
    code = code_status()
    py = python_status()
    update_available = bool(code["update_available"]) or bool(py["required_outdated"])
    with _lock:
        _check.clear()
        _check.update({"state": "done", "checked_at": time.time(), "code": code, "python": py,
                       "update_available": update_available})


def start_check() -> dict[str, Any]:
    """Start a background check unless one is already running. Returns the current check state."""
    with _lock:
        if _check.get("state") == "running":
            return dict(_check)
        _check.clear()
        _check.update({"state": "running", "started_at": time.time()})
    threading.Thread(target=_run_check, name="nexus-update-check", daemon=True).start()
    with _lock:
        return dict(_check)


def check_result() -> dict[str, Any]:
    with _lock:
        return dict(_check)


def updater_status() -> dict[str, Any]:
    """What the root worker last reported, plus whether the one-click updater is installed here."""
    installed = UPDATE_DIR.is_dir()
    status: dict[str, Any] | None = None
    try:
        status = json.loads((UPDATE_DIR / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        status = None
    return {"installed": installed, "trigger_pending": (UPDATE_DIR / "trigger").exists(), "status": status}


class UpdateRequestError(Exception):
    pass


def request_update() -> None:
    """Ask the root worker to update. Creates the trigger file only; systemd starts the worker."""
    if not UPDATE_DIR.is_dir():
        raise UpdateRequestError("pembaruan otomatis belum terpasang di server ini; jalankan pemasangan ulang")
    current = updater_status()
    if current["trigger_pending"]:
        raise UpdateRequestError("pembaruan sudah diminta dan sedang menunggu")
    st = current["status"] or {}
    # a "running" status older than an hour means the worker died mid-way: do not block new attempts forever
    if st.get("state") == "running" and time.time() - float(st.get("updated_at") or 0) < 3600:
        raise UpdateRequestError("pembaruan sedang berjalan")
    trigger = UPDATE_DIR / "trigger"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(trigger, flags, 0o640)
    except FileExistsError:
        raise UpdateRequestError("pembaruan sudah diminta dan sedang menunggu") from None
    except OSError:
        raise UpdateRequestError("tidak bisa membuat permintaan pembaruan") from None
    with os.fdopen(fd, "w") as f:
        f.write(str(int(time.time())))
