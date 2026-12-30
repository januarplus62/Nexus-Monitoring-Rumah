"""One-click updates: requirement parsing, check results, trigger file, permissions and the root worker's script.

No test touches the internet or runs git/pip for real: subprocess calls are replaced by fakes.
"""
from __future__ import annotations

import json
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login
from updates import checker


@pytest.fixture
def update_dir(tmp_path, monkeypatch):
    d = tmp_path / "nexus-update"
    d.mkdir()
    monkeypatch.setattr(checker, "UPDATE_DIR", d)
    return d


def test_requirements_are_parsed_and_normalised(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# comment\nfastapi==0.168.4\nuvicorn[standard]==0.58.0\nPyYAML==6.0.5  # trailing\nnot-pinned>=1\n",
        encoding="utf-8")
    assert checker.requirements(tmp_path) == {"fastapi": "0.168.4", "uvicorn": "0.58.0", "pyyaml": "6.0.5"}
    assert checker.requirements(tmp_path / "missing") == {}


def test_python_status_splits_required_from_other(monkeypatch):
    rows = [{"name": "PyYAML", "version": "6.0.5", "latest_version": "6.0.9"},
            {"name": "idna", "version": "3.1", "latest_version": "3.9"}]
    monkeypatch.setattr(checker, "requirements", lambda repo=None: {"pyyaml": "6.0.5"})
    monkeypatch.setattr(checker.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=json.dumps(rows), stderr=""))
    res = checker.python_status()
    assert res["required_outdated"] == [{"name": "PyYAML", "installed": "6.0.5", "latest": "6.0.9", "pinned": "6.0.5"}]
    assert res["other_outdated"] == 1 and res["error"] is None


def test_python_status_reports_offline(monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(a, 1)
    monkeypatch.setattr(checker.subprocess, "run", boom)
    res = checker.python_status()
    assert res["error"] and res["required_outdated"] == []


def test_code_status_detects_new_commit(monkeypatch):
    answers = {("rev-parse", "HEAD"): "aaa111\n", ("rev-parse", "--abbrev-ref", "HEAD"): "main\n",
               ("status", "--porcelain"): "", ("ls-remote", "origin", "refs/heads/main"): "bbb222\trefs/heads/main\n"}

    def fake_git(*args):
        return subprocess.CompletedProcess(args, 0, stdout=answers[args], stderr="")
    monkeypatch.setattr(checker, "_git", fake_git)
    res = checker.code_status()
    assert res["update_available"] is True and res["installed"] == "aaa111" and res["latest"] == "bbb222"
    assert res["local_changes"] is False


def test_request_update_creates_one_trigger(update_dir):
    assert checker.updater_status()["installed"] is True
    checker.request_update()
    assert (update_dir / "trigger").exists()
    with pytest.raises(checker.UpdateRequestError, match="menunggu"):
        checker.request_update()


def test_request_update_refused_while_running_and_when_not_installed(update_dir, monkeypatch):
    (update_dir / "status.json").write_text(json.dumps({"state": "running", "updated_at": time.time()}))
    with pytest.raises(checker.UpdateRequestError, match="sedang berjalan"):
        checker.request_update()
    (update_dir / "status.json").write_text(json.dumps({"state": "running", "updated_at": time.time() - 7200}))
    checker.request_update()                       # a worker that died long ago does not block new attempts
    monkeypatch.setattr(checker, "UPDATE_DIR", update_dir / "absent")
    with pytest.raises(checker.UpdateRequestError, match="belum terpasang"):
        checker.request_update()


def test_api_permissions_and_start_rules(settings, update_dir):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as viewer:
        assert viewer.get("/api/update/status").status_code == 401
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/update/status").status_code == 200
        assert viewer.post("/api/update/start").status_code == 403

    with TestClient(app) as client:
        login(client, app)
        # nothing has been checked yet: the update cannot be started
        assert client.post("/api/update/start").status_code == 409
        checker._check.clear()
        checker._check.update({"state": "done", "update_available": True,
                               "code": {"installed": "a", "latest": "b", "local_changes": False}, "python": {}})
        assert client.post("/api/update/start").status_code == 202
        assert (update_dir / "trigger").exists()
        assert client.post("/api/update/start").status_code == 409
        acts = [r["action"] for r in app.state.engine.db.query("SELECT action FROM audit_logs WHERE action LIKE 'update.%'")]
        assert acts == ["update.start"]
        checker._check.clear()
