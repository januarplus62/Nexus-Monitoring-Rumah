"""Acceptance runner plumbing (the checks themselves run against the real host: python -m acceptance.runner)."""
import json
import time

import pytest
import yaml

from acceptance import runner as R


def test_check_records_exception_as_fail_never_skips():
    import asyncio
    c = R.Check()

    async def boom():
        raise RuntimeError("probe crashed")
    r = asyncio.run(c.run("A1", "x", boom))
    assert r.status == R.FAIL and "probe crashed" in r.error and r.duration_ms is not None
    with pytest.raises(ValueError):
        c.add(R.Result(id="A2", section="A", name="y", status="OK"))


def test_manual_results_require_evidence_and_date(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text(yaml.safe_dump({"C2": {"status": "PASS", "tested_at": "2026-12-14 09:00",
                                        "evidence": "screenshot android-4g.png"}}))
    assert R.load_manual(f)["C2"]["status"] == "PASS"
    f.write_text(yaml.safe_dump({"C2": {"status": "PASS"}}))
    with pytest.raises(SystemExit):
        R.load_manual(f)
    f.write_text(yaml.safe_dump({"C2": {"status": "GOOD", "tested_at": "x", "evidence": "y"}}))
    with pytest.raises(SystemExit):
        R.load_manual(f)


def test_manual_result_is_labelled_and_unrecorded_manual_is_warning():
    s = R.Suite.__new__(R.Suite)
    s.chk, s.manual = R.Check(), {"C1": {"status": "PASS", "tested_at": "2026-12-14", "evidence": "video"}}
    a = s.manual_or("C1", "n", "d", "e", "proc")
    b = s.manual_or("C2", "n", "d", "e", "proc")
    assert a.manual and a.status == "PASS" and a.evidence.startswith("manual test by operator")
    assert not b.manual and b.status == "WARNING" and b.recommendation == "proc"


def test_production_urls_from_config(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("host: 127.0.0.1\nport: 8000\nproxy:\n  tcp_listen: 127.77.0.1:8000\n  cloudflare_listen: 'off'\n")
    assert R.production_urls(f) == {"local": "http://127.0.0.1:8000", "tailscale_proxy": "http://127.77.0.1:8000"}


def test_reports_and_recording(tmp_path):
    from database.database import Database
    rs = [R.Result(id="A1", section="A", name="Network Discovery", status="PASS", actual="41 | devices",
                   evidence='{"a": 1}'),
          R.Result(id="C2", section="C", name="Android 4G", status="WARNING", manual=True, evidence="e")]
    j, m = R.write_reports(rs, tmp_path / "out", {"host": "h", "tree": "t", "user": "u", "duration_s": 1})
    assert json.loads(j.read_text())["results"][0]["id"] == "A1"
    text = m.read_text()
    assert "**PASS** 1" in text and "41 / devices" in text and "Android 4G (manual)" in text
    db = tmp_path / "n.db"
    Database(db).migrate()
    assert R.record(rs, db) == 2
    rows = Database(db).query("SELECT category, test_name, status, evidence FROM connection_tests ORDER BY id")
    assert [r["category"] for r in rows] == ["acceptance.A", "acceptance.C"]
    assert rows[1]["evidence"].startswith("[manual]")


def test_source_secret_scan_detects_planted_token(tmp_path, monkeypatch):
    (tmp_path / "x.py").write_text('TOKEN = "tskey-auth-kAbCdEf1234CNTRL-abcdefabcdef"\n')
    (tmp_path / "ok.py").write_text('password = os.environ.get("X")\n')
    monkeypatch.setattr(R, "ROOT", tmp_path)
    hits = R._scan_source_for_secrets()
    assert len(hits) == 1 and hits[0].startswith("x.py")


def test_real_source_tree_has_no_hardcoded_secrets():
    assert R._scan_source_for_secrets() == []
