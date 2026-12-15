"""Reports: figures computed from stored history, PDF/Excel/CSV export, injection safety, permissions and audit."""
import csv
import io
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from database.database import Database
from reports import exporters
from reports.report_builder import ReportBuilder, fmt_duration, parse_period, period_days
from tests.conftest import login

EVIL = '=HYPERLINK("http://evil.example","klik")'


@pytest.fixture
def db(settings):
    d = Database(settings.db_path)
    d.migrate()
    return d


def _seed(db, start):
    """A device offline 2 h inside the period, two cameras with checks, traffic over two days, Wi-Fi, logins."""
    h = 3600
    with db.transaction() as c:
        c.execute("INSERT INTO devices(id, mac, ip, hostname, status, first_seen, last_seen, updated_at)"
                  " VALUES (1, 'aa:00:00:00:00:01', '192.168.1.20', ?, 'online', ?, ?, ?)", (EVIL, start - 86400, start, start))
        c.execute("INSERT INTO devices(id, mac, ip, custom_name, status, first_seen, last_seen, updated_at)"
                  " VALUES (2, 'aa:00:00:00:00:02', '192.168.1.3', 'Kamera ÄÖ – 東京', 'online', ?, ?, ?)",
                  (start + 10 * h, start, start))
        c.execute("INSERT INTO device_history(device_id, ts, event, status) VALUES (1, ?, 'online', 'online')", (start - 10,))
        c.execute("INSERT INTO device_history(device_id, ts, event, status) VALUES (1, ?, 'offline', 'offline')", (start + h,))
        c.execute("INSERT INTO device_history(device_id, ts, event, status) VALUES (1, ?, 'online', 'online')", (start + 3 * h,))
        c.execute("INSERT INTO device_history(device_id, ts, event, status) VALUES (2, ?, 'new', 'online')", (start + 10 * h,))
        for cid, name in ((1, "GERBANG"), (2, "GUDANG")):
            c.execute("INSERT INTO cameras(id, name, ip, status, created_at, updated_at) VALUES (?, ?, ?, 'online', ?, ?)",
                      (cid, name, f"192.168.1.{20 + cid}", start, start))
        # GERBANG: online, offline, offline, online -> 50 % uptime, one incident of 2 h; GUDANG: always online
        for i, st in enumerate(("online", "offline", "offline", "online")):
            c.execute("INSERT INTO camera_history(camera_id, ts, status, response_ms, error) VALUES (1, ?, ?, 20, ?)",
                      (start + i * h, st, "RTSP timeout" if st == "offline" else None))
            c.execute("INSERT INTO camera_history(camera_id, ts, status, response_ms) VALUES (2, ?, 'online', 10)",
                      (start + i * h,))
        for ts, rx in ((start + h, 1000), (start + 2 * h, 2000), (start + 26 * h, 4000)):
            c.execute("INSERT INTO traffic_history(ts, scope, interface, source, rx_bytes, tx_bytes, rx_rate_bps, tx_rate_bps)"
                      " VALUES (?, 'interface', 'enp2s0', 'proc_net_dev', ?, 10, 800, 8)", (ts, rx))
        c.execute("INSERT INTO traffic_history(ts, scope, interface, source, rx_bytes, tx_bytes)"
                  " VALUES (?, 'interface', 'lo', 'proc_net_dev', 999999, 999999)", (start + h,))
        for i, (st, sig) in enumerate((("connected", -40), ("disconnected", None), ("connected", -60))):
            c.execute("INSERT INTO wifi_history(ts, interface, status, ssid, signal_dbm) VALUES (?, 'wlan0', ?, 'KANTOR', ?)",
                      (start + i * h, st, sig))
        for ok in (1, 0, 0):
            c.execute("INSERT INTO login_history(ts, username, client_ip, success, reason) VALUES (?, 'admin', '10.0.0.9', ?, ?)",
                      (start + h, ok, "ok" if ok else "bad_credentials"))
        c.execute("INSERT INTO notifications(ts, category, severity, title, message) VALUES (?, 'camera.offline', 'critical',"
                  " 'CCTV offline', ?)", (start + h, EVIL))


def _local_midnight(days_ago: int) -> float:
    lt = time.localtime(time.time() - days_ago * 86400)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))


def test_figures_come_from_history(db):
    start = _local_midnight(3)
    end = start + 2 * 86400
    _seed(db, start)
    rep = ReportBuilder(db).build(["overview", "devices", "cctv", "traffic", "wifi", "notifications", "security"], start, end)
    sec = {s.key: s for s in rep.sections}

    devs = {r["ip"]: r for r in sec["devices"].tables[0].rows}
    d1 = devs["192.168.1.20"]
    assert d1["incidents"] == 1 and d1["offline_s"] == pytest.approx(7200)
    assert d1["availability"] == pytest.approx(100 * (1 - 7200 / (2 * 86400)))
    assert d1["name"] == EVIL                                    # hostname kept verbatim; exporters neutralise it
    assert devs["192.168.1.3"]["incidents"] == 0                   # first seen inside the period, never offline
    assert [r["ip"] for r in sec["devices"].tables[1].rows] == ["192.168.1.3"]   # new in period

    cams = {r["name"]: r for r in sec["cctv"].tables[0].rows}
    assert cams["GERBANG"]["uptime"] == pytest.approx(50) and cams["GERBANG"]["incidents"] == 1
    assert cams["GUDANG"]["uptime"] == pytest.approx(100) and cams["GUDANG"]["response"] == pytest.approx(10)
    inc = sec["cctv"].tables[1].rows
    assert len(inc) == 1 and inc[0]["duration"] == pytest.approx(7200) and inc[0]["error"] == "RTSP timeout"

    daily = sec["traffic"].tables[0].rows
    assert [(r["day"], r["rx"]) for r in daily] == [(period_days(start, end)[0][0], 3000), (period_days(start, end)[1][0], 4000)]
    assert all(r["interface"] != "lo" for r in daily)
    assert sec["traffic"].tables[1].rows[0]["peak_rx"] == pytest.approx(100)          # 800 bit/s = 100 B/s

    wifi = sec["wifi"].tables[0].rows[0]
    assert wifi["drops"] == 1 and wifi["avg"] == pytest.approx(-50) and wifi["connected"] == pytest.approx(200 / 3)

    summary = dict(sec["security"].summary)
    assert summary["Login gagal"] == "2" and summary["Login berhasil"] == "1"
    assert dict(sec["notifications"].summary)["Kritis"] == "1"
    assert "kritis 1" in dict(sec["overview"].summary)["Notifikasi"]


def test_empty_period_says_so_instead_of_inventing_numbers(db):
    now = time.time()
    rep = ReportBuilder(db).build(["cctv", "traffic", "wifi"], now - 86400, now)
    notes = [n for s in rep.sections for n in s.notes]
    assert any("kamera" in n for n in notes) and any("traffic" in n for n in notes) and any("Wi-Fi" in n for n in notes)
    assert all(not s.charts for s in rep.sections)


def test_period_parsing_and_limits(db):
    now = time.time()
    a, b = parse_period("24h", None, None, now)
    assert b - a == 86400
    a, b = parse_period(None, "2026-12-01", "2026-12-07", now + 365 * 86400)
    assert time.strftime("%Y-%m-%d", time.localtime(a)) == "2026-12-01" and b - a == pytest.approx(7 * 86400, abs=3600)
    with pytest.raises(ValueError):
        parse_period("1y", None, None, now)
    with pytest.raises(ValueError):
        parse_period(None, "01-12-2026", None, now)
    with pytest.raises(ValueError):
        ReportBuilder(db).build(["devices"], now - 200 * 86400, now)
    with pytest.raises(ValueError):
        ReportBuilder(db).build(["nope"], now - 86400, now)
    assert fmt_duration(7260) == "2 jam 1 mnt" and fmt_duration(90061) == "1 hari 1 jam" and fmt_duration(5) == "5 dtk"


def test_exports_are_valid_and_neutralise_formulas(db):
    start = _local_midnight(3)
    _seed(db, start)
    rep = ReportBuilder(db).build(["overview", "devices", "cctv", "traffic", "wifi", "notifications", "security"],
                                  start, start + 2 * 86400, "admin")

    pdf, name, media = exporters.render(rep, "pdf")
    assert pdf.startswith(b"%PDF-") and media == "application/pdf" and name.endswith(".pdf")
    assert b"DejaVuSans" in pdf                                     # Unicode font embedded (ÄÖ, 東京 names)

    xlsx, name, _ = exporters.render(rep, "xlsx")
    z = zipfile.ZipFile(io.BytesIO(xlsx))
    sheets = [n for n in z.namelist() if n.startswith("xl/worksheets/sheet")]
    assert len(sheets) >= 10 and any(n.startswith("xl/charts/") for n in z.namelist())
    assert not any(b"<f>" in z.read(n) for n in sheets)            # no formula cells at all
    shared = z.read("xl/sharedStrings.xml").decode()
    assert "HYPERLINK" in shared                                    # the hostile name is stored as plain text

    data, name, media = exporters.render(rep, "csv")
    assert media == "application/zip" and name.endswith(".zip")
    z = zipfile.ZipFile(io.BytesIO(data))
    devices = next(n for n in z.namelist() if "daftar-perangkat" in n)
    rows = list(csv.reader(io.StringIO(z.read(devices).decode("utf-8-sig"))))
    assert rows[0][0] == "Nama" and "Ketersediaan (%)" in rows[0]
    cells = [c for r in rows[1:] for c in r]
    assert "'" + EVIL in cells and EVIL not in cells

    single = ReportBuilder(db).build(["remote"], start, start + 86400)
    single.sections[0].summary = []
    single.sections[0].tables = single.sections[0].tables[:1]
    data, name, media = exporters.render(single, "csv")
    assert name.endswith(".csv") and media.startswith("text/csv") and data.startswith("﻿".encode())


def test_reports_api_permissions_and_audit(settings):
    from app import create_app
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/reports/sections").status_code == 401
        login(client, app)
        _seed(app.state.engine.db, _local_midnight(3))
        meta = client.get("/api/reports/sections").json()
        assert all(s["allowed"] for s in meta["sections"]) and meta["retention_days"] == settings.retention_days

        prev = client.get("/api/reports/preview", params={"period": "7d"}).json()
        keys = [s["key"] for s in prev["sections"]]
        assert keys[:2] == ["overview", "devices"] and "security" in keys
        dev = next(s for s in prev["sections"] if s["key"] == "devices")["tables"][0]
        assert dev["total"] == 2 and dev["columns"][0]["label"] == "Nama"

        assert client.get("/api/reports/preview", params={"period": "1y"}).status_code == 422
        assert client.get("/api/reports/preview", params={"sections": "bogus"}).status_code == 422
        assert client.get("/api/reports/export", params={"format": "doc"}).status_code == 422

        for fmt, magic in (("pdf", b"%PDF-"), ("xlsx", b"PK"), ("csv", b"PK")):
            r = client.get("/api/reports/export", params={"format": fmt, "period": "7d"})
            assert r.status_code == 200 and r.content.startswith(magic)
            assert r.headers["content-disposition"].startswith('attachment; filename="nexus-laporan-')
            assert r.headers["cache-control"] == "no-store"
        audits = app.state.engine.db.query("SELECT target, username FROM audit_logs WHERE action = 'report.export'")
        assert [a["target"] for a in audits] == ["pdf", "xlsx", "csv"] and audits[0]["username"] == "admin"

    with TestClient(app) as viewer:
        login(viewer, app, username="viewer1", role="viewer")
        meta = viewer.get("/api/reports/sections").json()
        assert {s["key"]: s["allowed"] for s in meta["sections"]}["security"] is False
        keys = [s["key"] for s in viewer.get("/api/reports/preview").json()["sections"]]
        assert "security" not in keys and "devices" in keys
        assert viewer.get("/api/reports/preview", params={"sections": "security"}).status_code == 403
        assert viewer.get("/api/reports/export", params={"format": "pdf", "sections": "security"}).status_code == 403
        assert viewer.get("/api/reports/export", params={"format": "xlsx", "sections": "devices,cctv"}).status_code == 200


def test_chart_labels_keep_the_distinguishing_end():
    from reports.report_builder import short_label
    assert short_label("CCTV 192.168.1.10") == "…192.168.1.10" and short_label("CCTV 192.168.1.11") != short_label("CCTV 192.168.1.10")
    assert short_label("GERBANG") == "GERBANG" and short_label(None) == "—"
