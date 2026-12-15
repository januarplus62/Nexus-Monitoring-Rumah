"""Reports: figures computed from the NEXUS database for a period (spec section 19: Reports, Export PDF/CSV/Excel).

Every number comes from stored history (retention: `retention_days`, 90 by default); nothing is estimated. When a
period has no data the section says so instead of showing zeros as if they were measurements.

A report is a list of sections; each section has summary lines, tables and charts. Renderers (PDF, Excel, CSV) only
lay them out.
"""
from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

SECTIONS: dict[str, dict[str, Any]] = {
    "overview": {"title": "Ringkasan", "perm": "view"},
    "devices": {"title": "Perangkat jaringan", "perm": "view"},
    "cctv": {"title": "CCTV", "perm": "view"},
    "traffic": {"title": "Traffic server", "perm": "view"},
    "wifi": {"title": "Wi-Fi server", "perm": "view"},
    "notifications": {"title": "Notifikasi", "perm": "view"},
    "remote": {"title": "Akses jarak jauh", "perm": "view"},
    "security": {"title": "Keamanan", "perm": "audit.view"},
}
MAX_ROWS = 2000
MAX_SPAN_DAYS = 92


@dataclass
class Column:
    key: str
    label: str
    kind: str = "text"        # text | int | float | pct | bytes | ts | duration | ms
    width: float | None = None  # relative PDF column width; default by kind


@dataclass
class Table:
    title: str
    columns: list[Column]
    rows: list[dict[str, Any]]
    note: str | None = None
    truncated: bool = False


@dataclass
class Chart:
    title: str
    kind: str                  # bar | line
    labels: list[str]
    series: list[tuple[str, list[float | None]]]
    unit: str = ""


@dataclass
class Section:
    key: str
    title: str
    summary: list[tuple[str, str]] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    charts: list[Chart] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Report:
    title: str
    start: float
    end: float
    generated_at: float
    generated_by: str
    sections: list[Section]


# ------------------------------------------------------------------ formatting (Indonesian)
def fmt_ts(ts: float | None, with_time: bool = True) -> str:
    if not ts:
        return "—"
    return time.strftime("%d/%m/%Y %H:%M" if with_time else "%d/%m/%Y", time.localtime(ts))


def fmt_bytes(n: float | None) -> str:
    if n is None:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return str(n)


def fmt_duration(sec: float | None) -> str:
    if sec is None:
        return "—"
    sec = int(round(sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d} hari {h} jam"
    if h:
        return f"{h} jam {m} mnt"
    if m:
        return f"{m} mnt"
    return f"{s} dtk"


def fmt_pct(v: float | None) -> str:
    return "—" if v is None else f"{v:.1f}%".replace(".", ",")


def fmt_value(v: Any, kind: str) -> str:
    if v is None or v == "":
        return "—"
    if kind == "ts":
        return fmt_ts(v)
    if kind == "bytes":
        return fmt_bytes(v)
    if kind == "duration":
        return fmt_duration(v)
    if kind == "pct":
        return fmt_pct(v)
    if kind == "ms":
        return f"{v:.0f} ms"
    if kind == "float":
        return f"{v:.1f}".replace(".", ",")
    if kind == "int":
        return f"{int(v):,}".replace(",", ".")
    return str(v)


def short_label(text: str | None, limit: int = 16) -> str:
    """Chart label: keep the distinguishing end ("CCTV 192.168.1.10" -> "…192.168.1.10")."""
    text = str(text or "—")
    if len(text) <= limit:
        return text
    tail = text[-(limit - 1):]
    if " " in tail and not tail.startswith(" "):       # start at a word boundary: no "…TV 192.168.1.10"
        tail = tail.split(" ", 1)[1]
    return "…" + tail.strip()


def _ipkey(ip: str | None) -> tuple:
    try:
        a = ipaddress.ip_address(ip or "")
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def period_days(start: float, end: float) -> list[tuple[str, float, float]]:
    """Local calendar days covering [start, end): (label dd/mm, day start, day end)."""
    days = []
    lt = time.localtime(start)
    day = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    while day < end:
        nlt = time.localtime(day + 36 * 3600)
        nxt = time.mktime((nlt.tm_year, nlt.tm_mon, nlt.tm_mday, 0, 0, 0, 0, 0, -1))
        days.append((time.strftime("%d/%m", time.localtime(day)), max(day, start), min(nxt, end)))
        day = nxt
    return days


# ------------------------------------------------------------------ builder
class ReportBuilder:
    def __init__(self, db, clock: Callable[[], float] = time.time) -> None:
        self.db = db
        self.clock = clock

    def build(self, sections: list[str], start: float, end: float, generated_by: str = "") -> Report:
        if end <= start:
            raise ValueError("end must be after start")
        if end - start > MAX_SPAN_DAYS * 86400 + 3600:
            raise ValueError(f"period is limited to {MAX_SPAN_DAYS} days (history retention)")
        out = []
        for key in sections:
            if key not in SECTIONS:
                raise ValueError(f"unknown section {key!r}")
            out.append(getattr(self, f"_{key}")(start, end))
        return Report("Laporan NEXUS", start, end, self.clock(), generated_by, out)

    # ------------------------------------------------------------ helpers
    def _q(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(sql, params)]

    def _one(self, sql: str, params: tuple = ()) -> dict[str, Any]:
        r = self.db.query_one(sql, params)
        return dict(r) if r else {}

    @staticmethod
    def _limit(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
        return (rows[:MAX_ROWS], len(rows) > MAX_ROWS)

    def _device_availability(self, start: float, end: float) -> dict[int, dict[str, Any]]:
        """Offline time and incidents per device from the recorded status changes."""
        before = {r["device_id"]: r["event"] for r in self._q(
            "SELECT h.device_id, h.event FROM device_history h JOIN ("
            " SELECT device_id, MAX(ts) AS ts FROM device_history WHERE ts < ? AND event IN ('new','online','offline')"
            " GROUP BY device_id) last ON last.device_id = h.device_id AND last.ts = h.ts"
            " WHERE h.event IN ('new','online','offline')", (start,))}
        events: dict[int, list[tuple[float, str]]] = {}
        for r in self._q("SELECT device_id, ts, event FROM device_history WHERE ts >= ? AND ts < ?"
                         " AND event IN ('new','online','offline') ORDER BY ts", (start, end)):
            events.setdefault(r["device_id"], []).append((r["ts"], r["event"]))
        out = {}
        for dev in self._q("SELECT id, first_seen FROM devices"):
            did = dev["id"]
            begin = max(start, dev["first_seen"] or start)
            if begin >= end:
                continue
            state = "offline" if before.get(did) == "offline" else ("online" if did in before else None)
            t, offline, incidents = begin, 0.0, 0
            for ts, ev in events.get(did, []):
                if state == "offline":
                    offline += ts - t
                new_state = "offline" if ev == "offline" else "online"
                if new_state == "offline" and state != "offline":
                    incidents += 1
                state, t = new_state, ts
            if state == "offline":
                offline += end - t
            observed = end - begin
            known = state is not None or did in events
            out[did] = {"offline_s": offline if known else None, "incidents": incidents,
                        "availability": (100.0 * (1 - offline / observed)) if known and observed > 0 else None}
        return out

    # ------------------------------------------------------------ sections
    def _overview(self, start: float, end: float) -> Section:
        s = Section("overview", SECTIONS["overview"]["title"])
        d = self._one("SELECT COUNT(*) n, SUM(status='online') online, SUM(status='offline') offline,"
                      " SUM(is_blocked) blocked FROM devices")
        new = self._one("SELECT COUNT(*) n FROM devices WHERE first_seen >= ? AND first_seen < ?", (start, end))
        c = self._one("SELECT COUNT(*) n, SUM(status='online') online, SUM(status='degraded') degraded,"
                      " SUM(status='offline') offline FROM cameras")
        cu = self._one("SELECT COUNT(*) n, SUM(status IN ('online','degraded')) up FROM camera_history WHERE ts >= ? AND ts < ?",
                       (start, end))
        n = {r["severity"]: r["n"] for r in self._q("SELECT severity, COUNT(*) n FROM notifications WHERE ts >= ? AND ts < ?"
                                                    " GROUP BY severity", (start, end))}
        lg = self._one("SELECT SUM(success=1) ok, SUM(success=0) bad FROM login_history WHERE ts >= ? AND ts < ?", (start, end))
        fw = self._one("SELECT COUNT(*) n FROM firewall_rules WHERE applied = 1 AND enabled = 1")
        tr = self._one("SELECT SUM(rx_bytes) rx, SUM(tx_bytes) tx FROM traffic_history WHERE scope='interface'"
                       " AND interface != 'lo' AND ts >= ? AND ts < ?", (start, end))
        s.summary = [
            ("Perangkat terdaftar", f"{d.get('n') or 0} (online {d.get('online') or 0}, offline {d.get('offline') or 0} saat ini)"),
            ("Perangkat baru dalam periode", str(new.get("n") or 0)),
            ("Perangkat diblokir firewall", str(d.get("blocked") or 0)),
            ("Kamera CCTV", f"{c.get('n') or 0} (online {c.get('online') or 0}, degraded {c.get('degraded') or 0}, "
                            f"offline {c.get('offline') or 0} saat ini)"),
            ("Uptime CCTV rata-rata", fmt_pct(100.0 * cu["up"] / cu["n"]) if cu.get("n") else "belum ada pemeriksaan dalam periode"),
            ("Notifikasi", f"kritis {n.get('critical', 0)}, peringatan {n.get('warning', 0)}, info {n.get('info', 0)}"),
            ("Login NEXUS", f"berhasil {lg.get('ok') or 0}, gagal {lg.get('bad') or 0}"),
            ("Aturan firewall berlaku", str(fw.get("n") or 0)),
            ("Traffic server (semua interface)", f"masuk {fmt_bytes(tr.get('rx') or 0)}, keluar {fmt_bytes(tr.get('tx') or 0)}"
             if tr.get("rx") is not None else "belum ada data traffic dalam periode"),
        ]
        return s

    def _devices(self, start: float, end: float) -> Section:
        s = Section("devices", SECTIONS["devices"]["title"])
        avail = self._device_availability(start, end)
        devs = self._q("SELECT d.*, c.name AS category FROM devices d LEFT JOIN device_categories c ON c.id = d.category_id")
        rows = []
        for d in sorted(devs, key=lambda x: _ipkey(x["ip"])):
            a = avail.get(d["id"], {})
            rows.append({"name": d["custom_name"] or d["hostname"] or d["ip"] or d["mac"],
                         "ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"], "category": d["category"],
                         "status": d["status"], "blocked": "ya" if d["is_blocked"] else "",
                         "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                         "incidents": a.get("incidents"), "offline_s": a.get("offline_s"), "availability": a.get("availability")})
        rows, cut = self._limit(rows)
        s.tables.append(Table("Daftar perangkat", [
            Column("name", "Nama"), Column("ip", "IP"), Column("mac", "MAC"), Column("vendor", "Vendor"),
            Column("category", "Kategori", width=1.2), Column("status", "Status", width=0.9),
            Column("blocked", "Diblokir", width=0.8),
            Column("incidents", "Insiden offline", "int"), Column("offline_s", "Lama offline", "duration"),
            Column("availability", "Ketersediaan", "pct"), Column("last_seen", "Terakhir terlihat", "ts")], rows,
            note="Ketersediaan dihitung dari perubahan status online/offline yang tercatat oleh scan berkala.", truncated=cut))
        new = [r for r in rows if r["first_seen"] and start <= r["first_seen"] < end]
        s.tables.append(Table("Perangkat baru dalam periode", [Column("first_seen", "Pertama terlihat", "ts"),
                              Column("name", "Nama"), Column("ip", "IP"), Column("mac", "MAC"), Column("vendor", "Vendor")],
                              sorted(new, key=lambda r: r["first_seen"])))
        worst = sorted([r for r in rows if r["offline_s"]], key=lambda r: -r["offline_s"])[:10]
        if worst:
            s.charts.append(Chart("10 perangkat paling lama offline (jam)", "bar", [short_label(r["name"]) for r in worst],
                                  [("Jam offline", [round(r["offline_s"] / 3600, 1) for r in worst])], "jam"))
        online = sum(1 for r in rows if r["status"] == "online")
        s.summary = [("Jumlah perangkat", str(len(rows))), ("Online saat ini", str(online)),
                     ("Perangkat baru dalam periode", str(len(new))),
                     ("Total insiden offline", str(sum(r["incidents"] or 0 for r in rows)))]
        return s

    def _cctv(self, start: float, end: float) -> Section:
        s = Section("cctv", SECTIONS["cctv"]["title"])
        cams = self._q("SELECT id, name, ip, channel, location, status, video_codec FROM cameras")
        hist: dict[int, list[dict[str, Any]]] = {}
        for r in self._q("SELECT camera_id, ts, status, response_ms, error FROM camera_history WHERE ts >= ? AND ts < ?"
                         " ORDER BY ts", (start, end)):
            hist.setdefault(r["camera_id"], []).append(r)
        rows, incidents = [], []
        for c in sorted(cams, key=lambda x: (_ipkey(x["ip"]), x["channel"] or 0)):
            h = hist.get(c["id"], [])
            up = sum(1 for x in h if x["status"] in ("online", "degraded"))
            resp = [x["response_ms"] for x in h if x["response_ms"] is not None]
            n_inc, run_start = 0, None
            for i, x in enumerate(h):
                if x["status"] == "offline" and run_start is None:
                    run_start, n_inc, err = x["ts"], n_inc + 1, x["error"]
                if run_start is not None and (x["status"] != "offline" or i == len(h) - 1):
                    stop = x["ts"] if x["status"] != "offline" else None
                    incidents.append({"camera": c["name"], "start": run_start, "end": stop,
                                      "duration": (stop or end) - run_start, "error": err})
                    run_start = None
            last_err = next((x["error"] for x in reversed(h) if x["error"]), None)
            rows.append({"name": c["name"], "ip": c["ip"] + (f" ch{c['channel']}" if c["channel"] else ""),
                         "location": c["location"], "status": c["status"], "codec": c["video_codec"],
                         "checks": len(h), "uptime": 100.0 * up / len(h) if h else None, "incidents": n_inc,
                         "response": sum(resp) / len(resp) if resp else None, "last_error": last_err})
        s.tables.append(Table("Ketersediaan kamera", [
            Column("name", "Kamera"), Column("ip", "IP / channel"), Column("location", "Lokasi"), Column("status", "Status", width=0.9),
            Column("codec", "Codec", width=0.8), Column("checks", "Pemeriksaan", "int"), Column("uptime", "Uptime", "pct"),
            Column("incidents", "Insiden offline", "int"), Column("response", "Respons rata-rata", "ms"),
            Column("last_error", "Error terakhir")], rows,
            note="Uptime = pemeriksaan RTSP/ONVIF berkala yang berhasil (online atau degraded) dibagi seluruh pemeriksaan."))
        inc, cut = self._limit(sorted(incidents, key=lambda r: r["start"]))
        s.tables.append(Table("Kejadian kamera offline", [Column("camera", "Kamera"), Column("start", "Mulai", "ts"),
                              Column("end", "Pulih", "ts"), Column("duration", "Durasi", "duration"), Column("error", "Penyebab")],
                              inc, truncated=cut))
        measured = [r for r in rows if r["uptime"] is not None]
        if measured:
            s.charts.append(Chart("Uptime kamera (%)", "bar", [short_label(r["name"]) for r in measured],
                                  [("Uptime", [round(r["uptime"], 1) for r in measured])], "%"))
        total = sum(r["checks"] for r in rows)
        s.summary = [("Jumlah kamera", str(len(rows))), ("Pemeriksaan dalam periode", fmt_value(total, "int")),
                     ("Uptime rata-rata", fmt_pct(sum(r["uptime"] for r in measured) / len(measured)) if measured else "—"),
                     ("Kejadian offline", str(len(incidents)))]
        if not total:
            s.notes.append("Belum ada pemeriksaan kamera dalam periode ini.")
        return s

    def _traffic(self, start: float, end: float) -> Section:
        s = Section("traffic", SECTIONS["traffic"]["title"])
        days = period_days(start, end)
        rows = self._q("SELECT ts, interface, rx_bytes, tx_bytes, rx_rate_bps, tx_rate_bps FROM traffic_history"
                       " WHERE scope = 'interface' AND interface != 'lo' AND ts >= ? AND ts < ?", (start, end))
        ifaces = sorted({r["interface"] for r in rows})
        per: dict[tuple[str, int], list[int]] = {}
        peak: dict[str, list[float]] = {i: [0.0, 0.0] for i in ifaces}
        for r in rows:
            di = next((k for k, (_, a, b) in enumerate(days) if a <= r["ts"] < b), None)
            if di is None:
                continue
            acc = per.setdefault((r["interface"], di), [0, 0])
            acc[0] += r["rx_bytes"]
            acc[1] += r["tx_bytes"]
            peak[r["interface"]][0] = max(peak[r["interface"]][0], r["rx_rate_bps"] or 0)
            peak[r["interface"]][1] = max(peak[r["interface"]][1], r["tx_rate_bps"] or 0)
        table_rows = [{"day": days[di][0], "interface": i, "rx": v[0], "tx": v[1], "total": v[0] + v[1]}
                      for (i, di), v in sorted(per.items(), key=lambda kv: (kv[0][1], kv[0][0]))]
        s.tables.append(Table("Pemakaian data per hari", [Column("day", "Tanggal"), Column("interface", "Interface"),
                              Column("rx", "Masuk", "bytes"), Column("tx", "Keluar", "bytes"), Column("total", "Total", "bytes")],
                              table_rows, note="Hanya lalu lintas interface server NEXUS. Server bukan gateway, jadi "
                                               "pemakaian per perangkat di jaringan tidak bisa diukur."))
        totals = [{"interface": i, "rx": sum(v[0] for (j, _), v in per.items() if j == i),
                   "tx": sum(v[1] for (j, _), v in per.items() if j == i),
                   "peak_rx": peak[i][0] / 8, "peak_tx": peak[i][1] / 8} for i in ifaces]
        s.tables.append(Table("Total per interface", [Column("interface", "Interface"), Column("rx", "Masuk", "bytes"),
                              Column("tx", "Keluar", "bytes"), Column("peak_rx", "Puncak masuk /dtk", "bytes"),
                              Column("peak_tx", "Puncak keluar /dtk", "bytes")], totals))
        if table_rows:
            first = min(di for _, di in per)
            labels = [d[0] for d in days[first:]]
            rx = [sum(v[0] for (i, di), v in per.items() if di == k) / 1024 ** 2 for k in range(first, len(days))]
            tx = [sum(v[1] for (i, di), v in per.items() if di == k) / 1024 ** 2 for k in range(first, len(days))]
            s.charts.append(Chart("Pemakaian data per hari (MB, semua interface)", "bar", labels,
                                  [("Masuk", [round(x, 1) for x in rx]), ("Keluar", [round(x, 1) for x in tx])], "MB"))
        else:
            s.notes.append("Belum ada data traffic dalam periode ini.")
        s.summary = [(f"Total {t['interface']}", f"masuk {fmt_bytes(t['rx'])}, keluar {fmt_bytes(t['tx'])}") for t in totals]
        return s

    def _wifi(self, start: float, end: float) -> Section:
        s = Section("wifi", SECTIONS["wifi"]["title"])
        rows = self._q("SELECT ts, interface, status, ssid, signal_dbm FROM wifi_history WHERE ts >= ? AND ts < ? ORDER BY ts",
                       (start, end))
        by: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            by.setdefault(r["interface"], []).append(r)
        table = []
        for iface, rs in sorted(by.items()):
            sig = [r["signal_dbm"] for r in rs if r["signal_dbm"] is not None]
            conn = sum(1 for r in rs if r["status"] == "connected")
            drops = sum(1 for a, b in zip(rs, rs[1:]) if a["status"] == "connected" and b["status"] != "connected")
            table.append({"interface": iface, "ssid": ", ".join(sorted({r["ssid"] for r in rs if r["ssid"]})) or None,
                          "samples": len(rs), "connected": 100.0 * conn / len(rs), "drops": drops,
                          "avg": sum(sig) / len(sig) if sig else None, "min": min(sig) if sig else None,
                          "max": max(sig) if sig else None})
        s.tables.append(Table("Koneksi Wi-Fi server", [Column("interface", "Interface"), Column("ssid", "SSID"),
                              Column("samples", "Sampel", "int"), Column("connected", "Tersambung", "pct"),
                              Column("drops", "Putus", "int"), Column("avg", "Sinyal rata-rata (dBm)", "float"),
                              Column("min", "Terlemah (dBm)", "float"), Column("max", "Terkuat (dBm)", "float")], table,
                              note="Diukur dari adapter Wi-Fi server NEXUS sendiri."))
        if rows:
            days = period_days(start, end)
            series = {}
            for iface, rs in by.items():
                vals = []
                for _, a, b in days:
                    v = [r["signal_dbm"] for r in rs if a <= r["ts"] < b and r["signal_dbm"] is not None]
                    vals.append(round(sum(v) / len(v), 1) if v else None)
                series[iface] = vals
            first = min(next((k for k, v in enumerate(vals) if v is not None), len(days)) for vals in series.values())
            s.charts.append(Chart("Sinyal Wi-Fi rata-rata harian (dBm)", "line", [d[0] for d in days[first:]],
                                  [(n, v[first:]) for n, v in series.items()], "dBm"))
        else:
            s.notes.append("Belum ada data Wi-Fi dalam periode ini.")
        return s

    def _notifications(self, start: float, end: float) -> Section:
        s = Section("notifications", SECTIONS["notifications"]["title"])
        sev = {r["severity"]: r["n"] for r in self._q("SELECT severity, COUNT(*) n FROM notifications WHERE ts >= ? AND ts < ?"
                                                      " GROUP BY severity", (start, end))}
        cats = self._q("SELECT category, COUNT(*) n FROM notifications WHERE ts >= ? AND ts < ? GROUP BY category"
                       " ORDER BY n DESC", (start, end))
        s.summary = [("Kritis", str(sev.get("critical", 0))), ("Peringatan", str(sev.get("warning", 0))),
                     ("Info", str(sev.get("info", 0)))]
        s.tables.append(Table("Jumlah per kategori", [Column("category", "Kategori"), Column("n", "Jumlah", "int")], cats))
        items, cut = self._limit(self._q("SELECT ts, severity, category, title, message FROM notifications WHERE ts >= ? AND ts < ?"
                                         " AND severity IN ('warning','critical') ORDER BY ts", (start, end)))
        s.tables.append(Table("Notifikasi peringatan & kritis", [Column("ts", "Waktu", "ts"), Column("severity", "Tingkat", width=0.9),
                              Column("category", "Kategori", width=1.4), Column("title", "Judul", width=2.2),
                              Column("message", "Pesan", width=4.5)],
                              items, truncated=cut))
        if cats:
            top = cats[:10]
            s.charts.append(Chart("Notifikasi per kategori", "bar", [short_label(c["category"], 18) for c in top],
                                  [("Jumlah", [c["n"] for c in top])]))
        return s

    def _remote(self, start: float, end: float) -> Section:
        s = Section("remote", SECTIONS["remote"]["title"])
        grp = self._q("SELECT method, event, status, COUNT(*) n FROM remote_events WHERE ts >= ? AND ts < ?"
                      " GROUP BY method, event, status ORDER BY method, n DESC", (start, end))
        s.tables.append(Table("Kejadian per metode", [Column("method", "Metode"), Column("event", "Kejadian"),
                              Column("status", "Status"), Column("n", "Jumlah", "int")], grp))
        ev, cut = self._limit(self._q("SELECT ts, method, event, status, detail FROM remote_events WHERE ts >= ? AND ts < ?"
                                      " ORDER BY ts", (start, end)))
        s.tables.append(Table("Riwayat kejadian", [Column("ts", "Waktu", "ts"), Column("method", "Metode"),
                              Column("event", "Kejadian"), Column("status", "Status", width=1.1), Column("detail", "Detail", width=5)], ev,
                              truncated=cut))
        s.summary = [("Kejadian akses jarak jauh", str(sum(g["n"] for g in grp)))]
        return s

    def _security(self, start: float, end: float) -> Section:
        s = Section("security", SECTIONS["security"]["title"])
        lg = self._one("SELECT SUM(success=1) ok, SUM(success=0) bad, COUNT(DISTINCT CASE WHEN success=0 THEN client_ip END) ips"
                       " FROM login_history WHERE ts >= ? AND ts < ?", (start, end))
        by_ip = self._q("SELECT client_ip, COUNT(*) n, MAX(ts) last FROM login_history WHERE success = 0 AND ts >= ? AND ts < ?"
                        " GROUP BY client_ip ORDER BY n DESC LIMIT 20", (start, end))
        logins, cut = self._limit(self._q("SELECT ts, username, client_ip, success, reason FROM login_history"
                                          " WHERE ts >= ? AND ts < ? ORDER BY ts", (start, end)))
        for r in logins:
            r["result"] = "berhasil" if r.pop("success") else "gagal"
        actions = self._q("SELECT action, COUNT(*) n FROM audit_logs WHERE ts >= ? AND ts < ? GROUP BY action ORDER BY n DESC",
                          (start, end))
        fw = self._q("SELECT ts, username, action, target, detail, success FROM audit_logs WHERE action LIKE 'firewall.%'"
                     " AND ts >= ? AND ts < ? ORDER BY ts", (start, end))
        for r in fw:
            r["result"] = "ok" if r.pop("success") else "gagal"
        s.summary = [("Login berhasil", str(lg.get("ok") or 0)), ("Login gagal", str(lg.get("bad") or 0)),
                     ("Alamat dengan login gagal", str(lg.get("ips") or 0)),
                     ("Aksi tercatat di audit", fmt_value(sum(a["n"] for a in actions), "int"))]
        s.tables.append(Table("Login gagal per alamat", [Column("client_ip", "Alamat"), Column("n", "Jumlah", "int"),
                              Column("last", "Terakhir", "ts")], by_ip))
        s.tables.append(Table("Riwayat login", [Column("ts", "Waktu", "ts"), Column("username", "Pengguna"),
                              Column("client_ip", "Alamat"), Column("result", "Hasil", width=0.9), Column("reason", "Keterangan")],
                              logins, truncated=cut))
        s.tables.append(Table("Aksi audit", [Column("action", "Aksi"), Column("n", "Jumlah", "int")], actions))
        s.tables.append(Table("Perubahan firewall", [Column("ts", "Waktu", "ts"), Column("username", "Oleh"),
                              Column("action", "Aksi"), Column("target", "Target"), Column("result", "Hasil"),
                              Column("detail", "Detail", width=4)], fw))
        return s


def parse_period(preset: str | None, start: str | None, end: str | None, now: float) -> tuple[float, float]:
    """preset 24h/7d/30d/90d, or start/end as local dates YYYY-MM-DD (end inclusive)."""
    if start or end:
        try:
            a = time.mktime(time.strptime(start, "%Y-%m-%d")) if start else now - 7 * 86400
            b = time.mktime(time.strptime(end, "%Y-%m-%d")) + 86400 if end else now
        except (ValueError, TypeError):
            raise ValueError("dates must be YYYY-MM-DD") from None
        return a, min(b, now)
    spans = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400}
    if (preset or "7d") not in spans:
        raise ValueError("period must be 24h, 7d, 30d or 90d")
    return now - spans[preset or "7d"], now


def flat_rows(table: Table) -> list[list[Any]]:
    """Raw values for spreadsheets/CSV (numbers stay numbers; times as local text)."""
    out = []
    for r in table.rows:
        row = []
        for c in table.columns:
            v = r.get(c.key)
            if c.kind == "ts":
                v = fmt_ts(v) if v else None
            elif c.kind == "pct" and v is not None:
                v = round(v, 2)
            elif c.kind == "duration" and v is not None:
                v = round(v / 3600, 2)
            elif isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False)
            row.append(v)
        out.append(row)
    return out


def column_header(c: Column) -> str:
    return {"pct": f"{c.label} (%)", "duration": f"{c.label} (jam)", "bytes": f"{c.label} (byte)"}.get(c.kind, c.label)
