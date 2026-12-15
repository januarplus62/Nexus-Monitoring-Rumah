// Reports (spec §19): choose period + sections, preview the figures, export PDF / Excel / CSV.
// All figures come from /api/reports, computed from stored history; nothing is estimated in the browser.
import { h, clear, api, busy, pageHead, panel, notice, kv, toast, can, badge } from "../core.js";

const PERIODS = [["24h", "24 jam terakhir"], ["7d", "7 hari terakhir"], ["30d", "30 hari terakhir"], ["90d", "90 hari terakhir"], ["custom", "Pilih tanggal…"]];
const FORMATS = [["pdf", "PDF"], ["xlsx", "Excel"], ["csv", "CSV"]];
const isoDay = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

export async function render(root) {
  const meta = await api("/api/reports/sections");
  const allowed = meta.sections.filter(s => s.allowed);
  const picked = new Set(allowed.map(s => s.key));
  const period = h("select", { "aria-label": "Periode" }, PERIODS.map(([v, t]) => h("option", { value: v, selected: v === "7d" }, t)));
  const today = new Date(), weekAgo = new Date(Date.now() - 6 * 86400e3), oldest = new Date(Date.now() - meta.retention_days * 86400e3);
  const start = h("input", { type: "date", value: isoDay(weekAgo), min: isoDay(oldest), max: isoDay(today), "aria-label": "Dari tanggal" });
  const end = h("input", { type: "date", value: isoDay(today), min: isoDay(oldest), max: isoDay(today), "aria-label": "Sampai tanggal" });
  const dates = h("span", { class: "rep-dates", hidden: true }, start, h("span", { class: "faint" }, "s/d"), end);
  const checks = h("div", { class: "rep-sections" }, meta.sections.map(sec => {
    const cb = h("input", { type: "checkbox", checked: sec.allowed, disabled: !sec.allowed,
      onchange: () => { cb.checked ? picked.add(sec.key) : picked.delete(sec.key); schedule(); } });
    return h("label", { class: sec.allowed ? "" : "faint", title: sec.allowed ? "" : "Perlu izin melihat audit" }, cb, " ", sec.title);
  }));
  const out = h("div"), status = h("span", { class: "faint small" });
  const exportBtns = FORMATS.map(([fmt, label]) => h("button", { class: fmt === "pdf" ? "primary" : "", onclick: e => download(e.currentTarget, fmt) }, `Export ${label}`));

  clear(root, pageHead("Reports", ...exportBtns),
    panel("Laporan", h("div", { class: "rep-controls" }, h("label", { class: "field" }, "Periode", h("span", { class: "rep-period" }, period, dates)),
      h("div", { class: "field" }, "Bagian laporan", checks)),
      h("p", { class: "faint small" }, `Data riwayat disimpan ${meta.retention_days} hari (maksimal ${meta.max_span_days} hari per laporan). `,
        "PDF memuat grafik dan maksimal 400 baris per tabel; Excel dan CSV memuat semua baris. CSV berisi beberapa tabel dikemas dalam ZIP."),
      status),
    can("system.manage") ? schedulePanel(meta) : null,
    out);
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  function query() {
    if (!picked.size) throw new Error("Pilih minimal satu bagian laporan");
    const q = { sections: [...picked].join(",") };
    if (period.value === "custom") {
      if (!start.value || !end.value || start.value > end.value) throw new Error("Rentang tanggal tidak valid");
      q.start = start.value; q.end = end.value;
    } else q.period = period.value;
    return q;
  }
  let timer = null, seq = 0;
  function schedule() { clearTimeout(timer); timer = setTimeout(() => load().catch(() => {}), 300); }
  period.onchange = () => { dates.hidden = period.value !== "custom"; schedule(); };
  start.onchange = end.onchange = schedule;

  async function load() {
    const my = ++seq;
    let q;
    try { q = query(); } catch (e) { clear(out, notice(e.message, "warn")); return; }
    status.textContent = "Menghitung…";
    let rep;
    try { rep = await api("/api/reports/preview", { query: q }); }
    catch (e) { if (my === seq) { status.textContent = ""; clear(out, notice(e.message, "bad")); } return; }
    if (my !== seq) return;
    status.textContent = `Periode ${fmt(rep.start)} – ${fmt(rep.end)} · dihitung ${fmt(rep.generated_at)}`;
    clear(out, rep.sections.map(sec => panel(sec.title,
      sec.summary.length ? kv(sec.summary) : null,
      sec.notes.map(n => notice(n)),
      sec.charts.length ? h("p", { class: "faint small" }, `Grafik di PDF/Excel: ${sec.charts.map(c => c.title).join("; ")}`) : null,
      sec.tables.map(tableView))));
    [...out.children].forEach(c => c.style.marginBottom = "14px");
  }

  function tableView(t) {
    const head = h("h3", { class: "rep-table-title" }, t.title, h("span", { class: "faint small" }, ` · ${t.total} baris`));
    if (!t.rows.length) return h("div", {}, head, h("p", { class: "faint small" }, "Tidak ada data dalam periode ini."));
    const right = new Set(["int", "float", "pct", "bytes", "duration", "ms"]);
    return h("div", { class: "rep-table" }, head, t.note ? h("p", { class: "faint small" }, t.note) : null,
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, t.columns.map(c => h("th", { class: right.has(c.kind) ? "right" : "" }, c.label)))),
        h("tbody", {}, t.rows.map(r => h("tr", {}, r.map((v, i) => h("td", { class: right.has(t.columns[i].kind) ? "right" : "wrap" }, v))))))),
      t.rows.length < t.total ? h("p", { class: "faint small" }, `Pratinjau ${t.rows.length} dari ${t.total} baris; semua baris ada di export Excel/CSV.`) : null);
  }

  async function download(btn, fmt_) {
    let q;
    try { q = query(); } catch (e) { toast(e.message, "warn"); return; }
    await busy(btn, async () => {
      const qs = new URLSearchParams({ ...q, format: fmt_ });
      const res = await fetch(`/api/reports/export?${qs}`, { credentials: "same-origin" });
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try { const j = await res.json(); msg = typeof j.detail === "string" ? j.detail : msg; } catch { /* not JSON */ }
        throw new Error(`Export gagal: ${msg}`);
      }
      const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "")?.[1] || `nexus-laporan.${fmt_}`;
      const url = URL.createObjectURL(await res.blob());
      const a = h("a", { href: url, download: name, hidden: true });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      toast(`${name} diunduh`, "ok");
    });
  }

  await load();
}

const FREQS = [["daily", "Harian"], ["weekly", "Mingguan"], ["monthly", "Bulanan"]];
const DAYS = ["Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu"];
const SPAN = { daily: "hari kemarin (00:00–24:00)", weekly: "7 hari sebelum hari kirim", monthly: "bulan kalender sebelumnya" };

// Scheduled report -> Telegram (administrators). The server builds and sends it; this panel only edits the schedule.
function schedulePanel(meta) {
  const body = h("div", {}, h("p", { class: "faint small" }, "Memuat jadwal…"));
  const box = panel("Laporan otomatis ke Telegram", body);
  load().catch(e => clear(body, notice(e.message, "bad")));
  return box;

  async function load(st) {
    st = st || await api("/api/reports/schedule");
    const s = st.settings;
    const enabled = h("input", { type: "checkbox", checked: s.enabled });
    const freq = h("select", { "aria-label": "Frekuensi" }, FREQS.map(([v, t]) => h("option", { value: v, selected: v === s.frequency }, t)));
    const time = h("input", { type: "time", value: s.time, "aria-label": "Jam kirim", required: true });
    const weekday = h("select", { "aria-label": "Hari kirim" }, DAYS.map((d, i) => h("option", { value: i, selected: i === s.weekday }, d)));
    const monthday = h("select", { "aria-label": "Tanggal kirim" }, Array.from({ length: 28 }, (_, i) => h("option", { value: i + 1, selected: i + 1 === s.monthday }, `tgl ${i + 1}`)));
    const format = h("select", { "aria-label": "Format" }, [["pdf", "PDF"], ["xlsx", "Excel"]].map(([v, t]) => h("option", { value: v, selected: v === s.format }, t)));
    const picked = new Set(s.sections);
    const secs = h("div", { class: "rep-sections" }, meta.sections.map(sec => {
      const cb = h("input", { type: "checkbox", checked: picked.has(sec.key), disabled: !sec.allowed,
        onchange: () => cb.checked ? picked.add(sec.key) : picked.delete(sec.key) });
      return h("label", { class: sec.allowed ? "" : "faint" }, cb, " ", sec.title);
    }));
    const dayField = h("span", { class: "rep-period" });
    const span = h("span", { class: "faint small" });
    const sync = () => {
      clear(dayField, freq.value === "weekly" ? weekday : freq.value === "monthly" ? monthday : null);
      span.textContent = `Periode laporan: ${SPAN[freq.value]}.`;
    };
    freq.onchange = sync; sync();
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      if (!picked.size) throw new Error("Pilih minimal satu bagian laporan");
      if (!time.value) throw new Error("Isi jam kirim");
      const next = await api("/api/reports/schedule", { method: "PUT", body: {
        enabled: enabled.checked, frequency: freq.value, time: time.value, weekday: +weekday.value,
        monthday: +monthday.value, format: format.value, sections: [...picked] } });
      toast(next.settings.enabled ? `Jadwal disimpan · kirim berikutnya ${fmt(next.next_run)}` : "Jadwal disimpan (nonaktif)", "ok");
      await load(next);
    }) }, "Simpan jadwal");
    const sendBtn = h("button", { disabled: !st.telegram.configured, onclick: () => busy(sendBtn, async () => {
      const e = await api("/api/reports/schedule/send", { method: "POST" });
      e.ok ? toast(`Laporan terkirim ke Telegram (${e.file})`, "ok") : toast(`Gagal mengirim: ${e.detail}`, "bad", 9000);
      await load();
    }) }, "Kirim sekarang");
    const state = !st.telegram.configured ? badge("warning", "Telegram belum diatur")
      : s.enabled ? badge("online", "Aktif") : badge("unknown", "Nonaktif");
    clear(body,
      h("div", { class: "rep-sched-head" }, state,
        s.enabled && st.next_run ? h("span", { class: "small" }, `Kirim berikutnya: ${fmt(st.next_run)} · periode ${fmt(st.next_period.start)} – ${fmt(st.next_period.end)}`) : null),
      !st.telegram.configured ? notice("Isi token bot dan chat ID Telegram dulu di menu Notifications → Saluran. Laporan dikirim ke chat yang sama dengan notifikasi.", "warn") : null,
      st.retry ? notice(`Pengiriman terakhir gagal; dicoba ulang (percobaan ${st.retry.attempts}) pada ${fmt(st.retry.next_try)}.`, "warn") : null,
      h("div", { class: "rep-controls" },
        h("label", { class: "field" }, "Status", h("span", { class: "rep-period" }, enabled, " Aktifkan pengiriman otomatis")),
        h("label", { class: "field" }, "Frekuensi", h("span", { class: "rep-period" }, freq, dayField, time)),
        h("label", { class: "field" }, "Format", format),
        h("div", { class: "field" }, "Bagian laporan", secs)),
      h("p", {}, span, h("span", { class: "faint small" }, " Data dihitung dari riwayat tersimpan saat jadwal tiba; isi pesan Telegram memuat angka ringkasan, file terlampir.")),
      h("div", { class: "rep-sched-actions" }, save, sendBtn,
        h("span", { class: "faint small" }, `“Kirim sekarang” mengirim periode ${fmt(st.manual_period.start)} – ${fmt(st.manual_period.end)} dengan pengaturan tersimpan.`)),
      history(st.history));
  }

  function history(rows) {
    if (!rows.length) return h("p", { class: "faint small" }, "Belum ada laporan terkirim.");
    return h("div", { class: "table-wrap rep-sched-hist" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Waktu", "Pemicu", "Periode", "Hasil", "Keterangan"].map(c => h("th", {}, c)))),
      h("tbody", {}, rows.slice(0, 10).map(r => h("tr", {},
        h("td", {}, fmt(r.ts)),
        h("td", {}, r.trigger === "manual" ? `manual${r.by ? ` (${r.by})` : ""}` : r.trigger === "telegram" ? `bot Telegram${r.by ? ` (${r.by})` : ""}` : "jadwal"),
        h("td", {}, r.start ? `${fmt(r.start)} – ${fmt(r.end)}` : "—"),
        h("td", {}, r.ok ? badge("online", "terkirim") : badge(r.missed ? "unknown" : "offline", r.missed ? "terlewat" : "gagal")),
        h("td", { class: "wrap small" }, r.ok ? `${r.file} · ${Math.max(1, Math.round((r.bytes || 0) / 1024))} KB · ${r.seconds} dtk` : (r.detail || "—")))))));
  }
}

function fmt(ts) {
  return new Date(ts * 1000).toLocaleString("id-ID", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}
