import { h, clear, api, can, busy, num, bytes, dt, ago, duration, badge, panel, stat, pageHead, table, notice, toast, kv, confirmDialog } from "../core.js";

const RESULT_TEXT = { ok: "berhasil", failed: "gagal", skipped: "dilewati", gave_up: "dihentikan", detected: "terdeteksi", recovered: "pulih" };
const ACTION_TEXT = { module_failed: "modul gagal", restart_module: "restart modul", manual_restart: "restart manual",
  revive_job: "hidupkan ulang tugas", job_failing: "tugas gagal berulang", api_check: "cek API", database_check: "cek database",
  lag: "event loop tertunda", gateway_down: "router terputus", resync: "sinkronisasi ulang", disconnected: "remote terputus",
  recheck: "uji ulang remote", reconnected: "remote tersambung kembali" };
import { lineChart } from "../chart.js";

export async function render(root, { subscribe }) {
  const cards = h("div", { class: "grid cards" }), modBox = h("div"), jobBox = h("div"), dbBox = h("div");
  const recBox = h("div"), recHist = h("div");
  const admin = can("system.manage");
  const resync = admin ? h("button", { class: "small", onclick: () => busy(resync, async () => {
    const r = await api("/api/recovery/resync", { method: "POST" });
    toast(`Dijalankan sekarang: ${r.triggered.join(", ") || "tidak ada"}`, "ok"); setTimeout(() => loadRecovery().catch(() => {}), 1500);
  }) }, "Sinkronisasi sekarang") : null;
  const cpu = lineChart({ series: [], yFormat: v => `${num(v, 0)}%`, xFormat: (v, full) => full ? dt(v) : new Date(v * 1000).toLocaleTimeString("id-ID").slice(0, 5), yMax: 100, height: 160 });
  const samples = [];
  clear(root, pageHead("System Health"), cards, panel("CPU & memori (sejak halaman dibuka)", cpu.el),
    panel(["Auto Recovery", h("span", { class: "actions" }, resync)], recBox, recHist),
    h("div", { class: "grid cols-2" }, panel("Modul", modBox), panel("Database", dbBox)), panel("Job terjadwal", jobBox));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  function drawHealth(hl) {
    const mem = hl.memory || {}, disk = hl.disk || {};
    clear(cards,
      stat("CPU", hl.cpu_percent === null ? "—" : `${num(hl.cpu_percent)}%`, `${hl.cpu_count} core`, hl.cpu_percent),
      stat("Load average", `${num(hl.load?.["1m"], 2)}`, `5m ${num(hl.load?.["5m"], 2)} · 15m ${num(hl.load?.["15m"], 2)}`),
      stat("Memori", `${num(mem.percent)}%`, `${bytes(mem.available)} tersedia dari ${bytes(mem.total)}`, mem.percent),
      stat("Swap", mem.swap_total ? `${num(100 - mem.swap_free / mem.swap_total * 100)}%` : "—", `${bytes(mem.swap_total - mem.swap_free)} / ${bytes(mem.swap_total)}`),
      stat("Disk data", `${num(disk.percent)}%`, `${bytes(disk.used)} / ${bytes(disk.total)}`, disk.percent),
      stat("Uptime host", duration(hl.host_uptime), hl.hostname),
      stat("Proses NEXUS", bytes(hl.nexus_rss), `RSS · uptime ${duration(hl.nexus_uptime)}`));
    samples.push(hl); if (samples.length > 240) samples.shift();
    cpu.update([{ name: "CPU", cls: "s1", points: samples.map(s => [s.timestamp, s.cpu_percent]) },
                { name: "Memori", cls: "s3", points: samples.map(s => [s.timestamp, s.memory?.percent ?? null]) }]);
  }
  async function loadStatus() {
    const st = await api("/api/system/status");
    clear(modBox, table([
      { key: "name", label: "Modul", render: m => h("code", {}, m.name) }, { key: "state", label: "Status", render: m => badge(m.state === "running" ? "ok" : "bad", m.state) },
      { key: "error", label: "Error", render: m => m.error || "—" },
    ], Object.entries(st.modules).map(([name, v]) => ({ name, ...v }))),
      h("p", { class: "faint small" }, `Berjalan sejak ${dt(st.started_at)} · klien WebSocket: ${st.websocket_clients} · error handler event: ${st.event_handler_errors}`));
    clear(jobBox, table([
      { key: "name", label: "Job", render: j => h("code", {}, j.name), sort: true },
      { key: "interval", label: "Interval", render: j => `${num(j.interval, 0)} dtk`, class: "right" },
      { key: "run_count", label: "Jalan", class: "right", sort: true },
      { key: "failure_count", label: "Gagal", class: "right", sort: true, render: j => j.failure_count ? h("span", { class: "s-bad" }, String(j.failure_count)) : "0" },
      { key: "last_success", label: "Sukses terakhir", render: j => ago(j.last_success) },
      { key: "last_duration", label: "Durasi", render: j => j.last_duration !== null ? `${num(j.last_duration, 2)} dtk` : "—", class: "right hide-sm" },
      { key: "last_error", label: "Error terakhir", render: j => h("span", { class: "small wrap" }, j.last_error || "—"), class: "hide-sm" },
    ], st.jobs));
    const db = st.database || {};
    clear(dbBox, kv([["Ukuran", bytes(db.size_bytes)], ["Mode jurnal", db.journal_mode], ["Versi skema", db.schema_version]]),
      table([{ key: "t", label: "Tabel", sort: true }, { key: "n", label: "Baris", class: "right", sort: true }],
        Object.entries(db.row_counts || {}).map(([t, n]) => ({ t, n }))));
  }
  async function loadRecovery() {
    const [r, hist] = await Promise.all([api("/api/recovery"), api("/api/recovery/history", { query: { limit: 30 } })]);
    const sys = r.systemd || {}, a = r.api || {}, d = r.database || {};
    const restart = name => h("button", { class: "small", onclick: e => busy(e.currentTarget, async () => {
      if (!await confirmDialog(`Jalankan ulang modul ${name}? Modul lain tidak terpengaruh.`, { danger: false })) return;
      const res = await api(`/api/recovery/modules/${encodeURIComponent(name)}/restart`, { method: "POST" });
      toast(res.state === "running" ? `Modul ${name} berjalan` : `Gagal: ${res.error}`, res.state === "running" ? "ok" : "bad");
      loadRecovery().catch(() => {}); loadStatus().catch(() => {});
    }) }, "Restart");
    const failed = Object.entries(r.modules).filter(([, v]) => v.state !== "running");
    clear(recBox,
      kv([["Watchdog terakhir", r.last_pass ? `${ago(r.last_pass)} (tiap ${num(r.interval_s, 0)} dtk)` : "belum berjalan"],
        ["API health check", a.url ? h("span", {}, badge(a.ok ? "ok" : a.ok === false ? "bad" : "unknown", a.ok ? "OK" : a.ok === false ? `gagal ${a.failures}×` : "belum"),
          " ", h("code", { class: "small" }, a.url), a.last_error ? h("span", { class: "small wrap" }, ` — ${a.last_error}`) : null) : "tidak dikonfigurasi"],
        ["Database", h("span", {}, badge(d.ok ? "ok" : "bad", d.ok ? "baca/tulis OK" : "bermasalah"), d.last_error ? ` ${d.last_error}` : "")],
        ["Event loop", `tertunda ${num(r.event_loop.last_lag_s * 1000, 0)} ms (maks. sejak cek terakhir ${num(r.event_loop.max_lag_s, 2)} dtk)`],
        ["Modul bermasalah", failed.length ? h("span", {}, failed.map(([n, v]) => h("div", {}, h("code", {}, n), " ", badge("bad", v.state),
          r.recovering[n] ? ` percobaan ${r.recovering[n].attempts}/${r.max_attempts}${r.recovering[n].gave_up ? " — dihentikan" : ""} ` : " ",
          admin ? restart(n) : null))) : "tidak ada"],
        ["Tugas gagal berulang", r.failing_jobs.length ? r.failing_jobs.join(", ") : "tidak ada"],
        ["Router", r.gateway_down_since ? h("span", { class: "s-bad" }, `tidak terjangkau sejak ${dt(r.gateway_down_since)}`) : "tidak ada gangguan tercatat"],
        ["Uji ulang remote", r.remote_rechecks.length ? r.remote_rechecks.join(", ") : "tidak ada"],
        ["systemd", sys.notify_socket ? `watchdog aktif · ping terakhir ${ago(sys.last_watchdog)}` : "tidak dijalankan oleh systemd — pasang dengan sudo scripts/install.sh"]]),
      h("p", { class: "faint small" }, `Modul yang gagal dijalankan ulang otomatis dengan jeda bertambah, maksimal ${r.max_attempts}× lalu dihentikan dan dinotifikasi. `,
        "Daemon sistem (tailscaled, zerotier-one, wg-quick) tidak di-restart NEXUS karena butuh root — dikelola systemd/administrator."));
    clear(recHist, h("h3", {}, "Riwayat pemulihan"), table([
      { key: "ts", label: "Waktu", render: x => h("span", { class: "nowrap" }, dt(x.ts)) },
      { key: "target", label: "Target", render: x => h("code", {}, x.target) },
      { key: "action", label: "Tindakan", render: x => ACTION_TEXT[x.action] || x.action },
      { key: "result", label: "Hasil", render: x => badge(x.result, RESULT_TEXT[x.result] || x.result) },
      { key: "detail", label: "Detail", class: "hide-sm", render: x => h("span", { class: "small wrap" },
        [x.attempt ? `percobaan ${x.attempt}` : null, ...Object.entries(x.detail || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`)]
          .filter(Boolean).join(" · ") || "—") },
    ], hist, { empty: "Belum ada kejadian pemulihan — semua modul berjalan normal." }));
  }
  try { drawHealth(await api("/api/system/health")); await loadStatus(); await loadRecovery(); }
  catch (e) { if (e.status !== 401) cards.append(notice(e.message, "bad")); }
  const unsub = subscribe("system.health", m => drawHealth(m.payload));
  const t = setInterval(() => Promise.all([loadStatus(), loadRecovery()]).catch(e => e.status !== 401 && toast(e.message, "bad")), 30000);
  const unsub2 = subscribe("recovery.", () => loadRecovery().catch(() => {}));
  return () => { unsub(); unsub2(); clearInterval(t); };
}
