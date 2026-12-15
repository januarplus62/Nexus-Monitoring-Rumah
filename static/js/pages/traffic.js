import { h, clear, api, bps, bytes, dt, timeOnly, panel, pageHead, notice, table, toast, downloadCsv } from "../core.js";
import { lineChart } from "../chart.js";

const XF = { realtime: v => timeOnly(v), hour: v => timeOnly(v).slice(0, 5), day: v => timeOnly(v).slice(0, 5),
  week: v => new Date(v * 1000).toLocaleDateString("id-ID", { weekday: "short", day: "numeric" }),
  month: v => new Date(v * 1000).toLocaleDateString("id-ID", { day: "numeric", month: "short" }) };

export async function render(root, { subscribe }) {
  const ifaces = await api("/api/traffic/interfaces");
  let iface = ifaces.find(i => /^(en|eth)/.test(i)) || ifaces[0] || null, range = "realtime", lastSeries = null;
  const ifSel = h("select", { "aria-label": "Interface", onchange: e => { iface = e.target.value; load(); } },
    ifaces.map(i => h("option", { value: i, selected: i === iface }, i)));
  const rangeSel = h("select", { "aria-label": "Rentang", onchange: e => { range = e.target.value; load(); } },
    [["realtime", "Realtime (5 dtk)"], ["hour", "1 jam"], ["day", "24 jam"], ["week", "7 hari"], ["month", "30 hari"]].map(([v, t]) => h("option", { value: v }, t)));
  const chart = lineChart({ series: [], yFormat: v => bps(v), xFormat: (v, full) => full ? dt(v) : XF[range](v), height: 240 });
  const volChart = lineChart({ series: [], yFormat: v => bytes(v), xFormat: (v, full) => full ? dt(v) : XF[range](v), height: 180 });
  const volPanel = panel("Volume per periode", volChart.el);
  const curBox = h("div"), totalsBox = h("div"), devBox = h("div");
  const exportBtn = h("button", { onclick: () => exportCsv() }, "Export CSV");
  clear(root, pageHead("Traffic Monitoring", ifSel, rangeSel, exportBtn),
    h("section", { class: "panel" }, h("h2", {}, "Kecepatan", h("span", { class: "muted small" }, " (rata-rata per bucket)")), chart.el), volPanel,
    h("div", { class: "grid cols-2" }, panel("Sekarang (semua interface)", curBox), panel("Total", totalsBox)),
    panel("Bandwidth per perangkat", devBox));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  async function load() {
    if (!iface) { clear(curBox, notice("Tidak ada interface jaringan", "warn")); return; }
    const r = await api("/api/traffic/series", { query: { interface: iface, range } });
    lastSeries = r;
    const pts = r.points || [];
    chart.update([{ name: "Download (rx)", cls: "s1", points: pts.map(p => [p.ts, p.rx_bps ?? null]) },
                  { name: "Upload (tx)", cls: "s2", points: pts.map(p => [p.ts, p.tx_bps ?? null]) }]);
    volPanel.classList.toggle("hidden", range === "realtime");
    if (range !== "realtime") volChart.update([{ name: "Download", cls: "s1", points: pts.map(p => [p.ts, p.rx_bytes]) },
                                               { name: "Upload", cls: "s2", points: pts.map(p => [p.ts, p.tx_bytes]) }]);
  }
  async function loadCurrent() {
    const c = await api("/api/traffic/current");
    const rows = Object.entries(c.interfaces || {}).map(([name, v]) => ({ name, ...v }));
    clear(curBox, table([
      { key: "name", label: "Interface", render: r => h("code", {}, r.name), sort: true },
      { key: "rx_bps", label: "Download", render: r => bps(r.rx_bps), sort: true, class: "right nowrap" },
      { key: "tx_bps", label: "Upload", render: r => bps(r.tx_bps), sort: true, class: "right nowrap" },
      { key: "rx_errors", label: "Error rx/tx", render: r => `${r.rx_errors}/${r.tx_errors}`, class: "right hide-sm" },
      { key: "rx_drop", label: "Drop rx/tx", render: r => `${r.rx_drop}/${r.tx_drop}`, class: "right hide-sm" },
    ], rows, { empty: "Menunggu sampel pertama…" }), h("p", { class: "faint small" }, `Sumber: ${c.source} · sampel setiap ${c.sample_interval_s} detik`));
  }
  async function loadTotals() {
    const t = await api("/api/traffic/totals");
    const rows = Object.entries(t.interfaces || {}).map(([name, v]) => ({ name, ...v }));
    const cell = p => r => r[p] ? h("span", { class: "nowrap" }, `↓ ${bytes(r[p].rx_bytes)} · ↑ ${bytes(r[p].tx_bytes)}`) : "—";
    clear(totalsBox, table([
      { key: "name", label: "Interface", render: r => h("code", {}, r.name) },
      { key: "today", label: "Hari ini", render: cell("today") },
      { key: "last_7_days", label: "7 hari", render: cell("last_7_days"), class: "hide-sm" },
      { key: "this_month", label: "Bulan ini", render: cell("this_month") },
    ], rows), h("p", { class: "faint small" }, "Total dihitung sejak NEXUS mulai mencatat; data sebelumnya tidak tersedia."));
  }
  async function loadDevices() {
    const d = await api("/api/traffic/devices");
    clear(devBox, d.available ? h("p", {}, "Tersedia") : notice(h("span", {}, h("strong", {}, "Tidak tersedia. "), d.reason, " ", d.measured), "warn"));
  }
  function exportCsv() {
    if (!lastSeries) return;
    downloadCsv(`nexus-traffic-${iface}-${range}-${new Date().toISOString().slice(0, 10)}.csv`, [
      { label: "Waktu", value: p => dt(p.ts) }, { key: "rx_bps", label: "Download (bit/s)" }, { key: "tx_bps", label: "Upload (bit/s)" },
      { key: "rx_bytes", label: "Download (byte)" }, { key: "tx_bytes", label: "Upload (byte)" }, { key: "samples", label: "Sampel" }],
      lastSeries.points || []);
  }
  const run = fn => fn().catch(e => e.status !== 401 && toast(e.message, "bad"));
  await Promise.all([load, loadCurrent, loadTotals, loadDevices].map(run));
  const unsub = subscribe("traffic.realtime", m => {
    loadCurrent().catch(() => {});
    if (range === "realtime" && iface && m.payload.interfaces?.[iface] && lastSeries) {
      lastSeries.points.push(m.payload.interfaces[iface]);
      if (lastSeries.points.length > 720) lastSeries.points.shift();
      chart.update([{ name: "Download (rx)", cls: "s1", points: lastSeries.points.map(p => [p.ts, p.rx_bps]) },
                    { name: "Upload (tx)", cls: "s2", points: lastSeries.points.map(p => [p.ts, p.tx_bps]) }]);
    }
  });
  const t = setInterval(() => { if (range !== "realtime") run(load); run(loadTotals); }, 60000);
  return () => { unsub(); clearInterval(t); };
}
