import { h, clear, api, can, busy, num, ms, dt, ago, timeOnly, badge, panel, pageHead, table, ipKey, toast, notice, debounce } from "../core.js";
import { lineChart } from "../chart.js";

export async function render(root, { subscribe }) {
  const scanBtn = can("network.scan") ? h("button", { class: "primary", onclick: () => busy(scanBtn, scanNow) }, "Scan sekarang") : null;
  const scanBox = h("div"), ifBox = h("div"), pingBox = h("div"), newBox = h("div");
  const chart = lineChart({ series: [], yFormat: v => `${num(v, 1)} ms`, xFormat: v => timeOnly(v), height: 200 });
  clear(root, pageHead("Network Monitoring", scanBtn),
    h("div", { class: "grid cols-2" }, panel("Status scan", scanBox), panel("Gateway & target ping", pingBox)),
    h("div", { class: "grid", style: null }, panel("RTT gateway (sampel terbaru)", chart.el), panel("Interface server", ifBox),
      panel("Perangkat baru (24 jam)", newBox)));
  root.querySelectorAll(".grid").forEach(g => g.style.marginBottom = "14px");

  async function scanNow() {
    const r = await api("/api/network/scan", { method: "POST" });
    toast(`Scan selesai: ${r.observed ?? "?"} perangkat terlihat` + (r.joined ? " (bergabung dengan scan yang berjalan)" : ""), "ok");
    loadScan(); loadNew();
  }
  async function loadScan() {
    const s = await api("/api/network/scan");
    const last = s.last_scan || {};
    clear(scanBox, h("dl", { class: "kv" },
      h("dt", {}, "Status"), h("dd", {}, s.scanning ? badge("degraded", "sedang scan") : badge("ok", "siaga")),
      h("dt", {}, "Interval"), h("dd", {}, `${s.interval_s} detik`),
      h("dt", {}, "Scan terakhir"), h("dd", {}, last.started ? `${dt(last.started)} (${ago(last.started)})` : "belum ada sejak NEXUS dimulai"),
      h("dt", {}, "Durasi"), h("dd", {}, last.duration_s !== undefined ? `${num(last.duration_s, 2)} dtk` : "—"),
      h("dt", {}, "Terlihat / hidup"), h("dd", {}, last.observed !== undefined ? `${last.observed} / ${last.alive ?? "—"} (diprobe ${last.probed ?? "—"})` : "—"),
      h("dt", {}, "Bukti per metode"), h("dd", {}, last.by_method ? Object.entries(last.by_method).map(([k, v]) => `${k}: ${v}`).join(" · ") : "—"),
      h("dt", {}, "Perubahan"), h("dd", {}, last.new !== undefined ? `${last.new} baru · ${last.went_online} online · ${last.went_offline} offline` : "—"),
      h("dt", {}, "Subnet"), h("dd", {}, (last.networks || []).join(", ") || "—")),
      last.errors?.length ? notice(last.errors.join("; "), "warn") : null);
  }
  async function loadPing() {
    const p = await api("/api/network/ping");
    const rows = Object.entries(p).map(([ip, v]) => ({ ip, ...v }));
    clear(pingBox, table([
      { key: "ip", label: "Target", render: r => h("code", {}, r.ip) },
      { key: "state", label: "Status", render: r => badge(r.state) },
      { key: "avg_rtt_ms", label: "RTT rata-rata", render: r => ms(r.avg_rtt_ms), class: "right" },
      { key: "loss_percent", label: "Loss", render: r => `${num(r.loss_percent)}%`, class: "right" },
      { key: "samples", label: "Sampel", class: "right" },
    ], rows, { empty: "Tidak ada target ping" }));
    if (rows[0]) {
      const hist = await api(`/api/network/ping/${encodeURIComponent(rows[0].ip)}/history`);
      chart.update([{ name: `RTT ${rows[0].ip}`, cls: "s1", points: hist.map(x => [x.ts, x.alive ? x.rtt_ms : null]) }]);
    }
  }
  async function loadIf() {
    const list = await api("/api/network/interfaces");
    clear(ifBox, table([
      { key: "name", label: "Nama", render: r => h("code", {}, r.name), sort: true },
      { key: "kind", label: "Jenis", sort: true },
      { key: "is_up", label: "Status", render: r => badge(r.is_up ? "up" : "down") },
      { key: "ipv4", label: "IPv4", render: r => r.ipv4 || "—" },
      { key: "ipv6", label: "IPv6", render: r => h("span", { class: "wrap small" }, r.ipv6 || "—"), class: "hide-sm" },
      { key: "mac", label: "MAC", render: r => h("code", {}, r.mac || "—"), class: "hide-sm" },
      { key: "speed_mbps", label: "Kecepatan", render: r => r.speed_mbps ? `${r.speed_mbps} Mbit/s` : "—" },
      { key: "mtu", label: "MTU", class: "hide-sm" },
    ], list));
  }
  async function loadNew() {
    const r = await api("/api/devices", { query: { new_hours: 24, per_page: 20, sort: "first_seen", order: "desc" } });
    clear(newBox, table([
      { key: "display_name", label: "Perangkat", render: r => h("a", { href: `#/devices?id=${r.id}` }, r.display_name) },
      { key: "ip", label: "IP", render: r => h("code", {}, r.ip || "—"), sort: r => ipKey(r.ip) },
      { key: "vendor", label: "Vendor", render: r => r.vendor || "—" },
      { key: "category", label: "Kategori" },
      { key: "first_seen", label: "Pertama terlihat", render: r => ago(r.first_seen) },
    ], r.items, { empty: "Tidak ada perangkat baru dalam 24 jam" }), r.total > r.items.length ? h("p", { class: "faint small" }, `${r.total} total — lihat Device Management`) : null);
  }
  const run = fn => fn().catch(e => e.status !== 401 && toast(e.message, "bad"));
  await Promise.all([loadScan, loadPing, loadIf, loadNew].map(run));
  const refreshPing = debounce(() => run(loadPing), 1000);
  const unsubs = [
    subscribe("network.scan_complete", () => { run(loadScan); run(loadNew); }),
    subscribe("network.", refreshPing),
  ];
  const t = setInterval(() => run(loadPing), 15000);
  return () => { unsubs.forEach(u => u()); clearInterval(t); };
}
