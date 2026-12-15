import { h, clear, api, can, busy, num, dt, timeOnly, badge, panel, pageHead, table, kv, notice, toast, duration } from "../core.js";
import { lineChart } from "../chart.js";

const RANGE_FMT = { hour: v => timeOnly(v), day: v => timeOnly(v).slice(0, 5),
  week: v => new Date(v * 1000).toLocaleDateString("id-ID", { weekday: "short", day: "numeric" }),
  month: v => new Date(v * 1000).toLocaleDateString("id-ID", { day: "numeric", month: "short" }) };

export async function render(root, { subscribe }) {
  const statusBox = h("div", { class: "grid cols-2" });
  let range = "day", iface = null;
  const rangeSel = h("select", { "aria-label": "Rentang", onchange: e => { range = e.target.value; loadHistory(); } },
    [["hour", "1 jam"], ["day", "24 jam"], ["week", "7 hari"], ["month", "30 hari"]].map(([v, t]) => h("option", { value: v, selected: v === range }, t)));
  const chart = lineChart({ series: [], yFormat: v => `${num(v, 0)} dBm`, xFormat: (v, full) => full ? dt(v) : RANGE_FMT[range](v), yMin: null });
  const qChart = lineChart({ series: [], yFormat: v => `${num(v, 0)}%`, xFormat: (v, full) => full ? dt(v) : RANGE_FMT[range](v), yMax: 100, height: 160 });
  const netsBox = h("div");
  const rescan = can("network.scan") ? h("button", { class: "small", onclick: () => busy(rescan, () => loadNets(true)) }, "Pindai ulang") : null;
  clear(root, pageHead("Wi-Fi Monitoring"), statusBox,
    h("section", { class: "panel" }, h("h2", {}, "Kekuatan sinyal", h("span", { class: "actions" }, rangeSel)), chart.el,
      h("h3", { class: "small" }, "Kualitas link"), qChart.el),
    h("section", { class: "panel" }, h("h2", {}, "Jaringan di sekitar", h("span", { class: "actions" }, rescan)), netsBox));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  function drawStatus(st) {
    if (st.status !== "AVAILABLE") { clear(statusBox, notice(`Wi-Fi: ${st.status}${st.reason ? " — " + st.reason : ""}`, "warn")); return; }
    clear(statusBox, (st.interfaces || []).map(w => panel(null,
      h("h2", {}, h("code", {}, w.interface), badge(w.connected ? "online" : "offline", w.status || (w.connected ? "connected" : "disconnected"))),
      kv([["SSID", w.ssid || "—"], ["BSSID", h("code", {}, w.bssid || "—")], ["Sinyal", w.signal_dbm !== null && w.signal_dbm !== undefined ? `${w.signal_dbm} dBm (rata-rata ${w.signal_avg_dbm ?? "—"})` : "—"],
        ["Kualitas", w.link_quality !== undefined && w.link_quality !== null ? `${num(w.link_quality)}%` : "—"],
        ["Band / channel", `${w.band || "—"} · ch ${w.channel ?? "—"} · ${w.frequency_mhz ?? "—"} MHz · ${w.channel_width_mhz ?? "—"} MHz`],
        ["Bitrate RX / TX", `${w.rx_bitrate ?? "—"} / ${w.tx_bitrate ?? "—"} Mbit/s`],
        ["Throughput perkiraan", w.expected_throughput_mbps ? `${num(w.expected_throughput_mbps)} Mbit/s` : "—"],
        ["Keamanan", w.security || "—"], ["Tx retries / gagal", `${w.tx_retries ?? "—"} / ${w.tx_failed ?? "—"}`],
        ["Tersambung", duration(w.connected_time_s)], ["Sumber data", (w.source || []).join(", ")], ["Diperbarui", dt(w.ts)]]))));
    if (!iface && st.interfaces?.length) { iface = st.interfaces[0].interface; loadHistory(); }
  }
  async function loadHistory() {
    if (!iface) return;
    const r = await api("/api/wifi/history", { query: { interface: iface, range } });
    const pts = r.points || [];
    chart.update([{ name: `Rata-rata (${iface})`, cls: "s1", points: pts.map(p => [p.ts, p.signal_dbm]) },
                  { name: "Terendah", cls: "s2", points: pts.map(p => [p.ts, p.signal_min ?? null]) }]);
    qChart.update([{ name: "Kualitas link", cls: "s3", points: pts.map(p => [p.ts, p.link_quality]) }]);
  }
  async function loadNets(re = false) {
    const r = await api("/api/wifi/networks", { query: { rescan: re || undefined } });
    if (r.status && r.status !== "AVAILABLE" && !r.networks?.length) { clear(netsBox, notice(`${r.status}: ${r.reason || ""}`, "warn")); return; }
    clear(netsBox, table([
      { key: "ssid", label: "SSID", render: n => n.ssid || h("span", { class: "faint" }, "(tersembunyi)"), sort: true },
      { key: "signal_percent", label: "Sinyal", render: n => n.signal_percent !== null && n.signal_percent !== undefined ? `${n.signal_percent}%` : "—", sort: true, class: "right" },
      { key: "rate_mbps", label: "Rate", render: n => n.rate_mbps ? `${n.rate_mbps} Mbit/s` : "—", class: "right hide-sm" },
      { key: "channel", label: "Channel", sort: true, class: "right" },
      { key: "band", label: "Band", render: n => n.band || "—" },
      { key: "security", label: "Keamanan", render: n => n.security === "open" ? "terbuka" : n.security },
      { key: "bssid", label: "BSSID", render: n => h("code", {}, n.bssid || "—"), class: "hide-sm" },
      { key: "in_use", label: "Dipakai", render: n => n.in_use ? badge("ok", "ya") : "" },
    ], r.networks || [], { empty: "Tidak ada jaringan terdeteksi", sortState: { key: "signal_percent", dir: -1 } }),
      h("p", { class: "faint small" }, `Sumber: nmcli${r.rescanned ? " (baru dipindai)" : " (cache NetworkManager)"}`));
    if (re) toast("Pemindaian selesai", "ok");
  }
  try { drawStatus(await api("/api/wifi/status")); } catch (e) { clear(statusBox, notice(e.message, "bad")); }
  loadNets().catch(e => e.status !== 401 && clear(netsBox, notice(e.message, "bad")));
  const unsub = subscribe("wifi.sample", () => api("/api/wifi/status").then(drawStatus).catch(() => {}));
  const t = setInterval(() => loadHistory().catch(() => {}), 60000);
  return () => { unsub(); clearInterval(t); };
}
