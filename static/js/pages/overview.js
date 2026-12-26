import { h, clear, api, bps, bytes, num, ms, duration, timeOnly, badge, panel, stat, pageHead, describeEvent,
         QUIET_TOPICS, debounce, notice } from "../core.js";
import { envStatus } from "../weather_view.js";
import { mountTopology } from "../topology/index.js";

export async function render(root, { subscribe }) {
  const healthBox = h("div", { class: "grid cards" });
  const summaryBox = h("div", { class: "grid cards" });
  const trafficBox = h("div");
  const remoteBox = h("div");
  const feed = h("ul", { class: "events" });
  const env = envStatus(subscribe);
  const topology = mountTopology({ subscribe });
  clear(root, pageHead("Overview"), topology.el, healthBox, env, h("div", { style: null, class: "grid cols-2" }, panel("Traffic interface server (realtime)", trafficBox),
    panel("Remote access", remoteBox)), h("div", { class: "grid cols-2" }, panel("Ringkasan", summaryBox), panel("Aktivitas live", feed)));
  root.querySelectorAll(".grid").forEach(g => g.style.marginBottom = "14px");
  env.style.marginBottom = "14px";

  const drawHealth = hl => {
    if (!hl) return;
    const mem = hl.memory || {}, disk = hl.disk || {};
    clear(healthBox,
      stat("CPU", hl.cpu_percent === null ? "—" : `${num(hl.cpu_percent)}%`, `${hl.cpu_count} core · load ${num(hl.load?.["1m"], 2)}`, hl.cpu_percent),
      stat("Memori", `${num(mem.percent)}%`, `${bytes(mem.used)} / ${bytes(mem.total)}`, mem.percent),
      stat("Disk data", `${num(disk.percent)}%`, `${bytes(disk.free)} bebas`, disk.percent),
      stat("Uptime", duration(hl.host_uptime), `NEXUS ${duration(hl.nexus_uptime)} · RSS ${bytes(hl.nexus_rss)}`),
      systemState([["CPU", hl.cpu_percent], ["Memori", mem.percent], ["Disk", disk.percent]]));
  };
  // same limits as the bars of the cards: 75 % = attention, 90 % = critical
  const systemState = parts => {
    const known = parts.filter(([, v]) => typeof v === "number");
    if (!known.length) return stat("Kondisi server", "Tidak diketahui", "belum ada sampel");
    const [name, worst] = known.reduce((a, b) => b[1] > a[1] ? b : a);
    return stat("Kondisi server", worst >= 90 ? "Kritis" : worst >= 75 ? "Waspada" : "Normal", `tertinggi: ${name} ${num(worst)}%`);
  };

  const rates = {};
  const drawTraffic = () => {
    const names = Object.keys(rates).sort();
    clear(trafficBox, names.length ? h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Interface"), h("th", { class: "right" }, "Download"), h("th", { class: "right" }, "Upload"))),
      h("tbody", {}, names.map(n => h("tr", {}, h("td", {}, h("code", {}, n)),
        h("td", { class: "right nowrap" }, bps(rates[n].rx_bps)), h("td", { class: "right nowrap" }, bps(rates[n].tx_bps)))))))
      : h("p", { class: "muted" }, "Menunggu sampel pertama (setiap 5 detik)…"),
      h("p", { class: "faint small" }, "Hanya traffic interface server ini (/proc/net/dev); bukan bandwidth per perangkat."));
  };

  const drawRemote = async () => {
    try {
      const [active, list] = await Promise.all([api("/api/remote/active"), api("/api/remote")]);
      clear(remoteBox,
        active.method ? h("p", {}, "Jalur aktif: ", h("strong", {}, active.title), " ", badge(active.status),
          active.latency_ms !== null ? h("span", { class: "muted" }, ` · ${ms(active.latency_ms)}`) : null)
          : notice(active.reason || "Tidak ada jalur remote aktif", "warn"),
        active.urls?.length ? h("p", { class: "small" }, active.urls.map(u => h("code", {}, u))) : null,
        h("div", { class: "toolbar" }, list.map(c => h("span", {}, `${c.title} `, badge(c.status)))),
        h("p", { class: "faint small" }, "Monitoring lokal berjalan independen dari remote access."));
    } catch (e) { clear(remoteBox, notice(e.message, "bad")); }
  };

  const drawSummary = async () => {
    try {
      const [dev, cam, wifi, ping] = await Promise.all([api("/api/devices/summary"), api("/api/cameras/summary"),
        api("/api/wifi/status"), api("/api/network/ping")]);
      const targets = Object.entries(ping);
      const gw = targets.find(([, v]) => v.role === "gateway") || targets[0];
      const w = (wifi.interfaces || [])[0];
      clear(summaryBox,
        stat("Perangkat", `${dev.by_status.online || 0} / ${dev.total}`, `online · ${dev.by_status.offline || 0} offline · ${dev.new_24h} baru 24 jam`),
        stat("CCTV", `${cam.by_status.online || 0} / ${cam.total}`, `online · ${cam.by_status.degraded || 0} degraded · ${cam.by_status.offline || 0} offline`),
        stat("Gateway", gw ? (gw[1].state === "up" ? ms(gw[1].avg_rtt_ms) : "DOWN") : "—", gw ? `${gw[0]} · loss ${num(gw[1].loss_percent)}%` : "tidak ada target"),
        stat("Wi-Fi", wifi.status !== "AVAILABLE" ? wifi.status : w && w.connected ? `${w.signal_dbm} dBm` : "terputus",
          w ? `${w.ssid || "—"} · ${w.band || ""} ch ${w.channel ?? "—"}` : (wifi.reason || "")));
    } catch (e) { clear(summaryBox, notice(e.message, "bad")); }
  };

  const addEvent = (topic, payload, ts) => {
    if (QUIET_TOPICS.has(topic)) return;
    feed.prepend(h("li", {}, h("time", {}, timeOnly(ts)), h("span", { class: "wrap" }, describeEvent(topic, payload))));
    while (feed.children.length > 60) feed.lastChild.remove();
  };

  const loadBase = async () => {
    const [hl, events, cur] = await Promise.all([api("/api/system/health"), api("/api/system/events", { query: { limit: 40 } }),
      api("/api/traffic/current")]);
    drawHealth(hl);
    for (const [k, v] of Object.entries(cur.interfaces || {})) rates[k] = v;
    clear(feed);
    events.forEach(e => addEvent(e.topic, e.payload, e.ts));      // oldest first; addEvent prepends
  };
  // initial data
  try { await loadBase(); } catch (e) { healthBox.append(notice(e.message, "bad")); }
  if (!feed.children.length) feed.append(h("li", { class: "muted" }, h("time", {}, ""), "Belum ada aktivitas."));
  drawTraffic(); drawRemote(); drawSummary();

  const refreshSummary = debounce(drawSummary, 1500), refreshRemote = debounce(drawRemote, 1000);
  // (re)connected: events sent while the socket was down are lost, so read the current state again
  const resync = debounce(() => { loadBase().then(drawTraffic).catch(() => {}); drawSummary(); drawRemote(); }, 500);
  const unsubs = [
    subscribe("ws.hello", resync),
    subscribe("system.health", m => drawHealth(m.payload)),
    subscribe("traffic.realtime", m => { Object.assign(rates, m.payload.interfaces || {}); drawTraffic(); }),
    subscribe("*", m => addEvent(m.topic, m.payload, m.ts)),
    subscribe("device.", refreshSummary), subscribe("camera.", refreshSummary), subscribe("wifi.", refreshSummary),
    subscribe("network.", refreshSummary), subscribe("remote.", refreshRemote),
  ];
  const timer = setInterval(drawRemote, 60000);
  return () => { unsubs.forEach(u => u()); clearInterval(timer); env.stop(); topology.stop(); };
}
