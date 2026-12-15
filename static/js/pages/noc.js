// NOC / TV mode: one full-screen, read-only status board for a wall TV or a second monitor.
// Every figure comes from the same APIs as the rest of the dashboard and updates live over the WebSocket;
// the overall state (normal / perhatian / gangguan) is derived in the open from the conditions listed on screen.
import { h, clear, api, can, num, ms, bps, bytes, debounce } from "../core.js";
import * as live from "../ws.js";
import { b64ToBlobUrl, reason } from "./wall.js";

const LEVEL = { ok: 0, warn: 1, bad: 2 };
const BANNER = { ok: "SEMUA SISTEM NORMAL", warn: "PERLU PERHATIAN", bad: "GANGGUAN" };
const RECENT_S = 30 * 60;             // alerts newer than this colour the board
const PREFS_KEY = "nexus.noc";
const CAM_INTERVAL_S = 5;           // picture refresh per camera tile (server cache, shared with the Video Wall)
const clock = ts => ts ? new Date(ts * 1000).toLocaleTimeString("id-ID", { hour12: false }) : "—";
const loadPrefs = () => { try { return { rotate: 20, perPage: 6, cams: true, ...JSON.parse(localStorage.getItem(PREFS_KEY) || "{}") }; } catch { return { rotate: 20, perPage: 6, cams: true }; } };

export async function render(root, { subscribe }) {
  const prefs = loadPrefs();
  const savePrefs = () => localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  const camsAllowed = can("cameras.live");
  const data = { health: null, ping: {}, dev: null, cams: [], notes: [], unread: null, remote: null, traffic: {}, spark: [], iface: null };
  let wsState = "connecting", lastUpdate = 0, stopped = false, ready = false;

  // ---------------------------------------------------------------- skeleton
  const el = {
    banner: h("div", { class: "noc-banner s-ok", role: "status", "aria-live": "polite" }),
    time: h("div", { class: "noc-time" }), date: h("div", { class: "noc-date" }),
    kpis: h("div", { class: "noc-kpis" }),
    cams: h("div", { class: "noc-cams" }), camHead: h("div", { class: "noc-panel-head" }),
    issues: h("ul", { class: "noc-issues" }), feed: h("ul", { class: "noc-feed" }),
    foot: h("div", { class: "noc-foot" }),
  };
  const fsBtn = h("button", { onclick: toggleFullscreen, title: "Layar penuh (F)" }, "⛶ Layar penuh");
  const camBtn = h("button", { onclick: () => { prefs.cams = !prefs.cams; savePrefs(); layout(); }, hidden: !camsAllowed });
  const perSel = h("select", { "aria-label": "Kamera per halaman", onchange: () => { prefs.perPage = +perSel.value; savePrefs(); page = 0; showCams(); } },
    [4, 6, 9].map(n => h("option", { value: n, selected: n === prefs.perPage }, `${n} kamera`)));
  const rotSel = h("select", { "aria-label": "Ganti halaman kamera", onchange: () => { prefs.rotate = +rotSel.value; savePrefs(); restartRotation(); } },
    [10, 20, 30, 60].map(n => h("option", { value: n, selected: n === prefs.rotate }, `ganti tiap ${n} dtk`)));
  const tools = h("div", { class: "noc-tools" }, fsBtn, camBtn, camsAllowed ? perSel : null, camsAllowed ? rotSel : null,
    h("a", { class: "btn", href: "#/overview" }, "✕ Keluar"));
  const camPanel = h("section", { class: "noc-panel noc-campanel" }, el.camHead, el.cams);
  const side = h("div", { class: "noc-side" },
    h("section", { class: "noc-panel" }, h("div", { class: "noc-panel-head" }, "Butuh perhatian"), el.issues),
    h("section", { class: "noc-panel grow" }, h("div", { class: "noc-panel-head" }, "Kejadian terbaru"), el.feed));
  const body = h("div", { class: "noc-body" });
  const board = h("div", { class: "noc" },
    h("header", { class: "noc-head" },
      h("div", { class: "noc-brand" }, h("img", { src: "/static/images/icon.svg", alt: "" }), h("span", {}, "NEXUS"), h("small", {}, "NOC")),
      el.banner, h("div", { class: "noc-clock" }, el.time, el.date)),
    el.kpis, body, el.foot, tools);
  clear(root, board);

  function layout() {
    const showCams = camsAllowed && prefs.cams;
    camBtn.textContent = prefs.cams ? "Sembunyikan kamera" : "Tampilkan kamera";
    perSel.hidden = rotSel.hidden = !showCams;
    clear(body, showCams ? camPanel : null, side);
    body.classList.toggle("no-cams", !showCams);
    if (showCams) showCams_(); else stopCams();
  }

  // ---------------------------------------------------------------- clock, idle cursor, fullscreen, wake lock
  const tick = () => {
    const d = new Date();
    el.time.textContent = d.toLocaleTimeString("id-ID", { hour12: false });
    el.date.textContent = d.toLocaleDateString("id-ID", { weekday: "long", day: "numeric", month: "long", year: "numeric" });
  };
  tick();
  const clockTimer = setInterval(tick, 1000);
  let idleTimer = null;
  const wake = () => { board.classList.remove("idle"); clearTimeout(idleTimer); idleTimer = setTimeout(() => board.classList.add("idle"), 4000); };
  board.addEventListener("mousemove", wake); board.addEventListener("touchstart", wake, { passive: true }); wake();
  const onKey = e => { if ((e.key === "f" || e.key === "F") && !e.target.closest("input, select, textarea")) toggleFullscreen(); };
  document.addEventListener("keydown", onKey);
  function toggleFullscreen() {
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    else board.requestFullscreen?.().catch(() => {});
  }
  const fsChange = () => { fsBtn.textContent = document.fullscreenElement ? "⛶ Keluar layar penuh" : "⛶ Layar penuh"; };
  document.addEventListener("fullscreenchange", fsChange);
  let wakeLock = null, wakeState = "wakeLock" in navigator ? "pending" : "unsupported";
  async function keepAwake() {
    if (!("wakeLock" in navigator) || document.visibilityState !== "visible" || stopped) return;
    try { wakeLock = await navigator.wakeLock.request("screen"); wakeState = "on"; wakeLock.addEventListener("release", () => { if (!stopped) wakeState = "off"; }); }
    catch { wakeState = window.isSecureContext ? "denied" : "insecure"; }
    drawFoot();
  }
  const onVisible = () => { if (document.visibilityState === "visible") { keepAwake(); refreshAll(); } };
  document.addEventListener("visibilitychange", onVisible);
  keepAwake();

  // ---------------------------------------------------------------- data
  async function refreshAll() {
    const jobs = [
      api("/api/system/health").then(v => data.health = v),
      api("/api/network/ping").then(v => data.ping = v),
      api("/api/devices/summary").then(v => data.dev = v),
      api("/api/cameras").then(v => data.cams = v),
      api("/api/notifications", { query: { limit: 30 } }).then(v => data.notes = v.items),
      api("/api/notifications/summary").then(v => data.unread = v.unread_by_severity),
      api("/api/remote/active").then(v => data.remote = v),
    ];
    const res = await Promise.allSettled(jobs);
    if (stopped) return;
    const failed = res.filter(r => r.status === "rejected");
    if (failed.length && failed.length === res.length) data.fetchError = failed[0].reason?.message || "gagal memuat";
    else { data.fetchError = null; lastUpdate = Date.now(); }
    draw();
  }
  async function initTraffic() {
    try {
      const cur = await api("/api/traffic/current");
      const names = Object.entries(cur.interfaces || {}).filter(([n]) => n !== "lo" && !/^(tailscale|wg|zt|docker|veth|br-|virbr)/.test(n));
      names.sort((a, b) => (b[1].rx_total + b[1].tx_total) - (a[1].rx_total + a[1].tx_total));
      data.iface = names[0]?.[0] || null;
      if (data.iface) {
        data.traffic = cur.interfaces[data.iface];
        const s = await api("/api/traffic/series", { query: { interface: data.iface, range: "realtime" } });
        data.spark = s.points.slice(-120);
      }
    } catch { /* tile shows — */ }
    if (!stopped) drawKpis();
  }

  // ---------------------------------------------------------------- evaluation (shown on screen, never hidden)
  function evaluate() {
    const issues = [], now = Date.now() / 1000;
    for (const [ip, p] of Object.entries(data.ping || {})) {
      if (p.state === "down") issues.push(["bad", `Ping ${ip} DOWN`, p.label || "target ping tidak menjawab"]);
      else if ((p.loss_percent || 0) >= 20) issues.push(["warn", `Ping ${ip}: loss ${num(p.loss_percent)}%`, "koneksi tidak stabil"]);
    }
    const offline = data.cams.filter(c => c.enabled !== false && c.status === "offline");
    const degraded = data.cams.filter(c => c.enabled !== false && c.status === "degraded");
    const camsOn = data.cams.filter(c => c.enabled !== false).length;
    if (offline.length) issues.push([camsOn && offline.length * 2 >= camsOn ? "bad" : "warn", `${offline.length} kamera offline`,
      offline.slice(0, 4).map(c => c.name).join(", ") + (offline.length > 4 ? ` +${offline.length - 4}` : "")]);
    if (degraded.length) issues.push(["warn", `${degraded.length} kamera degraded`, degraded.slice(0, 4).map(c => c.name).join(", ") + (degraded.length > 4 ? ` +${degraded.length - 4}` : "")]);
    const hl = data.health;
    if (hl) {
      if (hl.cpu_percent >= 90) issues.push(["warn", `CPU server ${num(hl.cpu_percent)}%`, "beban tinggi"]);
      if (hl.memory?.percent >= 90) issues.push(["warn", `Memori server ${num(hl.memory.percent)}%`, "hampir penuh"]);
      if (hl.disk?.percent >= 90) issues.push(["warn", `Disk data ${num(hl.disk.percent)}%`, "hampir penuh"]);
    }
    const recent = (data.notes || []).filter(n => now - (n.last_ts || n.ts) <= RECENT_S && n.severity !== "info");
    const seen = new Set();
    for (const n of recent) {
      if (seen.has(n.title)) continue;
      seen.add(n.title);
      issues.push([n.severity === "critical" ? "bad" : "warn", n.title, `${clock(n.last_ts || n.ts)} · ${n.message}`]);
      if (seen.size >= 6) break;
    }
    if (wsState !== "live") issues.push(["warn", "Koneksi live ke NEXUS terputus", "data mungkin tidak terbaru; menyambung ulang otomatis"]);
    if (data.fetchError) issues.push(["bad", "Gagal memuat data NEXUS", data.fetchError]);
    const level = issues.reduce((m, i) => LEVEL[i[0]] > LEVEL[m] ? i[0] : m, "ok");
    return { level, issues };
  }

  // ---------------------------------------------------------------- drawing
  function draw() { drawBanner(); drawKpis(); drawFeed(); drawFoot(); if (ready && camsAllowed && prefs.cams && !camIds.length) showCams_(); }
  function drawBanner() {
    const { level, issues } = evaluate();
    el.banner.className = `noc-banner s-${level}`;
    clear(el.banner, h("span", { class: "noc-dot", "aria-hidden": "true" }), BANNER[level],
      issues.length ? h("small", {}, `${issues.length} kondisi`) : null);
    clear(el.issues, issues.length ? issues.map(([lv, title, sub]) => h("li", { class: `lv-${lv}` },
      h("span", { class: "noc-ico", "aria-hidden": "true" }, lv === "bad" ? "■" : "▲"),
      h("div", {}, h("strong", {}, title), sub ? h("span", {}, sub) : null)))
      : h("li", { class: "lv-ok" }, h("span", { class: "noc-ico", "aria-hidden": "true" }, "●"), h("div", {}, h("strong", {}, "Tidak ada masalah"),
        h("span", {}, "gateway menjawab, kamera online, tidak ada peringatan 30 menit terakhir"))));
    document.title = `${level === "ok" ? "●" : level === "warn" ? "▲" : "■"} NOC · NEXUS`;
  }

  function kpi(label, value, sub, lv, extra) {
    return h("div", { class: `noc-kpi lv-${lv || "none"}` }, h("div", { class: "noc-kpi-label" }, label),
      h("div", { class: "noc-kpi-value" }, value), sub ? h("div", { class: "noc-kpi-sub" }, sub) : null, extra || null);
  }
  function drawKpis() {
    const gw = Object.entries(data.ping || {})[0];
    const dev = data.dev, hl = data.health, un = data.unread;
    const cams = data.cams.filter(c => c.enabled !== false);
    const camOn = cams.filter(c => c.status === "online").length;
    const camBadN = cams.filter(c => c.status === "offline").length;
    const t = data.traffic || {};
    const remote = data.remote;
    clear(el.kpis,
      kpi("Gateway", gw ? (gw[1].state === "up" ? ms(gw[1].avg_rtt_ms) : "DOWN") : "—",
        gw ? `${gw[0]} · loss ${num(gw[1].loss_percent)}%` : "tidak ada target ping", gw ? (gw[1].state === "down" ? "bad" : gw[1].loss_percent >= 20 ? "warn" : "ok") : null),
      kpi("Perangkat online", dev ? h("span", {}, String(dev.by_status.online || 0), h("em", {}, ` / ${dev.total}`)) : "—",
        dev ? `${dev.by_status.offline || 0} offline · ${dev.new_24h} baru 24 jam` : ""),
      kpi("CCTV online", cams.length ? h("span", {}, String(camOn), h("em", {}, ` / ${cams.length}`)) : "—",
        cams.length ? `${camBadN} offline · ${cams.length - camOn - camBadN} lainnya` : "belum ada kamera", cams.length ? (camBadN ? "warn" : "ok") : null),
      kpi("Alert belum dibaca", un ? h("span", {}, String(un.critical), h("em", {}, " kritis")) : "—",
        un ? `${un.warning} peringatan · ${un.info} info` : "", un ? (un.critical ? "bad" : un.warning ? "warn" : "ok") : null),
      kpi(`Traffic ${data.iface || ""}`, h("span", { class: "noc-rates" }, h("span", { class: "rx" }, "↓ ", bps(t.rx_bps)), h("span", { class: "tx" }, "↑ ", bps(t.tx_bps))),
        null, null, sparkline(data.spark)),
      kpi("Server", hl ? h("span", {}, `${num(hl.cpu_percent, 0)}%`, h("em", {}, " CPU")) : "—",
        hl ? `memori ${num(hl.memory?.percent, 0)}% · disk ${num(hl.disk?.percent, 0)}% · RSS ${bytes(hl.nexus_rss)}` : "",
        hl ? (hl.cpu_percent >= 90 || hl.memory?.percent >= 90 || hl.disk?.percent >= 90 ? "warn" : "ok") : null),
      kpi("Remote access", remote ? (remote.method ? remote.title : "Tidak aktif") : "—",
        remote ? (remote.method ? `${remote.status}${remote.latency_ms != null ? ` · ${ms(remote.latency_ms)}` : ""}` : "tidak ada jalur remote yang terhubung") : "",
        remote ? (remote.method && remote.status === "CONNECTED" ? "ok" : "warn") : null));
  }

  function sparkline(points) {
    const W = 220, H = 44, pts = (points || []).slice(-120);
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("class", "noc-spark"); svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Traffic 10 menit terakhir: download dan upload");
    if (pts.length < 2) return svg;
    const max = Math.max(1, ...pts.map(p => Math.max(p.rx_bps || 0, p.tx_bps || 0)));
    const t0 = pts[0].ts, span = Math.max(1, pts[pts.length - 1].ts - t0);
    for (const [key, cls] of [["tx_bps", "tx"], ["rx_bps", "rx"]]) {
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", pts.map((p, i) => `${i ? "L" : "M"}${((p.ts - t0) / span * W).toFixed(1)},${(H - 2 - (p[key] || 0) / max * (H - 4)).toFixed(1)}`).join(""));
      path.setAttribute("class", cls); path.setAttribute("vector-effect", "non-scaling-stroke");
      svg.append(path);
    }
    return svg;
  }

  function drawFeed() {
    const items = (data.notes || []).slice(0, 12);
    clear(el.feed, items.length ? items.map(n => h("li", { class: `sev-${n.severity}` },
      h("time", {}, clock(n.last_ts || n.ts)),
      h("span", { class: "noc-sev" }, n.severity === "critical" ? "KRITIS" : n.severity === "warning" ? "PERINGATAN" : "INFO"),
      h("span", { class: "noc-feed-text" }, n.title, (n.repeat_count || 1) > 1 ? h("em", {}, ` ×${n.repeat_count}`) : null)))
      : h("li", { class: "faint" }, "Belum ada notifikasi."));
  }

  function drawFoot() {
    const wakeText = { on: "layar tetap menyala", off: "layar boleh mati", pending: "…", denied: "browser menolak menahan layar",
      insecure: "penahan layar butuh HTTPS/localhost — atur sleep di TV", unsupported: "browser tidak bisa menahan layar — atur sleep di TV" }[wakeState];
    clear(el.foot,
      h("span", { class: `noc-conn c-${wsState}` }, { live: "● Live", retry: "◌ Menyambung ulang…", connecting: "◌ Menyambung…", down: "○ Terputus" }[wsState] || wsState),
      h("span", {}, `Data diperbarui ${lastUpdate ? new Date(lastUpdate).toLocaleTimeString("id-ID", { hour12: false }) : "—"}`),
      h("span", {}, wakeText),
      h("span", { class: "faint" }, "Tekan F untuk layar penuh · gerakkan mouse untuk menu"));
  }

  // ---------------------------------------------------------------- camera mosaic (rotating pages)
  let page = 0, camIds = [], tiles = new Map(), camTimer = null, rotTimer = null, inflight = false, gen = 0;
  const camList = () => data.cams.filter(c => c.enabled !== false && c.status !== "offline");
  function stopCams() {
    clearTimeout(camTimer); clearInterval(rotTimer); camTimer = rotTimer = null;
    for (const t of tiles.values()) if (t.url) URL.revokeObjectURL(t.url);
    tiles = new Map(); camIds = []; gen++;
  }
  function restartRotation() {
    clearInterval(rotTimer);
    rotTimer = setInterval(() => { page++; showCams_(); }, prefs.rotate * 1000);
  }
  function showCams_() {
    if (!(camsAllowed && prefs.cams) || stopped) return;
    const list = camList();
    const pages = Math.max(1, Math.ceil(list.length / prefs.perPage));
    page = page % pages;
    const slice = list.slice(page * prefs.perPage, (page + 1) * prefs.perPage);
    for (const t of tiles.values()) if (t.url) URL.revokeObjectURL(t.url);
    tiles = new Map(); camIds = slice.map(c => c.id); const my = ++gen;
    clear(el.camHead, "Kamera", h("span", { class: "faint" }, list.length ? ` · halaman ${page + 1}/${pages} · ${list.length} kamera aktif` : ""));
    el.cams.className = `noc-cams n${prefs.perPage}`;
    clear(el.cams, slice.length ? slice.map(c => {
      const img = h("img", { alt: c.name, hidden: true }), msg = h("div", { class: "noc-cam-msg" }, "Memuat…"), time = h("span", {});
      const t = { img, msg, time, seq: 0, url: null, ts: null };
      tiles.set(c.id, t);
      return h("figure", { class: "noc-cam" }, img, msg, h("figcaption", {}, h("span", { class: "noc-cam-name" }, c.name), time));
    }) : h("p", { class: "faint" }, data.cams.length ? "Tidak ada kamera online." : "Belum ada kamera."));
    fitCams();
    if (!rotTimer && pages > 1) restartRotation();
    if (pages <= 1) { clearInterval(rotTimer); rotTimer = null; }
    clearTimeout(camTimer);
    pollCams(my);
  }
  // biggest tiles that fit the panel: try every column count; tiles are 16:9 at most and 4:3 at least
  // (pictures are cropped slightly with object-fit: cover rather than leaving half the panel empty)
  function fitCams() {
    const n = el.cams.children.length;
    if (!n || window.innerWidth <= 1100 || !el.cams.isConnected || !el.cams.querySelector(".noc-cam")) {
      el.cams.style.gridTemplateColumns = el.cams.style.gridAutoRows = ""; return;
    }
    const gap = parseFloat(getComputedStyle(el.cams).gap) || 8, W = el.cams.clientWidth, H = el.cams.clientHeight;
    let best = null;
    for (let cols = 1; cols <= n; cols++) {
      const rows = Math.ceil(n / cols);
      const cw = (W - gap * (cols - 1)) / cols, ch = (H - gap * (rows - 1)) / rows;
      const w = Math.min(cw, ch * 16 / 9), hh = Math.min(ch, w * 3 / 4);
      if (w > 0 && hh > 0 && (!best || w * hh > best.w * best.h)) best = { cols, w, h: hh };
    }
    el.cams.style.gridTemplateColumns = `repeat(${best.cols}, ${Math.floor(best.w)}px)`;
    el.cams.style.gridAutoRows = `${Math.floor(best.h)}px`;
  }
  const resizeObs = new ResizeObserver(() => fitCams());
  resizeObs.observe(el.cams);

  async function pollCams(my) {
    if (stopped || my !== gen || !camIds.length) return;
    if (inflight || document.hidden) { camTimer = setTimeout(() => pollCams(my), 2000); return; }
    inflight = true;
    const ids = camIds;
    try {
      const r = await api("/api/cameras/wall", { query: { ids: ids.join(","), known: ids.map(id => `${id}:${tiles.get(id)?.seq || 0}`).join(","), interval: CAM_INTERVAL_S } });
      if (my !== gen) return;
      const skew = r.server_time - Date.now() / 1000;
      for (const [id, f] of Object.entries(r.frames)) {
        const t = tiles.get(Number(id));
        if (!t) continue;
        if (f.jpeg) {
          const url = b64ToBlobUrl(f.jpeg), old = t.url;
          t.img.onload = () => { if (old) URL.revokeObjectURL(old); };
          t.img.src = url; t.url = url; t.seq = f.seq; t.ts = f.ts; t.img.hidden = false;
        }
        t.time.textContent = clock(t.ts);
        const age = t.ts ? Date.now() / 1000 + skew - t.ts : null;
        const failing = f.error && (!t.ts || age > 25);
        t.msg.textContent = failing ? reason(f.error) : !t.ts ? (f.pending ? "Memuat…" : "Belum ada gambar") : "";
        t.msg.title = failing ? String(f.error) : "";
        t.msg.hidden = !t.msg.textContent;
      }
    } catch { /* next poll retries; the board's banner shows connection problems */ }
    finally { inflight = false; if (!stopped && my === gen) camTimer = setTimeout(() => pollCams(my), CAM_INTERVAL_S * 1000); }
  }

  // ---------------------------------------------------------------- live updates
  const refreshSoon = debounce(refreshAll, 1500);
  const unsubs = [
    live.onStatus(st => { wsState = st; if (!stopped) { drawBanner(); drawFoot(); } }),
    subscribe("system.health", m => { data.health = m.payload; drawKpis(); drawBanner(); }),
    subscribe("traffic.realtime", m => {
      const p = (m.payload.interfaces || {})[data.iface];
      if (!p) return;
      data.traffic = { ...data.traffic, ...p };
      data.spark.push(p); if (data.spark.length > 120) data.spark.shift();
      drawKpis();
    }),
    subscribe("notification.", refreshSoon), subscribe("device.", refreshSoon), subscribe("camera.", refreshSoon),
    subscribe("network.", refreshSoon), subscribe("remote.", refreshSoon),
  ];
  const pollTimer = setInterval(refreshAll, 60000);      // also keeps the session's idle timer fresh
  await refreshAll();
  await initTraffic();
  ready = true;
  layout();

  return () => {
    stopped = true;
    unsubs.forEach(u => u());
    clearInterval(pollTimer); clearInterval(clockTimer); clearTimeout(idleTimer);
    stopCams();
    resizeObs.disconnect();
    document.removeEventListener("keydown", onKey);
    document.removeEventListener("fullscreenchange", fsChange);
    document.removeEventListener("visibilitychange", onVisible);
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    wakeLock?.release().catch(() => {});
  };
}
