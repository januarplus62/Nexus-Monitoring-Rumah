// NEXUS Cyber Flow + Hologram topology for the Overview page. Uses the existing monitoring only: REST for the state,
// /ws events as the trigger to refresh. See docs/TOPOLOGY.md.
import { h, clear, api, bps, debounce, ago } from "../core.js";
import { onStatus } from "../ws.js";
import { buildModel } from "./model.js";
import { computeLayout, internetPath } from "./layout.js";
import { createScene } from "./scene.js";
import { createFlow } from "./flow.js";
import { createDrag } from "./drag.js";
import { createPanel } from "./info_panel.js";

const MAX_NODES = 150, PAGE = 500, PREFS = "nexus.topology";
const loadPrefs = () => { try { return { mode: "full", speed: 1, offline: false, ...JSON.parse(localStorage.getItem(PREFS) || "{}") }; } catch { return { mode: "full", speed: 1, offline: false }; } };

export function mountTopology({ subscribe }) {
  const prefs = loadPrefs();
  if (!["full", "light", "off"].includes(prefs.mode)) prefs.mode = "full";
  if (![0.5, 1, 2].includes(prefs.speed)) prefs.speed = 1;
  const save = () => { try { localStorage.setItem(PREFS, JSON.stringify(prefs)); } catch {} };
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const mode = () => motion.matches ? "off" : prefs.mode;

  const scene = createScene(), canvas = h("canvas", { class: "tp-canvas", "aria-hidden": "true" });
  const flow = createFlow(canvas);
  const stage = h("div", { class: "tp-stage" }, scene.under, canvas, scene.over);
  const msg = h("div", { class: "tp-msg", role: "status" }, "Memuat topologi…");
  const live = h("span", { class: "tp-live" });
  const offBtn = h("button", { class: "small tp-offbtn", hidden: true, onclick: () => { prefs.offline = !prefs.offline; save(); render(); } });
  const pick = (label, opts, value, fn) => h("label", { class: "tp-pick" }, label, h("select", { "aria-label": label, onchange: e => fn(e.target.value) },
    opts.map(([v, t]) => h("option", { value: v, selected: String(value) === String(v) }, t))));
  const modeSel = pick("Animasi", [["full", "Penuh"], ["light", "Ringan"], ["off", "Mati"]], prefs.mode, v => { prefs.mode = v; save(); flow.setMode(mode()); });
  const speedSel = pick("Kecepatan", [["0.5", "Pelan"], ["1", "Normal"], ["2", "Cepat"]], prefs.speed, v => { prefs.speed = Number(v); save(); flow.setSpeed(prefs.speed); });
  const tile = (label, cls, title) => { const v = h("b", {}, "—"); return { v, el: h("div", { class: `tp-tile ${cls}`, title }, h("span", {}, label), v) }; };
  const T = { online: tile("IP Online / Aktif", "ok", "Perangkat yang menjawab scan terakhir"), offline: tile("IP Offline", "bad", "Tidak menjawab beberapa scan berturut-turut"),
    fresh: tile("IP Baru", "new", "Pertama terdeteksi dalam 3 hari terakhir"), normal: tile("IP Normal", "old", "Online dan sudah dikenal sistem lebih dari 7 hari"),
    unknown: tile("Unknown", "unk", "Tidak dipantau atau status belum diketahui"), total: tile("Total IP", "", "Semua perangkat tercatat di belakang router") };
  const traffic = h("div", { class: "tp-tile tp-traffic", title: "Hanya traffic interface server ini, bukan seluruh jaringan" },
    h("span", {}, "Traffic server (realtime)"), h("b", {}, "—"));
  const legend = h("div", { class: "tp-legend" }, [["new", "0–3 hari"], ["mid", ">3–7 hari"], ["old", ">7 hari"], ["off", "offline"], ["unk", "unknown"]]
    .map(([c, t]) => h("span", {}, h("i", { class: `c-${c}` }), t)));
  const note = h("p", { class: "tp-note" });
  const el = h("section", { class: "topo", "aria-live": "off", "aria-label": "Topologi jaringan" },
    h("header", { class: "tp-head" }, h("h2", {}, "Network Topology"), live, h("span", { class: "tp-gap" }), modeSel, speedSel),
    msg, h("div", { class: "tp-body" }, h("div", { class: "tp-main" }, stage, h("div", { class: "tp-under" }, legend, offBtn)),
      h("aside", { class: "tp-side" }, Object.values(T).map(t => t.el), traffic)), note);

  let data = null, offset = 0, failed = false, stopped = false, seq = 0, model = null, pending = false, width = 0, L = null;
  let prev = new Map();                        // id -> {state, age} of the previous model: transitions trigger pulses
  const sticky = new Set();                    // went offline while this page is open: stays visible as offline
  const now = () => Date.now() / 1000 + offset;

  const topInset = () => [".topbar", ".ticker"].reduce((b, q) => { const n = document.querySelector(q); return n && !n.hidden ? Math.max(b, n.getBoundingClientRect().bottom) : b; }, 0);
  const ctx = () => ({ now: now(), stale: model.stale, gateway: model.router.ip, current: id => findItem(id), fresh: () => ctx() });
  const findItem = id => model && (model.router.item && model.router.item.id === id ? model.router.item : model.items.find(i => i.id === id));
  const panel = createPanel(el, { topInset, onClose: () => scene.select(null) });

  function openInfo(id, node) {
    if (!model) return;
    if (id === "internet") { scene.select(null); return panel.internet(model.internet, node); }
    if (id === "router") { scene.select(null); return model.router.item ? panel.device(model.router.item, ctx(), node) : panel.router(model.router, node); }
    const it = findItem(id);
    if (it) { scene.select(id); panel.device(it, ctx(), node); }
  }
  function refreshPanel() {
    const k = panel.key;
    if (k === null) return;
    if (k === "internet") panel.internet(model.internet);
    else if (k === "router") panel.router(model.router);
    else { const it = findItem(k); if (it) { panel.device(it, ctx()); if (scene.nodes.has(k)) scene.select(k); } else panel.close(false); }
  }

  const drag = createDrag(scene.over, {
    nodeOf: n => n.dataset.hub || Number(n.dataset.id),
    home: id => { const n = scene.nodes.get(id); return n ? { x: n.slot.x, y: n.slot.y } : null; },
    bounds(home) {                             // stage, further limited to the part of it that is on screen
      const r = scene.over.getBoundingClientRect(), m = 34;
      const y0 = Math.max(m, topInset() - r.top + m), y1 = Math.min(L.H - 54, window.innerHeight - r.top - 40);
      return { x0: Math.min(m, home.x), x1: Math.max(L.W - m, home.x), y0: Math.min(y0, home.y), y1: Math.max(y1, home.y) };
    },
    onStart: id => { panel.close(false); scene.raise(id); },
    onMove(id, x, y) {
      const n = scene.nodes.get(id);
      if (!n) return;
      scene.place(n, x, y);
      flow.setLink(id, n.path.pts, n.item.state === "online", n.item.age);
      flow.setDrag({ x, y, age: n.item.age });
    },
    onEnd() { flow.setDrag(null); if (pending) render(); },
    onTap: openInfo, reduced: () => motion.matches });

  function render() {
    if (stopped || !data || !width) return;
    if (drag.busy) { pending = true; return; }        // never move the grid under a finger
    pending = false;
    model = buildModel({ ...data, now: now(), failed });
    const c = model.counts;
    for (const k in T) { const v = String(c[k]); if (T[k].v.textContent !== v) T[k].v.textContent = v; }
    T.unknown.el.hidden = !c.unknown;
    for (const i of model.items) {
      const p = prev.get(i.id);
      if (i.state === "online") sticky.delete(i.id); else if (p && p.state === "online" && i.state === "offline") sticky.add(i.id);
    }
    const isOff = i => i.state === "offline" && !sticky.has(i.id);
    const off = model.items.filter(isOff), main = model.items.filter(i => !isOff(i));
    const wanted = prefs.offline ? [...main, ...off] : main, shown = wanted.slice(0, MAX_NODES);
    offBtn.hidden = !off.length;
    offBtn.textContent = prefs.offline ? `Sembunyikan ${off.length} perangkat offline` : `Tampilkan ${off.length} perangkat offline`;
    offBtn.setAttribute("aria-expanded", String(prefs.offline));
    const st = data.scan && data.scan.last_scan && data.scan.last_scan.started;
    const text = failed ? "Server tidak dapat dihubungi — status perangkat tidak diketahui sampai tersambung lagi." : model.stale
      ? (st ? `Scan terakhir ${ago(st)} — status perangkat belum dapat dipastikan.` : "Menunggu scan jaringan pertama…")
      : !model.items.length ? "Belum ada perangkat terdeteksi." : "";
    msg.textContent = text; msg.hidden = !text; msg.classList.toggle("warn", failed || model.stale);
    clear(note, [wanted.length > shown.length ? `Menampilkan ${shown.length} dari ${wanted.length} perangkat. ` : "",
      model.hidden ? `${model.hidden} container/VM di server ini tidak ditampilkan. ` : "",
      "Partikel menandakan perangkat online, bukan jumlah data."].join(""));

    L = computeLayout(width, shown.length);
    stage.style.height = `${L.H}px`;
    flow.resize(L.W, L.H);
    scene.update(L, shown, model);
    flow.keepLinks(new Set(shown.map(i => i.id)));
    for (const n of scene.nodes.values()) flow.setLink(n.id, n.path.pts, n.item.state === "online", n.item.age);
    flow.setHubs({ internet: L.internet, router: L.router, net: model.internet.state, rt: model.router.state }, internetPath(L).pts);
    if (prev.size) for (const i of shown) {
      const p = prev.get(i.id), s = scene.nodes.get(i.id).slot;
      if (i.state === "online" && (!p || p.state !== "online" || p.age !== i.age)) flow.pulse(s.x, s.y, i.age);
    }
    prev = new Map(model.items.map(i => [i.id, { state: i.state, age: i.age }]));
    refreshPanel();
    flow.wake();
  }

  async function fetchDevices() {
    const first = await api("/api/devices", { query: { per_page: PAGE, sort: "ip" } }), items = first.items;
    for (let p = 2; p <= Math.min(first.pages, 4); p++) items.push(...(await api("/api/devices", { query: { per_page: PAGE, sort: "ip", page: p } })).items);
    return { items, time: first.server_time };
  }
  async function load() {
    const t = ++seq;
    try {
      const [dev, scan, ping] = await Promise.all([fetchDevices(), api("/api/network/scan"), api("/api/network/ping")]);
      if (stopped || t !== seq) return;
      if (typeof dev.time === "number") offset = dev.time - Date.now() / 1000;
      data = { devices: dev.items, scan, ping }; failed = false;
    } catch (e) {
      if (stopped || t !== seq || e.status === 401) return;
      failed = true;
      if (!data) { msg.hidden = false; msg.classList.add("warn"); msg.textContent = `Topologi tidak dapat dimuat: ${e.message}`; return; }
    }
    render();
  }
  const refresh = debounce(() => { if (!stopped) load(); }, 1200);

  function drawTraffic(ifs) {
    const want = model && model.router.item && model.router.item.d.interface, names = Object.keys(ifs || {});
    const name = names.includes(want) ? want : names.find(n => /^(en|eth)/.test(n)) || names.find(n => /^wl/.test(n));
    if (name) { traffic.lastChild.textContent = `↓ ${bps(ifs[name].rx_bps)}  ↑ ${bps(ifs[name].tx_bps)}`; traffic.firstChild.textContent = `Traffic server · ${name}`; }
  }
  flow.setMode(mode()); flow.setSpeed(prefs.speed); flow.start();
  flow.onSlow = () => { prefs.mode = "light"; modeSel.querySelector("select").value = "light"; flow.setMode(mode()); };   // for this visit only

  const measure = () => {
    const w = el.clientWidth; el.classList.toggle("wide", w >= 900);
    const s = Math.floor(stage.clientWidth);
    if (s && s !== width) { width = s; drag.busy ? (pending = true) : render(); }
    panel.position();
  };
  const ro = new ResizeObserver(debounce(measure, 80));
  ro.observe(el);
  const first = new ResizeObserver(() => { if (!width) measure(); });       // no delay for the first picture
  first.observe(stage);
  const onMotion = () => flow.setMode(mode());
  motion.addEventListener("change", onMotion);
  const onResize = debounce(() => panel.position(), 120);
  window.addEventListener("resize", onResize);
  const LIVE = { live: ["LIVE", "ok"], retry: ["MENYAMBUNG ULANG", "warn"], connecting: ["MENYAMBUNG", "warn"], down: ["TERPUTUS", "bad"] };
  const unsubs = [subscribe("device.", refresh), subscribe("network.", refresh), subscribe("ws.hello", refresh),
    subscribe("traffic.realtime", m => drawTraffic(m.payload && m.payload.interfaces)),
    onStatus(st => { const [t, c] = LIVE[st] || [st, ""]; live.textContent = t; live.className = `tp-live ${c}`; })];
  const poll = setInterval(() => { if (!document.hidden) load(); }, 60000);       // fallback while the socket is down
  const ages = setInterval(() => { if (!document.hidden) render(); }, 30000);     // colours follow the age by themselves
  load();
  api("/api/traffic/current").then(r => { if (!stopped) drawTraffic(r.interfaces); }).catch(() => {});

  el.topology = { stats: () => ({ ...flow.stats(), model, layout: L }), reload: load };      // read-only hook for the browser tests
  return { el, stop() {
    stopped = true; unsubs.forEach(u => u()); clearInterval(poll); clearInterval(ages); ro.disconnect(); first.disconnect();
    motion.removeEventListener("change", onMotion); window.removeEventListener("resize", onResize);
    drag.stop(); panel.close(false); flow.stop();
  } };
}
