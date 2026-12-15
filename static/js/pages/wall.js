// Video wall: many cameras on one screen. Tiles show pictures refreshed by the server (one shared cache, one request
// per refresh for the whole wall); clicking a tile opens the live substream full size.
import { h, clear, api, can, pageHead, notice, ipKey } from "../core.js";
import { makeLayer, drawBoxes, summary, liveDetector, detectPref, setDetectPref } from "../detect_overlay.js";

const LAYOUTS = { "2x2": [2, 2], "3x3": [3, 3], "4x4": [4, 4], "5x4": [5, 4] };
const INTERVALS = [1, 2, 5, 10];
const ROTATE_S = 20;
const PREF_KEY = "nexus.wall";

function loadPrefs() {
  try { return { layout: "3x3", group: "", interval: 2, rotate: false, ...JSON.parse(localStorage.getItem(PREF_KEY) || "{}") }; }
  catch { return { layout: "3x3", group: "", interval: 2, rotate: false }; }
}
const savePrefs = p => { try { localStorage.setItem(PREF_KEY, JSON.stringify(p)); } catch {} };

export function b64ToBlobUrl(b64) {
  const bin = atob(b64), bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }));
}
const clock = ts => ts ? new Date(ts * 1000).toLocaleTimeString("id-ID", { hour12: false }) : "—";
const groupOf = c => (c.location || "").trim() || "Tanpa lokasi";
// short, readable reason for a tile; the full text stays in the tooltip
export function reason(err) {
  const e = String(err || "");
  if (/no route to host|host is unreachable/i.test(e)) return "Kamera tidak terjangkau di jaringan";
  if (/connection refused/i.test(e)) return "Kamera menolak koneksi (port tertutup)";
  if (/401|authentication|unauthorized/i.test(e)) return "Login kamera ditolak (cek kredensial)";
  if (/timed? ?out|timeout/i.test(e)) return "Kamera tidak menjawab (timeout)";
  if (/path is not configured|no credentials/i.test(e)) return "Kamera belum lengkap disetel (menu CCTV)";
  return "Gambar gagal diambil";
}

export async function render(root) {
  if (!can("cameras.live")) { clear(root, pageHead("Video Wall"), notice("Akun ini tidak punya izin melihat kamera.", "warn")); return; }
  const prefs = loadPrefs();
  let cams = [], page = 0, timer = null, rotateTimer = null, stopped = false, inflight = false, serverSkew = 0;
  let effective = prefs.interval;   // the server may slow remote (VPN/mobile) viewers down
  const tiles = new Map();          // camera id -> { el, img, time, state, seq, url }

  const layoutSel = h("select", { "aria-label": "Tata letak", onchange: e => { prefs.layout = e.target.value; page = 0; savePrefs(prefs); draw(); } },
    Object.keys(LAYOUTS).map(k => h("option", { value: k, selected: k === prefs.layout }, k.replace("x", " × "))));
  const groupSel = h("select", { "aria-label": "Grup kamera", onchange: e => { prefs.group = e.target.value; page = 0; savePrefs(prefs); draw(); } });
  const intervalSel = h("select", { "aria-label": "Interval pembaruan", onchange: e => { prefs.interval = Number(e.target.value); savePrefs(prefs); restart(); } },
    INTERVALS.map(s => h("option", { value: s, selected: s === prefs.interval }, `${s} dtk`)));
  const prevBtn = h("button", { "aria-label": "Halaman sebelumnya", onclick: () => go(-1) }, "◀");
  const nextBtn = h("button", { "aria-label": "Halaman berikutnya", onclick: () => go(1) }, "▶");
  const pageInfo = h("span", { class: "muted small nowrap" });
  let detectAvailable = null;      // null = unknown, else true/false from the server
  const detectBox = h("input", { type: "checkbox", checked: detectPref(), onchange: e => { setDetectPref(e.target.checked); redrawAll(); restart(); } });
  const rotate = h("input", { type: "checkbox", checked: prefs.rotate, onchange: e => { prefs.rotate = e.target.checked; savePrefs(prefs); setupRotate(); } });
  const wallEl = h("div", { class: "wall" });
  const fsBtn = h("button", { onclick: () => toggleFullscreen() }, "Layar penuh");
  const status = h("div", { class: "faint small" });
  const detectNote = h("div", { class: "small warn-text" });
  const holder = h("div", { class: "wall-holder" }, wallEl);

  clear(root, pageHead("Video Wall", fsBtn),
    h("div", { class: "toolbar wall-toolbar" },
      h("label", { class: "inline" }, "Tata letak ", layoutSel), h("label", { class: "inline" }, "Grup ", groupSel),
      h("label", { class: "inline" }, "Perbarui tiap ", intervalSel),
      h("span", { class: "nowrap" }, prevBtn, " ", pageInfo, " ", nextBtn),
      h("label", { class: "inline small" }, rotate, ` Ganti halaman otomatis (${ROTATE_S} dtk)`),
      h("label", { class: "inline small", title: "Kotak hijau = orang terlihat; magenta = kamera sedang mode infrared (malam); kotak tebal berdenyut = orang bergerak" },
        detectBox, " Deteksi orang")),
    holder, status, detectNote,
    h("p", { class: "faint small" }, "Gambar diperbarui oleh server dan dibagi untuk semua penonton (kamera tidak terbebani dua kali). " +
      "Klik kotak untuk live view. Untuk koneksi seluler pilih interval 5–10 detik agar hemat kuota."));

  function groups() {
    const set = [...new Set(cams.map(groupOf))].sort();
    return [["", `Semua kamera (${cams.length})`], ["!problem", "Hanya yang bermasalah"], ...set.map(g => [g, `${g} (${cams.filter(c => groupOf(c) === g).length})`])];
  }
  function visible() {
    if (prefs.group === "!problem") return cams.filter(c => c.status !== "online");
    return prefs.group ? cams.filter(c => groupOf(c) === prefs.group) : cams;
  }
  function perPage() { const [c, r] = LAYOUTS[prefs.layout] || LAYOUTS["3x3"]; return c * r; }
  function pages() { return Math.max(1, Math.ceil(visible().length / perPage())); }
  function current() { const n = perPage(); return visible().slice(page * n, page * n + n); }
  function go(d) { page = (page + d + pages()) % pages(); draw(); }

  function draw() {
    clear(groupSel, groups().map(([v, t]) => h("option", { value: v, selected: v === prefs.group }, t)));
    const [cols, rows] = LAYOUTS[prefs.layout] || LAYOUTS["3x3"];
    wallEl.style.setProperty("--cols", cols);
    wallEl.style.setProperty("--rows", rows);
    if (page >= pages()) page = 0;
    pageInfo.textContent = `${page + 1}/${pages()}`;
    prevBtn.disabled = nextBtn.disabled = pages() < 2;
    for (const t of tiles.values()) if (t.url) URL.revokeObjectURL(t.url);
    tiles.clear();
    const list = current();
    if (!list.length) { clear(wallEl, notice(cams.length ? "Tidak ada kamera di grup ini." : "Belum ada kamera. Tambahkan di menu CCTV.", "")); return; }
    clear(wallEl, list.map(tile), Array.from({ length: Math.max(0, cols * rows - list.length) }, () => h("div", { class: "tile empty" })));
    restart();
  }
  function tile(c) {
    const img = h("img", { alt: "", hidden: true });
    const state = h("div", { class: "tile-state" }, "Memuat…");
    const time = h("span", { class: "tile-time" }, "—");
    const dot = h("span", { class: `dot ${c.status || "unknown"}`, title: c.status || "belum dicek" });
    const layer = makeLayer(), badge = h("span", { class: "tile-badge", hidden: true });
    const el = h("button", { class: "tile", title: `${c.name} — klik untuk live`, onclick: () => live(c) },
      img, layer, badge, state, h("div", { class: "tile-bar" }, dot, h("span", { class: "tile-name" }, c.name), time));
    const t = { el, img, time, state, layer, badge, seq: 0, url: null, ts: null, det: null };
    img.onload = () => drawTile(t);
    tiles.set(c.id, t);
    return el;
  }

  async function poll() {
    if (stopped || inflight || document.hidden || !tiles.size) return schedule();
    inflight = true;
    const ids = [...tiles.keys()];
    const known = ids.map(id => `${id}:${tiles.get(id).seq}`).join(",");
    try {
      const r = await api("/api/cameras/wall", { query: { ids: ids.join(","), known, interval: prefs.interval, detect: detectPref() } });
      if (detectPref() && !r.detect && detectAvailable !== false) checkDetector();
      serverSkew = r.server_time - Date.now() / 1000;
      effective = Math.max(prefs.interval, r.interval || prefs.interval);
      for (const [id, f] of Object.entries(r.frames)) apply(Number(id), f);
      status.textContent = `Diperbarui ${clock(r.server_time)} · ${ids.length} kamera di layar` +
        (effective > prefs.interval ? ` · koneksi remote: diperbarui tiap ${effective} dtk agar hemat kuota` : "");
    } catch (e) {
      status.textContent = `Gagal memperbarui: ${e.message}`;
    } finally { inflight = false; schedule(); }
  }
  function apply(id, f) {
    const t = tiles.get(id);
    if (!t) return;
    if (f.jpeg) {
      const url = b64ToBlobUrl(f.jpeg), old = t.url;
      t.img.onload = () => { if (old) URL.revokeObjectURL(old); drawTile(t); };
      t.det = f.detect || null;                       // detection of exactly this picture
      t.img.src = url; t.url = url; t.seq = f.seq; t.ts = f.ts; t.img.hidden = false;
    }
    t.time.textContent = clock(t.ts);
    const age = t.ts ? Date.now() / 1000 + serverSkew - t.ts : null;
    let msg = null;
    const failing = f.error && (!t.ts || age > 3 * effective + 10);
    if (failing) msg = reason(f.error);
    else if (!t.ts) msg = f.pending ? "Memuat…" : "Belum ada gambar";
    t.state.textContent = msg || "";
    t.state.hidden = !msg;
    t.state.classList.toggle("bad", !!failing);
    t.state.title = failing ? f.error : "";
    t.el.classList.toggle("stale", !!(t.ts && age > 3 * effective + 10));
  }
  function drawTile(t) {
    const det = detectPref() && t.det && !t.det.error ? t.det : null;
    const small = t.el.clientWidth < 260;
    const n = drawBoxes(t.layer, t.img, det, "cover", { labels: !small, short: true });
    const text = summary(det);
    t.badge.textContent = text; t.badge.hidden = !text;
    t.badge.classList.toggle("ir", !!det?.infrared);
    t.el.classList.toggle("person", n > 0);
    t.el.classList.toggle("ir", !!det?.infrared);
  }
  function redrawAll() { for (const t of tiles.values()) drawTile(t); }
  async function checkDetector() {
    try {
      const st = await api("/api/cameras/detector");
      detectAvailable = !!st.available;
      if (!st.available) detectNote.textContent = `Deteksi orang tidak tersedia: ${st.error || "tidak diketahui"}`;
    } catch {}
  }
  const onResize = () => redrawAll();
  window.addEventListener("resize", onResize);
  function schedule() { if (!stopped) { clearTimeout(timer); timer = setTimeout(poll, effective * 1000); } }
  function restart() { clearTimeout(timer); timer = null; if (!stopped) poll(); }
  function setupRotate() {
    clearInterval(rotateTimer); rotateTimer = null;
    if (prefs.rotate) rotateTimer = setInterval(() => { if (!document.hidden && pages() > 1) go(1); }, ROTATE_S * 1000);
  }
  function toggleFullscreen() {
    if (document.fullscreenElement) document.exitFullscreen();
    else holder.requestFullscreen?.().catch(() => holder.classList.toggle("pseudo-full"));
  }
  const onFs = () => { fsBtn.textContent = document.fullscreenElement ? "Keluar layar penuh" : "Layar penuh"; };
  const onVis = () => { if (!document.hidden) restart(); };
  document.addEventListener("fullscreenchange", onFs);
  document.addEventListener("visibilitychange", onVis);

  function live(c) {
    const img = h("img", { class: "wall-live-img", alt: `Live ${c.name}` });
    const info = h("div", { class: "muted small" }, "Membuka stream…");
    const detInfo = h("div", { class: "small det-info" });
    const layer = makeLayer();
    const stopDetect = liveDetector(c.id, img, layer, detInfo);
    const close = () => { stopDetect(); img.removeAttribute("src"); overlay.remove(); document.removeEventListener("keydown", esc); };
    const esc = e => { if (e.key === "Escape") close(); };
    const overlay = h("div", { class: "wall-live", role: "dialog", "aria-modal": "true", "aria-label": `Live ${c.name}`,
      onclick: e => { if (e.target === overlay) close(); } },
      h("div", { class: "wall-live-box" },
        h("header", {}, h("strong", {}, c.name), h("span", { class: "muted small" }, ` ${c.ip}${c.channel ? " · ch " + c.channel : ""}`),
          h("button", { class: "ghost", "aria-label": "Tutup", onclick: close }, "✕")),
        h("div", { class: "live-wrap" }, img, layer), info, detInfo));
    img.onload = () => { info.textContent = `Live · ${new Date().toLocaleTimeString("id-ID")}`; };
    img.onerror = () => { info.textContent = "Stream gagal dibuka (buka Detail di menu CCTV untuk penyebabnya)."; };
    img.src = `/api/cameras/${c.id}/live?quality=sub&_=${Date.now()}`;
    document.addEventListener("keydown", esc);
    holder.append(overlay);           // inside the fullscreen element so it stays visible in fullscreen
  }

  try {
    cams = (await api("/api/cameras")).filter(c => c.enabled !== false).sort((a, b) => ipKey(a.ip).localeCompare(ipKey(b.ip)) || (a.channel || 0) - (b.channel || 0));
  } catch (e) { clear(wallEl, notice(e.message, "bad")); return; }
  if (prefs.group && prefs.group !== "!problem" && !cams.some(c => groupOf(c) === prefs.group)) prefs.group = "";
  draw();
  setupRotate();

  return () => {
    stopped = true;
    clearTimeout(timer); clearInterval(rotateTimer);
    window.removeEventListener("resize", onResize);
    for (const o of holder.querySelectorAll(".wall-live")) o.querySelector("header button")?.click();
    document.removeEventListener("fullscreenchange", onFs);
    document.removeEventListener("visibilitychange", onVis);
    for (const t of tiles.values()) if (t.url) URL.revokeObjectURL(t.url);
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  };
}
