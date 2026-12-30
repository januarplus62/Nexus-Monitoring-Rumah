// One-click updates in the dashboard.
//  * After a successful login and the name step, a background check runs (animated radar overlay; the user may
//    continue while it runs, the result then appears as a banner above the Indonesian news).
//  * The banner warns when code or Python dependencies have newer versions. Administrators get "Pasang pembaruan".
//  * The update shows real progress (1 % → 100 %) reported by the root worker; the server restarts during it, so the
//    page keeps polling and reconnects by itself. Afterwards the warning disappears and a thank-you note appears.
import { h, clear, api, can, toast } from "./core.js";

const ACK_KEY = "nexus.updateAck";
const POLL_MS = 900;
const CHECK_TIMEOUT_MS = 4 * 60 * 1000;
const UPDATE_TIMEOUT_MS = 20 * 60 * 1000;
const THANKS = "Terima kasih sudah update tools saya, create by Dani";
const CHECK_LINES = ["Memeriksa kode NEXUS di GitHub…", "Membaca requirements.txt…",
                     "Membandingkan dependensi dengan versi terbaru di PyPI…", "Hampir selesai…"];
const STEP_TEXT = { preflight: "Memeriksa pemasangan", backup: "Membuat cadangan database", download: "Mengunduh versi terbaru",
                    install: "Memasang dependensi dan memperbarui database", rollback: "Mengembalikan versi sebelumnya",
                    restart: "Menjalankan ulang NEXUS", verify: "Memeriksa NEXUS", done: "Selesai" };

let snapshot = null;                 // last /api/update/status answer (null until the first answer)
let snapshotError = null;
const listeners = new Set();
let pollTimer = null;

const greetCls = "greet-back upd-back";
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function fetchStatus() {
  try {
    snapshot = await api("/api/update/status");
    snapshotError = null;
  } catch (e) {
    snapshotError = e;                // during the restart the server is briefly unreachable: keep the last answer
  }
  for (const fn of [...listeners]) {
    try { fn(snapshot); } catch { /* a listener that fails must not stop the others */ }
  }
  return snapshot;
}

function subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); }

function isRunning(snap) {
  const st = snap && snap.updater && snap.updater.status;
  return !!(snap && snap.updater && (snap.updater.trigger_pending || (st && st.state === "running")));
}

// ------------------------------------------------------------------ overlays
function overlay(card) {
  const back = h("div", { class: greetCls }, card);
  document.body.append(back);
  requestAnimationFrame(() => back.classList.add("show"));
  return back;
}
function closeOverlay(back) {
  if (!back) return;
  back.classList.remove("show");
  setTimeout(() => back.remove(), 450);
}

function radar() {
  const r = h("div", { class: "upd-radar", "aria-hidden": "true" });
  // positions are set through CSSOM (element.style), which the dashboard's CSP allows; attribute styles are not
  [[30, 28, 0], [62, 70, 0.6], [74, 38, 1.3], [44, 80, 1.9]].forEach(([top, left, delay]) => {
    const blip = h("i", {});
    blip.style.top = `${top}%`; blip.style.left = `${left}%`; blip.style.animationDelay = `-${delay}s`;
    r.append(blip);
  });
  return r;
}

// ------------------------------------------------------------------ 1. background check
let checkOverlay = null, checkLineEl = null, checkTimer = null;

/** Starts the check after the name step. Returns at once; the result arrives through fetchStatus listeners. */
export async function startCheck() {
  try {
    await api("/api/update/check", { method: "POST" });
  } catch (e) {
    return;                           // not signed in or server busy: nothing to show
  }
  showCheckOverlay();
  const started = Date.now();
  const poll = async () => {
    const snap = await fetchStatus();
    const done = snap && snap.check && snap.check.state === "done";
    if (done || Date.now() - started > CHECK_TIMEOUT_MS) return finishCheck(snap);
    pollTimer = setTimeout(poll, POLL_MS);
  };
  poll();
}

function showCheckOverlay() {
  if (checkOverlay) return;
  checkLineEl = h("p", { class: "upd-line small", "aria-live": "polite" }, CHECK_LINES[0]);
  let i = 0;
  checkTimer = setInterval(() => { i = (i + 1) % CHECK_LINES.length; checkLineEl.textContent = CHECK_LINES[i]; }, 2600);
  const card = h("div", { class: "greet-card upd-card", role: "dialog", "aria-modal": "false", "aria-label": "Pengecekan pembaruan" },
    h("p", { class: "greet-kicker" }, "Pengecekan otomatis"),
    h("h2", { class: "greet-q" }, "Memeriksa dependensi & requirements"),
    radar(),
    h("div", { class: "upd-scan" }, h("i"), h("i"), h("i")),
    checkLineEl,
    h("div", { class: "row upd-actions" },
      h("button", { class: "ghost small", type: "button", onclick: () => hideCheckOverlay() }, "Lanjut di latar belakang")));
  // a small corner panel without a dimming backdrop: the name/welcome card stays fully visible above it
  checkOverlay = corner(card);
  checkOverlay.classList.add("upd-check");
}

function corner(card) {
  const box = h("div", { class: "upd-corner" }, card);
  document.body.append(box);
  requestAnimationFrame(() => box.classList.add("show"));
  return box;
}

function hideCheckOverlay() {
  clearInterval(checkTimer); checkTimer = null;
  closeOverlay(checkOverlay); checkOverlay = null;
}

function finishCheck(snap) {
  hideCheckOverlay();
  const res = snap && snap.check;
  if (!res || res.state !== "done") { toast("Pengecekan belum selesai, coba lagi nanti", "warn"); return; }
  if (res.update_available) toast("Tools NEXUS butuh pembaruan. Lihat peringatan di atas Berita Indonesia.", "warn", 7000);
  else toast("Semua dependensi dan kode NEXUS sudah terbaru.", "ok", 4500);
}

// ------------------------------------------------------------------ 2. update progress
let updateOverlay = null;

async function startUpdate(onDone) {
  // the worker's report of an older run is recognised by its timestamp (taken from the server, not this browser's clock)
  const before = snapshot && snapshot.updater && snapshot.updater.status
    ? snapshot.updater.status.updated_at : null;
  try {
    await api("/api/update/start", { method: "POST" });
  } catch (e) {
    toast(e.message || "Pembaruan tidak bisa dimulai", "bad", 7000);
    return;
  }
  showUpdateOverlay();
  const started = Date.now();
  const tick = async () => {
    const snap = await fetchStatus();
    const st = snap && snap.updater && snap.updater.status;
    const fresh = !!st && st.updated_at !== before;                     // a new report from this run
    if (fresh) paintUpdate(st);
    else if (snapshotError) paintReconnect();
    if (fresh && (st.state === "done" || st.state === "failed")) {
      return finishUpdate(st, onDone);
    }
    if (Date.now() - started > UPDATE_TIMEOUT_MS) {
      paintUpdate({ state: "failed", percent: 0, message: "Waktu habis. Periksa: journalctl -u nexus-updater" });
      return;
    }
    pollTimer = setTimeout(tick, POLL_MS);
  };
  tick();
}

let bar = null, pctEl = null, stepEl = null, msgEl = null, actionsEl = null;
function showUpdateOverlay() {
  if (updateOverlay) return;
  pctEl = h("div", { class: "upd-pct mono" }, "1%");
  bar = h("span", {});
  bar.style.width = "1%";
  stepEl = h("p", { class: "upd-step" }, "Menyiapkan pembaruan…");
  msgEl = h("p", { class: "muted small" }, "Jangan tutup halaman ini. NEXUS akan dijalankan ulang di tengah proses.");
  actionsEl = h("div", { class: "row upd-actions" });
  const card = h("div", { class: "greet-card upd-card", role: "dialog", "aria-label": "Pembaruan NEXUS" },
    h("p", { class: "greet-kicker" }, "Pembaruan otomatis"),
    h("h2", { class: "greet-q" }, "Memperbarui tools NEXUS"),
    pctEl,
    h("div", { class: "upd-bar", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": "1" }, bar),
    stepEl, msgEl, actionsEl);
  updateOverlay = overlay(card);
  updateOverlay.classList.add("upd-progress");
}

function paintUpdate(st) {
  if (!updateOverlay) return;
  const pct = Math.max(1, Math.min(100, Number(st.percent) || 1));
  pctEl.textContent = `${pct}%`;
  bar.style.width = `${pct}%`;
  bar.parentElement.setAttribute("aria-valuenow", String(pct));
  stepEl.textContent = STEP_TEXT[st.step] || st.message || "Memperbarui…";
  if (st.message) msgEl.textContent = st.message;
}

function paintReconnect() {
  if (!updateOverlay) return;
  stepEl.textContent = "NEXUS sedang dijalankan ulang, menghubungkan kembali…";
}

function finishUpdate(st, onDone) {
  if (!updateOverlay) { onDone && onDone(st); return; }
  if (st.state === "done") {
    const changed = st.new_commit && st.new_commit !== st.previous_commit;
    paintUpdate({ ...st, percent: 100 });
    stepEl.textContent = changed ? "Pembaruan selesai" : "Sudah versi terbaru";
    clear(msgEl, changed ? THANKS : (st.message || ""));
    msgEl.className = changed ? "upd-thanks" : "muted small";
  } else {
    stepEl.textContent = "Pembaruan belum berhasil";
    msgEl.textContent = st.message || "Lihat log: /var/log/nexus-update.log";
    msgEl.className = "err small";
  }
  clear(actionsEl, h("button", { class: "primary", type: "button", onclick: () => {
    closeOverlay(updateOverlay); updateOverlay = null; fetchStatus(); onDone && onDone(st);
  } }, "Tutup"));
}

// ------------------------------------------------------------------ 3. banner above the news
function ackValue() { return Number(localStorage.getItem(ACK_KEY)) || 0; }

/** Banner element for the top of the news page. Updates itself with every status answer. */
export function updateBanner() {
  const box = h("div", { class: "upd-banner-box" });
  const paint = snap => {
    if (!box.isConnected && box.dataset.mounted) return false;     // page left: stop listening
    box.dataset.mounted = "1";
    clear(box, bannerFor(snap));
    return true;
  };
  const off = subscribe(snap => { if (!paint(snap)) off(); });
  if (snapshot) paint(snapshot); else fetchStatus().then(paint);
  return box;
}

function bannerFor(snap) {
  if (!snap) return null;
  if (isRunning(snap)) {
    const st = snap.updater.status || {};
    const pct = Math.max(1, Math.min(100, Number(st.percent) || 1));
    return h("div", { class: "notice upd-banner run" },
      h("div", { class: "upd-banner-row" },
        h("strong", {}, "Pembaruan NEXUS sedang berjalan"),
        h("span", { class: "mono" }, `${pct}%`)),
      h("div", { class: "upd-bar slim" }, barFill(pct)),
      h("p", { class: "muted small" }, STEP_TEXT[st.step] || "Memulai…"));
  }
  const st = snap.updater && snap.updater.status;
  if (st && st.state === "done" && st.new_commit && st.new_commit !== st.previous_commit
      && Number(st.updated_at) > ackValue()) {
    return h("div", { class: "notice ok upd-banner thanks" },
      h("div", { class: "upd-banner-row" },
        h("strong", {}, THANKS),
        h("button", { class: "ghost small", type: "button", onclick: () => {
          localStorage.setItem(ACK_KEY, String(Number(st.updated_at)));
          fetchStatus();
        } }, "Tutup")));
  }
  const check = snap.check || {};
  if (check.state === "done" && check.update_available) {
    const code = check.code || {};
    const py = check.python || {};
    const items = [];
    if (code.update_available) items.push(`Kode NEXUS: versi baru tersedia di GitHub (${short(code.installed)} → ${short(code.latest)}).`);
    for (const p of py.required_outdated || []) {
      items.push(`Dependensi ${p.name}: ${p.pinned || p.installed} → ${p.latest} tersedia.`);
    }
    const canStart = can("system.manage") && snap.updater && snap.updater.installed;
    const btn = canStart ? h("button", { class: "primary", type: "button", onclick: () => startUpdate(() => fetchStatus()) },
      "Pasang pembaruan") : null;
    const note = !snap.updater || !snap.updater.installed
      ? "Pembaruan otomatis belum terpasang di server ini; jalankan pemasangan ulang NEXUS."
      : canStart ? null : "Hanya administrator yang bisa memasang pembaruan.";
    return h("div", { class: "notice warn upd-banner" },
      h("div", { class: "upd-banner-row" },
        h("strong", {}, "⚠ Tools NEXUS butuh update"), btn),
      h("ul", { class: "upd-list small" }, items.map(t => h("li", {}, t))),
      note ? h("p", { class: "faint small" }, note) : null);
  }
  if (st && st.state === "failed" && Number(st.updated_at) > ackValue()) {
    return h("div", { class: "notice bad upd-banner" },
      h("div", { class: "upd-banner-row" },
        h("strong", {}, "Pembaruan terakhir belum berhasil"),
        h("button", { class: "ghost small", type: "button", onclick: () => {
          localStorage.setItem(ACK_KEY, String(Number(st.updated_at))); fetchStatus();
        } }, "Tutup")),
      h("p", { class: "muted small" }, st.message || ""));
  }
  return null;
}

const short = c => (c || "").slice(0, 7) || "?";
function barFill(pct) {
  const fill = h("span", {});
  fill.style.width = `${pct}%`;
  return fill;
}
