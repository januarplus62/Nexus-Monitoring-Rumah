// Session experience: live clock, automatic logout after inactivity, welcome and goodbye screens with music.
//
// Inactivity = no mouse movement, click, scroll/wheel, key press or touch in ANY NEXUS tab of this browser
// (shared through localStorage). The limit is the server's own session idle time (default 30 minutes), so the
// screen logs out at the same moment the server would. One minute before, a warning appears. NOC/TV mode and the
// Video Wall are wall screens meant to run unattended: there the timer is paused (shown in the top bar).
import { h, clear } from "./core.js";
import * as music from "./music.js";

const ACT_KEY = "nexus.lastActivity";
const BYE_KEY = "nexus.loggedOutAt";
const LOCK_KEY = "nexus.idleLogoutAt";             // the first tab to time out does the logout, the others follow
const NAME_KEY = user => `nexus.name.${user}`;
const WARN_S = 60;

let idleMs = 30 * 60 * 1000, tickTimer = null, onTimeout = null, isExempt = () => false, fired = false;
let clockEl = null, idleEl = null, warnEl = null, lastWrite = 0, onRemoteLogout = null;

export function setIdleSeconds(s) { if (Number.isFinite(s) && s >= 60) idleMs = s * 1000; }
export const idleSeconds = () => idleMs / 1000;
export const savedName = user => (localStorage.getItem(NAME_KEY(user)) || "").slice(0, 40);

const lastActivity = () => Number(localStorage.getItem(ACT_KEY)) || Date.now();
function activity() {
  const now = Date.now();
  if (warnEl) { warnEl.remove(); warnEl = null; }
  if (now - lastWrite < 1000) return;                     // mousemove fires a lot: write at most once a second
  lastWrite = now;
  localStorage.setItem(ACT_KEY, String(now));
}
const EVENTS = ["mousemove", "pointerdown", "wheel", "keydown", "touchstart"];

// ------------------------------------------------------------------ clock + idle timer (top bar)
const two = n => String(n).padStart(2, "0");
const mmss = ms => { const s = Math.max(0, Math.ceil(ms / 1000)); return `${two(Math.floor(s / 60))}:${two(s % 60)}`; };
const DAYS = ["Min", "Sen", "Sel", "Rab", "Kam", "Jum", "Sab"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"];

export function topbarWidget() {
  clockEl = h("span", { class: "clock-time mono" });
  idleEl = h("span", { class: "idle-chip mono", title: "Logout otomatis bila tidak ada aktivitas" });
  const w = h("span", { class: "clock", "aria-live": "off" }, clockEl, idleEl);
  render();
  return w;
}

function render() {
  const now = new Date();
  if (clockEl) clockEl.textContent =
    `${DAYS[now.getDay()]}, ${now.getDate()} ${MONTHS[now.getMonth()]} ${now.getFullYear()} · ${two(now.getHours())}:${two(now.getMinutes())}:${two(now.getSeconds())}`;
  if (!idleEl || !onTimeout) return;
  if (isExempt()) {
    idleEl.textContent = "⏱ mode layar: tanpa logout otomatis";
    idleEl.className = "idle-chip mono paused";
    return;
  }
  const left = idleMs - (Date.now() - lastActivity());
  idleEl.textContent = `⏱ ${mmss(left)}`;
  idleEl.className = "idle-chip mono" + (left <= 5 * 60 * 1000 ? " warn" : "");
  idleEl.title = `Logout otomatis dalam ${mmss(left)} bila tidak ada gerakan mouse, klik, scroll atau tombol`;
}

function tick() {
  render();
  if (!onTimeout || fired) return;
  if (isExempt()) { localStorage.setItem(ACT_KEY, String(Date.now())); return; }
  const left = idleMs - (Date.now() - lastActivity());
  if (left <= 0) {
    fired = true;
    const other = Date.now() - (Number(localStorage.getItem(LOCK_KEY)) || 0) < 10000;
    const cb = other ? onRemoteLogout : onTimeout;
    if (!other) localStorage.setItem(LOCK_KEY, String(Date.now()));
    stopIdle();
    cb && cb();
    return;
  }
  if (left <= WARN_S * 1000) {
    if (!warnEl) {
      warnEl = h("div", { class: "idle-warn", role: "alertdialog", "aria-live": "assertive" },
        h("strong", {}, "Tidak ada aktivitas"), h("span", { class: "idle-warn-t" }),
        h("button", { class: "primary small", onclick: () => { lastWrite = 0; activity(); } }, "Tetap masuk"));
      document.body.append(warnEl);
    }
    warnEl.querySelector(".idle-warn-t").textContent = `Logout otomatis dalam ${mmss(left)} — gerakkan mouse atau klik untuk tetap masuk.`;
  }
}

function onStorage(e) {
  if (e.key === BYE_KEY && e.newValue && onRemoteLogout) onRemoteLogout();
}

export function startIdle({ timeout, exempt, remoteLogout }) {
  stopIdle();
  onTimeout = timeout; isExempt = exempt || (() => false); onRemoteLogout = remoteLogout; fired = false;
  lastWrite = 0; activity();
  for (const ev of EVENTS) window.addEventListener(ev, activity, { passive: true, capture: true });
  window.addEventListener("scroll", activity, { passive: true, capture: true });   // scrolling inside panels too
  window.addEventListener("storage", onStorage);
  tickTimer = setInterval(tick, 1000);
  tick();
}

export function stopIdle() {
  clearInterval(tickTimer); tickTimer = null;
  for (const ev of EVENTS) window.removeEventListener(ev, activity, { capture: true });
  window.removeEventListener("scroll", activity, { capture: true });
  window.removeEventListener("storage", onStorage);
  if (warnEl) { warnEl.remove(); warnEl = null; }
  onTimeout = null;
  if (idleEl) { idleEl.textContent = ""; idleEl.className = "idle-chip mono"; }
}

export function announceLogout() { localStorage.setItem(BYE_KEY, String(Date.now())); }

// ------------------------------------------------------------------ welcome / goodbye
function brandMark() {
  return h("div", { class: "greet-brand" }, h("img", { src: "/static/images/icon.svg", alt: "" }), "NEXUS");
}
export const MUSIC_SECONDS = 3600;                  // login and logout music keep playing for up to one hour
const toggles = new Set();
function paintToggle(b) {
  b.replaceChildren(h("span", { "aria-hidden": "true" }, music.muted() ? "🔇" : "🔊"),
    h("span", { class: "lbl" }, music.muted() ? " Musik mati" : " Musik"));
  b.setAttribute("aria-pressed", String(!music.muted()));
  b.title = music.muted() ? "Nyalakan musik" : "Matikan musik";
  b.setAttribute("aria-label", b.title);
}
function syncToggles() {
  for (const b of toggles) {
    if (b.isConnected) b.dataset.mounted = "1";
    else if (b.dataset.mounted) { toggles.delete(b); continue; }        // removed from the page
    paintToggle(b);
  }
}
/** Music on/off button (popups, top bar, login page). Turning it on again restarts the music of this screen. */
export function musicButton(kind, cls = "") {
  const b = h("button", { type: "button", class: `ghost small greet-sound ${cls}` });
  b.onclick = () => {
    music.unlock();
    music.setMuted(!music.muted());
    if (!music.muted()) music.play(kind, { seconds: MUSIC_SECONDS });
    syncToggles();
  };
  toggles.add(b);
  syncToggles();
  return b;
}
const soundToggle = kind => musicButton(kind);
const eq = () => h("span", { class: "eq", "aria-hidden": "true" }, h("i"), h("i"), h("i"), h("i"));

const CREDIT = "Code by Dani";
const credit = () => h("p", { class: "greet-credit" }, CREDIT);

function overlay(cls, card) {
  card.append(credit());
  const back = h("div", { class: `greet-back ${cls}` }, card);
  document.body.append(back);
  requestAnimationFrame(() => back.classList.add("show"));
  return back;
}
function closeOverlay(back) {
  back.classList.remove("show");
  setTimeout(() => back.remove(), 450);
}

/** After a successful login: ask for a name, then "SELAMAT DATANG KEMBALI <nama>" with upbeat music. */
export function showWelcome(username, onName) {
  if (music.currentKind() !== "welcome") music.play("welcome", { seconds: MUSIC_SECONDS });
  const name = h("input", { name: "display-name", maxlength: 40, required: true, autocomplete: "nickname",
    placeholder: "mis. Budi", value: savedName(username) || "", "aria-label": "Nama Anda" });
  const err = h("p", { class: "err small" });
  const body = h("div", { class: "greet-body" });
  const card = h("div", { class: "greet-card", role: "dialog", "aria-modal": "true", "aria-label": "Selamat datang" },
    h("div", { class: "greet-top" }, brandMark(), h("span", { class: "spacer" }), eq(), soundToggle("welcome")), body);
  const back = overlay("welcome", card);
  const form = h("form", { class: "greet-form", onsubmit: ev => {
    ev.preventDefault();
    const v = name.value.replace(/\s+/g, " ").trim();
    if (!v) { err.textContent = "Nama belum diisi."; name.focus(); return; }
    localStorage.setItem(NAME_KEY(username), v);
    greet(v);
    if (onName) onName(v, { back, card });           // e.g. the update check: its panel goes under this card
  } },
    h("p", { class: "greet-kicker" }, "Login berhasil"),
    h("h2", { class: "greet-q" }, "Siapa nama Anda?"),
    h("p", { class: "muted small" }, `Akun ${username}. Nama hanya disimpan di browser ini untuk sapaan.`),
    name, err,
    h("div", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Lanjut")));
  clear(body, form);
  name.addEventListener("focus", music.unlock);
  setTimeout(() => { name.focus(); name.select(); }, 60);

  function greet(v) {
    const done = () => closeOverlay(back);           // the music keeps playing (up to an hour)
    clear(body, h("div", { class: "greet-hello" },
      h("p", { class: "greet-kicker" }, new Date().toLocaleString("id-ID", { dateStyle: "full", timeStyle: "short" })),
      h("h1", { class: "greet-title" }, "SELAMAT DATANG KEMBALI"),
      h("div", { class: "greet-name" }, v.toUpperCase()),
      h("p", { class: "muted small" }, "Semua sistem NEXUS siap dipantau."),
      h("button", { class: "primary", type: "button", onclick: done }, "Masuk ke dashboard")));
    card.querySelector(".greet-hello button").focus();
    // closes by itself after 6 s, unless the update check has taken over the screen (data-held): then the
    // administrator/user closes it with the button, so the check panel is never cut off
    setTimeout(() => { if (back.isConnected && !back.dataset.held) done(); }, 6000);
  }
  return back;
}

/** After logout (button or automatic): "SAMPAI JUMPA KEMBALI <nama>" with sad, atmospheric music. */
export function showGoodbye(username, reason) {
  const n = savedName(username) || username || "";
  if (music.currentKind() !== "goodbye") music.play("goodbye", { seconds: MUSIC_SECONDS });
  const close = () => closeOverlay(back);           // the music keeps playing until the next login
  const card = h("div", { class: "greet-card", role: "dialog", "aria-modal": "true", "aria-label": "Sampai jumpa" },
    h("div", { class: "greet-top" }, brandMark(), h("span", { class: "spacer" }), eq(), soundToggle("goodbye")),
    h("div", { class: "greet-body greet-hello" },
      h("p", { class: "greet-kicker" }, reason === "idle"
        ? `Logout otomatis: ${Math.round(idleMs / 60000)} menit tanpa aktivitas` : "Anda telah keluar"),
      h("h1", { class: "greet-title" }, "SAMPAI JUMPA KEMBALI"),
      n ? h("div", { class: "greet-name" }, n.toUpperCase()) : null,
      h("p", { class: "muted small" }, "Sesi Anda sudah ditutup dengan aman. NEXUS tetap memantau jaringan dan kamera."),
      h("button", { class: "primary", type: "button", onclick: close }, "Login kembali")));
  const back = overlay("goodbye", card);
  card.querySelector("button.primary").focus();
  back.addEventListener("keydown", e => { if (e.key === "Escape") close(); });
  return back;
}
