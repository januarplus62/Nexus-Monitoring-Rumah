// NEXUS dashboard entry: authentication, layout, routing.
import { h, clear, api, state, can, toast, busy } from "./core.js";
import * as live from "./ws.js";
import * as ux from "./session_ux.js";
import { unlock as unlockAudio } from "./music.js";
import { newsTicker } from "./news_ticker.js";
import { startCheck as startUpdateCheck } from "./update_ux.js";

// the first click / key press of the page unlocks sound (browsers block audio until a user gesture)
for (const ev of ["pointerdown", "keydown"]) window.addEventListener(ev, unlockAudio, { capture: true, passive: true });
let justLoggedIn = false;

const PAGES = [
  { path: "overview", title: "Overview", icon: "◉", load: () => import("./pages/overview.js") },
  { path: "network", title: "Network Monitoring", icon: "⇄", load: () => import("./pages/network.js") },
  { path: "devices", title: "Device Management", icon: "▦", load: () => import("./pages/devices.js") },
  { path: "wifi", title: "Wi-Fi Monitoring", icon: "≋", load: () => import("./pages/wifi.js") },
  { path: "cctv", title: "CCTV Monitoring", icon: "◎", load: () => import("./pages/cctv.js") },
  { path: "uptime", title: "Riwayat Uptime", icon: "▬", load: () => import("./pages/uptime.js") },
  { path: "noc", title: "Mode NOC / TV", icon: "▭", fullscreen: true, load: () => import("./pages/noc.js") },
  { path: "wall", title: "Video Wall", icon: "▣", perm: "cameras.live", load: () => import("./pages/wall.js") },
  { path: "alarm", title: "Alarm Orang", icon: "◈", load: () => import("./pages/alarm.js") },
  { path: "weather", title: "Lokasi & Cuaca", icon: "☁", load: () => import("./pages/weather.js") },
  { path: "news", title: "Berita Indonesia", icon: "◧", load: () => import("./pages/news.js") },
  { path: "traffic", title: "Traffic Monitoring", icon: "↕", load: () => import("./pages/traffic.js") },
  { path: "remote", title: "Remote Access Center", icon: "⌁", load: () => import("./pages/remote.js") },
  { path: "security", title: "Security Center", icon: "⛨", perm: "audit.view", load: () => import("./pages/security.js") },
  { path: "server-security", title: "Keamanan Server", icon: "⛉", perm: "audit.view", load: () => import("./pages/serversec.js") },
  { sep: true },
  { path: "firewall", title: "Firewall Management", icon: "▤", load: () => import("./pages/firewall.js") },
  { path: "notifications", title: "Notification Center", icon: "✉", load: () => import("./pages/notifications.js") },
  { path: "reports", title: "Reports", icon: "▥", load: () => import("./pages/reports.js") },
  { sep: true },
  { path: "account", title: "Settings & Akun", icon: "⚙", load: () => import("./pages/account.js") },
  { path: "health", title: "System Health", icon: "♥", load: () => import("./pages/health.js") },
];

const root = document.getElementById("app");
let cleanup = null, shell = null, mainEl = null, navEl = null, connEl = null, bellEl = null, renderToken = 0;
let bellUnsub = null, bellTimer = null, tickerEl = null;

async function refreshBell() {
  if (!bellEl || !state.user) return;
  try {
    const s = await api("/api/notifications/summary");
    const by = s.unread_by_severity, count = bellEl.querySelector(".count");
    count.hidden = !s.unread;
    count.textContent = s.unread > 99 ? "99+" : String(s.unread);
    count.className = "count" + (by.critical ? "" : by.warning ? " warn" : " info");
    bellEl.title = `${s.unread} notifikasi belum dibaca (${by.critical} kritis, ${by.warning} peringatan, ${by.info} info)`;
    bellEl.setAttribute("aria-label", bellEl.title);
  } catch {}
}

state.onUnauthorized = () => { live.stop(); ux.stopIdle(); state.user = null; state.csrf = null; showLogin("Sesi berakhir, silakan login kembali."); };
live.onUnauthorized(() => state.onUnauthorized());
live.onStatus(st => {
  if (!connEl) return;
  connEl.className = "conn " + ({ live: "live", retry: "retry", connecting: "retry", down: "down" }[st] || "");
  connEl.textContent = { live: "Live", retry: "Menyambung ulang…", connecting: "Menyambung…", down: "Terputus" }[st] || st;
});

async function boot() {
  try {
    const st = await api("/api/auth/status");
    ux.setIdleSeconds(st.idle_logout_seconds);
    if (st.authenticated) {
      const me = await api("/api/auth/me");
      state.user = me.user; state.csrf = me.csrf_token;
      return enter();
    }
    showLogin(null, st.setup_required);
  } catch (e) {
    clear(root, h("div", { class: "login-wrap" }, h("div", { class: "login" }, brand(),
      h("p", { class: "err" }, e.message), h("button", { onclick: boot }, "Coba lagi"))));
  }
}

function brand() { return h("div", { class: "brand" }, h("img", { src: "/static/images/icon.svg", alt: "" }), "NEXUS"); }

function showLogin(message, setupRequired = false) {
  live.stop();
  ux.stopIdle();
  clearInterval(bellTimer); bellTimer = null;
  if (bellUnsub) { bellUnsub(); bellUnsub = null; }
  bellEl = null;
  if (tickerEl) { tickerEl.stop(); tickerEl = null; }
  if (cleanup) { try { cleanup(); } catch {} cleanup = null; }
  shell = null;
  const err = h("p", { class: "err" }, message || "");
  const user = h("input", { name: "username", autocomplete: "username", required: true, maxlength: 64, autocapitalize: "none", spellcheck: "false" });
  const pass = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true, maxlength: 256 });
  const btn = h("button", { class: "primary", type: "submit" }, "Masuk");
  const form = h("form", { class: "login", onsubmit: async ev => {
    ev.preventDefault(); err.textContent = "";
    btn.disabled = true;
    try {
      const r = await api("/api/auth/login", { method: "POST", body: { username: user.value.trim(), password: pass.value } });
      pass.value = "";
      if (r.two_factor_required) return showSecondFactor(r.challenge, user.value.trim());
      state.user = r.user; state.csrf = r.csrf_token;
      justLoggedIn = true;
      enter();
    } catch (e) { err.textContent = e.message; pass.value = ""; pass.focus(); }
    finally { btn.disabled = false; }
  } }, brand(), h("p", { class: "muted small" }, "Network Monitoring & Remote Access"),
    setupRequired ? h("div", { class: "notice warn small" }, "Belum ada akun administrator. Buat di server: ",
      h("code", {}, ".venv/bin/python -m security.manage create-admin")) : null,
    h("label", { class: "field" }, "Username", user), h("label", { class: "field" }, "Password", pass), err, btn,
    h("div", { class: "login-foot" }, h("p", { class: "faint small" }, "Akses jaringan (LAN/VPN) tidak memberi hak apa pun tanpa login NEXUS."),
      ux.musicButton("goodbye")));
  clear(root, h("div", { class: "login-wrap" }, form));
  user.focus();
}

// Second login step (2FA): 6-digit authenticator code, or a one-time recovery code.
function showSecondFactor(challenge, username) {
  let recovery = false;
  const err = h("p", { class: "err" });
  const code = h("input", { name: "code", required: true, autocomplete: "one-time-code", inputmode: "numeric", maxlength: 7,
    pattern: "[0-9 ]{6,7}", spellcheck: "false", "aria-label": "Kode 2FA", class: "otp-input" });
  const label = h("span", {}, "Kode 6 angka dari aplikasi authenticator");
  const btn = h("button", { class: "primary", type: "submit" }, "Verifikasi");
  const toggle = h("button", { type: "button", class: "ghost small", onclick: () => {
    recovery = !recovery; code.value = ""; err.textContent = "";
    code.inputMode = recovery ? "text" : "numeric"; code.maxLength = recovery ? 20 : 7;
    code.pattern = recovery ? "[A-Za-z2-7 \\-]{12,20}" : "[0-9 ]{6,7}";
    code.autocomplete = recovery ? "off" : "one-time-code"; code.classList.toggle("otp-input", !recovery);
    label.textContent = recovery ? "Kode cadangan (xxxx-xxxx-xxxx), sekali pakai" : "Kode 6 angka dari aplikasi authenticator";
    toggle.textContent = recovery ? "Pakai kode dari aplikasi" : "HP tidak ada? Pakai kode cadangan";
    code.focus();
  } }, "HP tidak ada? Pakai kode cadangan");
  const form = h("form", { class: "login", onsubmit: async ev => {
    ev.preventDefault(); err.textContent = ""; btn.disabled = true;
    try {
      const r = await api("/api/auth/login/2fa", { method: "POST", body: { challenge, code: code.value.trim() } });
      state.user = r.user; state.csrf = r.csrf_token;
      if (r.recovery_codes_left !== undefined)
        toast(`Login dengan kode cadangan. Sisa ${r.recovery_codes_left} kode — buat kode baru di Settings & Akun.`, r.recovery_codes_left <= 3 ? "bad" : "warn", 12000);
      justLoggedIn = true;
      enter();
    } catch (e) {
      code.value = ""; code.focus();
      if (e.status === 401 && /expired|password again/.test(e.message)) return showLogin("Langkah verifikasi kedaluwarsa atau terlalu banyak kode salah. Masukkan password lagi.");
      if (e.status === 429) return showLogin("Terlalu banyak percobaan; akun dikunci sementara. Coba lagi nanti.");
      const m = /(\d+) tries left/.exec(e.message);
      err.textContent = m ? `Kode salah. Sisa ${m[1]} percobaan.` : e.message;
    } finally { btn.disabled = false; }
  } }, brand(), h("p", { class: "muted small" }, `Verifikasi 2 langkah · ${username}`),
    h("label", { class: "field" }, label, code), err, btn, toggle,
    h("button", { type: "button", class: "ghost small", onclick: () => showLogin() }, "Batal"),
    h("p", { class: "faint small" }, "Buka Google Authenticator / Microsoft Authenticator / Aegis di HP Anda. Kode berganti tiap 30 detik."));
  clear(root, h("div", { class: "login-wrap" }, form));
  code.focus();
}

function forcePasswordChange() {
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const nw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const nw2 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const err = h("p", { class: "err" });
  const form = h("form", { class: "login", onsubmit: async ev => {
    ev.preventDefault(); err.textContent = "";
    if (nw.value !== nw2.value) { err.textContent = "Konfirmasi password tidak sama"; return; }
    try {
      await api("/api/auth/password", { method: "POST", body: { current_password: cur.value, new_password: nw.value } });
      const me = await api("/api/auth/me"); state.user = me.user; state.csrf = me.csrf_token;
      toast("Password diganti", "ok"); enter();
    } catch (e) { err.textContent = e.message; }
  } }, brand(), h("div", { class: "notice warn small" }, "Administrator mewajibkan Anda mengganti password sebelum melanjutkan."),
    h("label", { class: "field" }, "Password saat ini", cur), h("label", { class: "field" }, "Password baru (min. 12 karakter)", nw),
    h("label", { class: "field" }, "Ulangi password baru", nw2), err, h("button", { class: "primary", type: "submit" }, "Simpan"),
    h("button", { type: "button", onclick: () => logout() }, "Keluar"));
  clear(root, h("div", { class: "login-wrap" }, form));
}

async function logout(reason = "manual") {
  const who = state.user && state.user.username;
  ux.stopIdle();
  try { await api("/api/auth/logout", { method: "POST" }); } catch {}
  ux.announceLogout();                                   // other NEXUS tabs of this browser follow
  state.user = null; state.csrf = null;
  showLogin(reason === "idle" ? "Logout otomatis karena tidak ada aktivitas." : "Anda telah keluar.");
  ux.showGoodbye(who, reason);
}

// logout happened in another tab of this browser: just show the login form here (the music plays in that tab)
function remoteLogout() {
  if (!state.user) return;
  state.user = null; state.csrf = null;
  showLogin("Anda telah keluar (di tab lain).");
}

const onWallScreen = () => /^#\/(noc|wall)\b/.test(location.hash);

function enter() {
  if (state.user.must_change_password) return forcePasswordChange();
  buildShell();
  live.start();
  if (bellUnsub) bellUnsub();
  bellUnsub = live.subscribe("notification.", m => {
    refreshBell();
    const n = m.payload || {};
    if (m.topic === "notification.new" && n.severity === "critical" && !location.hash.startsWith("#/notifications"))
      toast(`${n.title}: ${n.message}`, "bad", 8000);
  });
  clearInterval(bellTimer);
  bellTimer = setInterval(refreshBell, 60000);     // also catches changes made while the socket was reconnecting
  refreshBell();
  ux.startIdle({ timeout: () => logout("idle"), exempt: onWallScreen, remoteLogout });
  route();
  // after login and the name step, the update check runs in the background (see update_ux.js)
  if (justLoggedIn) { justLoggedIn = false; ux.showWelcome(state.user.username, (_name, host) => startUpdateCheck(host)); }
}

function buildShell() {
  connEl = h("span", { class: "conn" }, "…");
  bellEl = h("a", { class: "btn small bell", href: "#/notifications", title: "Notifikasi", "aria-label": "Notifikasi" },
    "🔔", h("span", { class: "count", hidden: true }));
  navEl = h("nav", { class: "nav", "aria-label": "Navigasi" });
  mainEl = h("main", { class: "main", id: "main" });
  if (tickerEl) tickerEl.stop();
  tickerEl = newsTicker(live.subscribe);
  const toggle = () => shell.classList.toggle("nav-open");
  shell = h("div", { class: "shell" },
    h("header", { class: "topbar" },
      h("button", { class: "ghost menu-btn", onclick: toggle, "aria-label": "Menu" }, "☰"),
      brand(), h("span", { class: "spacer" }), ux.topbarWidget(), ux.musicButton("welcome", "top-music"), connEl, bellEl,
      h("span", { class: "user-chip hide-sm" }, `${state.user.username} · ${state.user.role}`),
      h("button", { class: "small", onclick: () => logout() }, "Keluar")),
    tickerEl, navEl, h("div", { class: "nav-backdrop", onclick: toggle }), mainEl);
  clear(root, shell);
  for (const p of PAGES) {
    if (p.sep) { navEl.append(h("div", { class: "sep" })); continue; }
    if (p.perm && !can(p.perm)) continue;
    navEl.append(h("a", { href: `#/${p.path}`, dataset: { path: p.path } }, h("span", { "aria-hidden": "true" }, p.icon), p.title,
      p.pending ? h("span", { class: "tag" }, p.pending) : null));
  }
}

async function route() {
  if (!state.user || !shell) return;
  const path = (location.hash.replace(/^#\/?/, "").split("?")[0]) || "overview";
  const page = PAGES.find(p => p.path === path && (!p.perm || can(p.perm))) || PAGES[0];
  for (const a of navEl.querySelectorAll("a")) a.classList.toggle("active", a.dataset.path === page.path);
  shell.classList.remove("nav-open");
  shell.classList.toggle("noc-mode", !!page.fullscreen);      // NOC/TV: board fills the screen, no menu/top bar
  if (cleanup) { try { cleanup(); } catch {} cleanup = null; }
  const token = ++renderToken;
  clear(mainEl, h("div", { class: "page-head" }, h("h1", {}, page.title), h("span", { class: "spinner" })));
  document.title = `${page.title} · NEXUS`;
  try {
    const mod = await page.load();
    if (token !== renderToken) return;
    const container = h("div");
    clear(mainEl, container);
    cleanup = (await mod.render(container, { page, subscribe: live.subscribe })) || null;
    if (token !== renderToken && cleanup) { cleanup(); cleanup = null; }
  } catch (e) {
    if (e.status === 401) return;
    clear(mainEl, h("div", { class: "page-head" }, h("h1", {}, page.title)), h("div", { class: "notice bad" }, e.message || String(e)));
  }
}

window.addEventListener("hashchange", route);
boot();
