// NEXUS dashboard core: safe DOM building, API client, formatting, UI primitives.
// All dynamic text is inserted with textContent / attributes — never innerHTML — so data from the
// network (hostnames, SSIDs, camera names, audit details) cannot inject markup.

export const state = { user: null, csrf: null, onUnauthorized: null };

// ------------------------------------------------------------------ DOM
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked" || k === "disabled" || k === "selected") el[k] = Boolean(v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, children);
  return el;
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}
export function clear(el, ...children) { el.replaceChildren(); append(el, children); return el; }
const SVGNS = "http://www.w3.org/2000/svg";
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  append(el, children);
  return el;
}

// ------------------------------------------------------------------ API
export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export async function api(path, { method = "GET", body, query, raw = false } = {}) {
  const url = new URL(path, location.origin);
  for (const [k, v] of Object.entries(query || {})) if (v !== null && v !== undefined && v !== "") url.searchParams.set(k, v);
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
  let res;
  try {
    res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
                             credentials: "same-origin", cache: "no-store" });
  } catch (e) {
    throw new ApiError(0, "Server tidak dapat dihubungi (" + (navigator.onLine ? "jaringan/VPN" : "perangkat offline") + ")");
  }
  if (res.status === 401 && !path.startsWith("/api/auth/login")) {
    state.onUnauthorized && state.onUnauthorized();
    throw new ApiError(401, "Sesi berakhir, silakan login kembali");
  }
  if (raw) return res;
  let data = null;
  const text = await res.text();
  if (text) { try { data = JSON.parse(text); } catch { data = text; } }
  if (!res.ok) { const err = new ApiError(res.status, errorText(res.status, data)); err.detail = data && data.detail; throw err; }
  return data;
}
function errorText(status, data) {
  const d = data && data.detail;
  if (Array.isArray(d)) return d.map(x => `${(x.loc || []).slice(1).join(".")}: ${x.msg}`).join("; ");
  if (typeof d === "string") return d;
  if (d && typeof d.message === "string") return d.message;
  return { 403: "Tidak memiliki izin", 404: "Tidak ditemukan", 429: "Terlalu banyak permintaan, coba lagi nanti" }[status] || `HTTP ${status}`;
}
export const can = perm => !!state.user && (state.user.permissions.includes("*") || state.user.permissions.includes(perm));

// ------------------------------------------------------------------ formatting
const nf = new Intl.NumberFormat("id-ID", { maximumFractionDigits: 1 });
export const num = (v, digits = 1) => v === null || v === undefined || Number.isNaN(v) ? "—"
  : new Intl.NumberFormat("id-ID", { maximumFractionDigits: digits }).format(v);
export function bytes(v) {
  if (v === null || v === undefined) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let n = Number(v);
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${nf.format(n)} ${u[i]}`;
}
export function bps(v) {
  if (v === null || v === undefined) return "—";
  const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]; let i = 0; let n = Number(v);
  while (Math.abs(n) >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${nf.format(n)} ${u[i]}`;
}
export function dt(ts, opts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString("id-ID", opts || { dateStyle: "short", timeStyle: "medium" });
}
export const timeOnly = ts => ts ? new Date(ts * 1000).toLocaleTimeString("id-ID", { hour12: false }) : "—";
export function ago(ts) {
  if (!ts) return "—";
  const d = Date.now() / 1000 - ts;
  if (d < 0) return "baru saja";
  if (d < 60) return `${Math.round(d)} dtk lalu`;
  if (d < 3600) return `${Math.round(d / 60)} mnt lalu`;
  if (d < 86400) return `${Math.round(d / 3600)} jam lalu`;
  return `${Math.round(d / 86400)} hari lalu`;
}
export function duration(sec) {
  if (sec === null || sec === undefined) return "—";
  sec = Math.round(sec);
  const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  return d ? `${d}h ${hh}j` : hh ? `${hh}j ${m}m` : `${m}m ${sec % 60}d`;
}
export const ms = v => v === null || v === undefined ? "—" : `${num(v, v < 10 ? 2 : 1)} ms`;

const STATUS_TEXT = { online: "online", offline: "offline", unknown: "tidak diketahui", degraded: "degraded",
  CONNECTED: "CONNECTED", DISCONNECTED: "DISCONNECTED", DEGRADED: "DEGRADED", "NOT CONFIGURED": "NOT CONFIGURED", ERROR: "ERROR",
  PASS: "PASS", FAIL: "FAIL", WARNING: "WARNING", AVAILABLE: "AVAILABLE", "NOT AVAILABLE": "NOT AVAILABLE", up: "up", down: "down" };
export function badge(status, text) {
  const key = String(status ?? "unknown").toLowerCase().replace(/\s+/g, "-");
  return h("span", { class: `badge s-${key}` }, text ?? STATUS_TEXT[status] ?? String(status ?? "—"));
}
export function yesno(v) { return v === null || v === undefined ? h("span", { class: "faint" }, "—") : v ? "ya" : "tidak"; }

// ------------------------------------------------------------------ UI primitives
export function toast(message, kind = "info", ms_ = 4500) {
  const el = h("div", { class: `toast ${kind}` }, message);
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), ms_);
}
export function modal(title, content, { wide = false, onClose } = {}) {
  const close = () => { back.remove(); document.removeEventListener("keydown", esc); onClose && onClose(); };
  const esc = e => { if (e.key === "Escape") close(); };
  const back = h("div", { class: "modal-back", onclick: e => { if (e.target === back) close(); } },
    h("div", { class: "modal" + (wide ? " wide" : ""), role: "dialog", "aria-modal": "true", "aria-label": title },
      h("header", {}, h("h2", {}, title), h("button", { class: "ghost", onclick: close, "aria-label": "Tutup" }, "✕")),
      h("div", { class: "content" }, content)));
  document.addEventListener("keydown", esc);
  document.body.append(back);
  return { close, el: back };
}
export function confirmDialog(message, { danger = true, okText = "Ya, lanjutkan" } = {}) {
  return new Promise(resolve => {
    let done = false;
    const finish = v => { if (!done) { done = true; resolve(v); m.close(); } };
    const m = modal("Konfirmasi", [h("p", {}, message),
      h("div", { class: "form" }, h("div", { class: "row" },
        h("button", { onclick: () => finish(false) }, "Batal"),
        h("button", { class: danger ? "danger" : "primary", onclick: () => finish(true) }, okText)))],
      { onClose: () => { if (!done) { done = true; resolve(false); } } });
  });
}
/** Run an async action from a button: disables it, shows errors as toasts. */
export async function busy(btn, fn) {
  const old = btn ? btn.textContent : null;
  if (btn) { btn.disabled = true; btn.textContent = "…"; }
  try { return await fn(); }
  catch (e) { if (e.status !== 401) toast(e.message || String(e), "bad"); return undefined; }
  finally { if (btn) { btn.disabled = false; btn.textContent = old; } }
}
export function panel(title, ...children) { return h("section", { class: "panel" }, title ? h("h2", {}, title) : null, ...children); }
export function stat(label, value, sub, barPct) {
  const bar = barPct === undefined || barPct === null ? null
    : h("div", { class: "bar" + (barPct >= 90 ? " bad" : barPct >= 75 ? " warn" : "") }, h("span", { style: null }));
  if (bar) bar.firstChild.style.width = `${Math.max(0, Math.min(100, barPct))}%`;
  return h("div", { class: "panel stat" }, h("span", { class: "label" }, label), h("span", { class: "value" }, value),
    sub ? h("span", { class: "sub" }, sub) : null, bar);
}
export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(Boolean).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "—")]));
}
export function notice(text, kind = "") { return h("div", { class: `notice ${kind}` }, text); }

/** Table with optional client-side sort. columns: [{key, label, render?(row), sort?: bool|fn, class?}] */
export function table(columns, rows, { onRow, empty = "Tidak ada data", sortState } = {}) {
  const st = sortState || { key: null, dir: 1 };
  const body = h("tbody");
  const draw = () => {
    let data = rows.slice();
    const col = columns.find(c => c.key === st.key);
    if (col) {
      const get = typeof col.sort === "function" ? col.sort : r => r[col.key];
      data.sort((a, b) => cmp(get(a), get(b)) * st.dir);
    }
    clear(body, data.length ? data.map(r => h("tr", { class: onRow ? "clickable" : null, onclick: onRow ? () => onRow(r) : null },
      columns.map(c => h("td", { class: c.class || null }, c.render ? c.render(r) : (r[c.key] ?? "—")))))
      : h("tr", {}, h("td", { colspan: columns.length, class: "empty" }, empty)));
  };
  const head = h("tr", {}, columns.map(c => h("th", {
    class: c.sort ? "sortable" : null, scope: "col",
    onclick: c.sort ? () => { st.dir = st.key === c.key ? -st.dir : 1; st.key = c.key; draw(); } : null }, c.label)));
  draw();
  return h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, head), body));
}
function cmp(a, b) {
  if (a === b) return 0; if (a === null || a === undefined) return 1; if (b === null || b === undefined) return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), "id", { numeric: true });
}
export function ipKey(ip) { return (ip || "").split(".").map(x => x.padStart(3, "0")).join("."); }

// ------------------------------------------------------------------ export
export function downloadCsv(filename, columns, rows) {
  const esc = v => {
    let t = v === null || v === undefined ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;          // neutralise spreadsheet formula injection
    return /[",\n;]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
  };
  const lines = [columns.map(c => esc(c.label)).join(",")]
    .concat(rows.map(r => columns.map(c => esc(c.value ? c.value(r) : r[c.key])).join(",")));
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
  const a = h("a", { href: URL.createObjectURL(blob), download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/** Debounce for live refreshes triggered by bursts of events. */
export function debounce(fn, wait = 800) {
  let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), wait); };
}

export function pageHead(title, ...actions) {
  return h("div", { class: "page-head" }, h("h1", {}, title), h("div", { class: "actions" }, actions));
}

/** Human-readable one-liner for a live event (Indonesian). Unknown topics fall back to the raw topic. */
export function describeEvent(topic, p = {}) {
  const who = p.name || p.display_name || p.hostname || p.ip || p.interface || p.method || "";
  const map = {
    "device.new": `Perangkat baru terdeteksi: ${who}`, "device.online": `Perangkat online: ${who}`,
    "device.offline": `Perangkat offline: ${who}`, "device.ip_changed": `IP perangkat berubah: ${p.mac || who} ${p.old || "?"} → ${p.new || "?"}`,
    "device.updated": `Perangkat diubah: ${who}`, "device.known": `Perangkat otomatis dikenal (online tanpa putus): ${who}`, "device.deleted": `Perangkat dihapus: ${who}`,
    "camera.online": `Kamera online: ${who}`, "camera.offline": `Kamera offline: ${who}`,
    "camera.degraded": `Kamera degraded: ${who}`, "camera.auth_failed": `Login kamera gagal: ${who}`,
    "camera.check_complete": "Pemeriksaan kamera selesai",
    "network.scan_complete": `Scan jaringan selesai (${p.observed ?? "?"} perangkat terlihat)`,
    "network.gateway_down": `Gateway tidak merespons: ${p.ip || ""}`, "network.gateway_up": `Gateway kembali merespons: ${p.ip || ""}`,
    "network.target_down": `Target ping down: ${p.ip || ""}`, "network.target_up": `Target ping up: ${p.ip || ""}`,
    "wifi.connected": `Wi-Fi tersambung: ${p.ssid || who}`, "wifi.disconnected": `Wi-Fi terputus: ${who}`,
    "wifi.roamed": `Wi-Fi pindah access point (${p.interface || ""})`,
    "wifi.signal_weak": `Sinyal Wi-Fi lemah: ${p.signal_dbm ?? "?"} dBm`, "wifi.signal_ok": `Sinyal Wi-Fi normal kembali: ${p.signal_dbm ?? "?"} dBm`,
    "remote.connected": `Remote ${p.method}: CONNECTED`, "remote.degraded": `Remote ${p.method}: DEGRADED`,
    "remote.disconnected": `Remote ${p.method}: ${p.status || "DISCONNECTED"}`, "remote.not_configured": `Remote ${p.method}: NOT CONFIGURED`,
    "remote.device_new": `Perangkat remote baru (${p.method}): ${p.name || p.node_id || ""}`,
    "remote.active_changed": `Jalur remote aktif: ${p.from || "—"} → ${p.to || "—"}`,
    "security.login_failed": `Login gagal: ${p.username || "?"} dari ${p.ip || "?"}`,
    "security.account_locked": `Akun dikunci: ${p.username || "?"}`,
    "security.new_login_location": `Login dari lokasi baru: ${p.username || "?"} (${p.ip || "?"})`,
    "security.recovery_code_used": `Login dengan kode cadangan 2FA: ${p.username || "?"} (${p.ip || "?"})`,
    "serversec.event": `Keamanan server: ${p.title || "?"}${p.ip ? ` (${p.ip})` : ""}`,
    "system.started": "NEXUS dimulai", "system.maintenance": "Pemeliharaan database selesai",
    "recovery.module_failed": `Modul gagal: ${p.target || "?"} — pemulihan otomatis berjalan`,
    "recovery.module_restarted": `Modul pulih: ${p.target || "?"}`, "recovery.gave_up": `Pemulihan dihentikan: ${p.target || "?"}`,
    "recovery.job_failing": `Tugas gagal berulang: ${p.target || "?"}`, "recovery.job_recovered": `Tugas pulih: ${p.target || "?"}`,
    "recovery.api_unreachable": "API NEXUS tidak merespons", "recovery.api_recovered": "API NEXUS merespons kembali",
    "recovery.loop_lag": `Server lambat (tertunda ${p.lag_s ?? "?"} dtk)`,
    "recovery.database_error": "Database bermasalah", "recovery.database_recovered": "Database pulih",
    "recovery.sync": `Koneksi kembali — sinkronisasi: ${(p.jobs || []).join(", ") || "-"}`,
  };
  return map[topic] || topic;
}
export const QUIET_TOPICS = new Set(["system.health", "traffic.realtime", "wifi.sample", "ws.hello", "notification.new",
  "notification.repeat", "notification.read", "news.updated", "weather.updated", "serversec.updated"]);
