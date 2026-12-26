// Device information panel: opens only after a click / tap / key press. Desktop: floating card beside the icon;
// phone / tablet portrait: bottom sheet. Values come from the monitoring API; missing ones say "Not Available".
import { h, clear, api, dt, ago, duration, ms, num, badge } from "../core.js";
import { deviceIcon } from "./scene.js";
import { AGE_LABEL, STATE_LABEL } from "./model.js";

const NA = "Not Available";
const val = v => v === null || v === undefined || v === "" ? h("span", { class: "tp-na" }, NA) : v;

export function createPanel(root, { topInset, onClose }) {
  let el = null, key = null, opener = null, token = 0, body = null, badgeBox = null, extra = null, anchor = null;

  function close(refocus = true) {
    if (!el) return;
    el.remove(); el = null; key = null; token++;
    document.removeEventListener("pointerdown", outside, true); document.removeEventListener("keydown", esc);
    if (refocus && opener && opener.isConnected) opener.focus({ preventScroll: true });
    onClose();
  }
  const outside = e => { if (el && !el.contains(e.target) && !e.target.closest?.("[data-id],[data-hub]")) close(false); };
  const esc = e => { if (e.key === "Escape") close(); };

  function position() {
    if (!el) return;
    const sheet = window.innerWidth <= 700;
    el.classList.toggle("sheet", sheet);
    el.style.left = el.style.top = el.style.maxHeight = "";
    if (sheet || !anchor || !anchor.isConnected) return;
    const r = root.getBoundingClientRect(), n = anchor.getBoundingClientRect(), top = topInset() + 8;
    el.style.maxHeight = `${Math.max(160, window.innerHeight - top - 12)}px`;
    const w = el.offsetWidth, ph = el.offsetHeight;
    let x = n.right + 14;
    if (x + w > Math.min(r.right, window.innerWidth) - 8) x = n.left - w - 14;
    x = Math.max(Math.max(r.left, 0) + 8, Math.min(x, window.innerWidth - w - 8));
    const y = Math.max(top, Math.min(n.top - 20, window.innerHeight - ph - 12));
    el.style.left = `${x - r.left}px`; el.style.top = `${y - r.top}px`;
  }

  function open(k, icon, title, node) {
    const same = key === k;
    if (el && !same) { el.remove(); el = null; }
    opener = anchor = node; key = k;
    if (!el) {
      badgeBox = h("span"); body = h("dl", { class: "tp-kv" }); extra = h("div", { class: "tp-foot" });
      el = h("section", { class: "tp-panel", role: "dialog", "aria-label": `Informasi ${title}` },
        h("header", {}, icon, h("strong", {}, title), badgeBox, h("button", { class: "ghost tp-x", "aria-label": "Tutup", onclick: () => close() }, "✕")), body, extra);
      root.append(el);
      document.addEventListener("pointerdown", outside, true); document.addEventListener("keydown", esc);
      el.querySelector(".tp-x").focus({ preventScroll: true });
    }
    return !same;
  }
  const rows = list => clear(body, list.filter(Boolean).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, val(v))]));
  const status = st => clear(badgeBox, badge(st, STATE_LABEL[st]));

  let up = null, detail = null;
  function drawDevice(it, ctx) {
    const d = { ...it.d, ...(detail && detail.id === it.id ? { category_reason: detail.category_reason, camera_names: detail.camera_names } : {}) };
    status(it.state);
    const stateNote = ctx.stale ? "data scan belum ada / sudah lama" : !d.is_monitored ? "tidak dipantau" : null;
    rows([["IP Address", d.ip && h("code", {}, d.ip)], ["MAC Address", d.mac && h("code", {}, d.mac + (d.mac_random ? " (acak)" : ""))],
      ["Hostname", d.hostname], d.custom_name ? ["Nama", d.custom_name] : null,
      ["Device Type", d.category && d.category !== "Unknown Device" ? h("span", { title: d.category_reason || "" }, d.category) : "Unknown"],
      ["Operating System", d.os_guess && h("span", {}, d.os_guess, h("span", { class: "tp-hint" }, " perkiraan dari TTL"))],
      ["Manufacturer", d.vendor],
      ["First Seen", d.first_seen && `${dt(d.first_seen)} (${ago(d.first_seen)})`], ["Usia", AGE_LABEL[it.age]],
      ["Last Seen", d.last_seen && `${dt(d.last_seen)} (${ago(d.last_seen)})`],
      ["Uptime", it.state === "online" && d.online_since ? `online tanpa putus ${duration(ctx.now - d.online_since)}` : null],
      ["Ketersediaan 24 jam", up === "wait" ? "memuat…" : up && up.uptime !== null && up.uptime !== undefined ? `${num(up.uptime, 1)}% · ${up.incidents} kali offline` : null],
      ["Connection Status", h("span", {}, STATE_LABEL[it.state], stateNote ? h("span", { class: "tp-hint" }, ` ${stateNote}`) : null)],
      ["Network Interface", d.interface && h("span", {}, h("code", {}, d.interface), h("span", { class: "tp-hint" }, " pada server NEXUS"))],
      ["Gateway", ctx.gateway && h("code", {}, ctx.gateway)], ["Latensi", d.last_response_ms === null ? null : ms(d.last_response_ms)],
      d.ipv6 ? ["IPv6", h("code", {}, d.ipv6)] : null,
      d.open_ports && d.open_ports.length ? ["Port terbuka", d.open_ports.join(", ")] : null,
      d.camera_names ? ["Kamera", d.camera_names] : null, ["Traffic", "Not Available (server ini bukan gateway)"]]);
  }

  return { close, position, get key() { return key; }, contains: t => !!el && el.contains(t),
    device(it, ctx, node) {
      const first = open(it.id, deviceIcon(it.kind), it.d.display_name || it.d.ip || "Perangkat", node || anchor);
      if (first) {
        up = "wait"; detail = null; const t = ++token;
        clear(extra, h("a", { href: `#/devices?id=${it.id}` }, "Buka di Device Management →"));
        const redraw = () => { if (t === token && el) { drawDevice(ctx.current(it.id) || it, ctx.fresh()); position(); } };
        api(`/api/devices/${it.id}`).then(r => { if (t === token) { detail = r; redraw(); } }).catch(() => {});
        api(`/api/uptime/devices/${it.id}`, { query: { range: "24h" } }).then(r => { if (t === token) { up = r.item; redraw(); } })
          .catch(() => { if (t === token) { up = null; redraw(); } });
      }
      drawDevice(it, ctx); position();
    },
    internet(net, node) {
      if (open("internet", deviceIcon("unknown"), "Internet", node || anchor)) clear(extra);
      const map = { connected: ["CONNECTED", "CONNECTED"], disconnected: ["DISCONNECTED", "DISCONNECTED"], unknown: ["unknown", "UNKNOWN"], na: ["NOT AVAILABLE", "NOT AVAILABLE"] }[net.state];
      clear(badgeBox, badge(...map));
      rows(net.targets.length ? net.targets.flatMap(([ip, v]) => [["Target ping", h("code", {}, ip)], ["Status", v.state],
        ["RTT rata-rata", v.avg_rtt_ms === null ? null : ms(v.avg_rtt_ms)], ["Packet loss", v.loss_percent === null ? null : `${num(v.loss_percent)}%`]])
        : [["Status", net.state === "na" ? "Tidak diukur: network.ping_targets kosong" : "Data belum tersedia"]]);
      position();
    },
    router(R, node) {                      // gateway known by ping only (no inventory entry)
      if (open("router", deviceIcon("router"), "Router", node || anchor)) clear(extra);
      status(R.state);
      rows([["IP Address", R.ip && h("code", {}, R.ip)], ["RTT rata-rata", R.ping && R.ping.avg_rtt_ms !== null ? ms(R.ping.avg_rtt_ms) : null],
        ["Packet loss", R.ping && R.ping.loss_percent !== null ? `${num(R.ping.loss_percent)}%` : null]]);
      position();
    } };
}
