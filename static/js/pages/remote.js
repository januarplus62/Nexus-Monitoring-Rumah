import { h, clear, api, can, busy, ms, dt, ago, badge, panel, pageHead, modal, toast, notice, kv, table, yesno, debounce } from "../core.js";
import { manageZeroTier, manageWireGuard, manageCloudflare, costCenter } from "./remote_manage.js";

const MANAGERS = { zerotier: manageZeroTier, wireguard: manageWireGuard, cloudflare: manageCloudflare };

export async function render(root, { subscribe }) {
  const manage = can("remote.manage"), check = can("network.scan");
  const checkAll = check ? h("button", { class: "primary", onclick: () => busy(checkAll, async () => {
    await api("/api/remote/check", { method: "POST" }); toast("Pemeriksaan selesai", "ok"); load();
  }) }, "Periksa semua sekarang") : null;
  const topBox = h("div", { class: "grid cards" }), tsBox = h("div"), methodsBox = h("div", { class: "grid cols-2" });
  const devBox = h("div"), histBox = h("div"), costBox = h("div");
  clear(root, pageHead("Remote Access Center", checkAll), topBox,
    panel("Tailscale", tsBox), h("h2", { style: null }, "Semua metode"), methodsBox,
    manage ? panel("Perangkat remote & otorisasi", devBox) : null, panel("Riwayat koneksi", histBox),
    manage ? panel("Remote Access Cost Center", costBox) : null,
    h("p", { class: "faint small" }, "Status berasal dari uji komunikasi nyata. Login NEXUS tetap wajib di setiap jalur — akses VPN tidak memberi hak administrator."));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  async function load() {
    try {
      const [list, active, ifs, camSum] = await Promise.all([api("/api/remote"), api("/api/remote/active"),
        api("/api/network/interfaces"), api("/api/cameras/summary")]);
      const ts = list.find(c => c.method === "tailscale");
      const live = ts?.live || null, d = live?.details || {};
      const lan = ifs.filter(i => i.is_up && i.ipv4 && ["ethernet", "wifi", "wireless"].includes(i.kind)).map(i => `${i.ipv4} (${i.name})`);
      const apiTest = (live?.tests || []).find(t => t.name === "nexus_proxy" || t.name === "nexus_api");
      const seen = (live?.tests || []).find(t => t.name === "remote_request_seen");
      clear(topBox,
        statCard("Jalur aktif", active.method ? active.title : "—", active.method ? badge(active.status) : (active.reason || "")),
        statCard("Ubuntu ↔ tailnet", ts ? badge(ts.status) : "—", ts?.last_success ? `sukses terakhir ${ago(ts.last_success)}` : "belum pernah sukses"),
        statCard("Latensi", ms(ts?.latency_ms), d.mode ? `mode ${d.mode}` : ""),
        statCard("Remote API", apiTest ? badge(apiTest.status) : "—", seen && seen.status === "PASS" ? `akses nyata: ${seen.actual}` : "belum ada akses remote tercatat"),
        statCard("Remote CCTV", `${camSum.by_status?.online || 0}/${camSum.total}`, "kamera online · remote memakai substream"),
        statCard("Internet server", active.internet ? badge(active.internet.status) : "—", active.internet?.actual || ""));
      drawTailscale(ts, d, lan, active);
      clear(methodsBox, list.map(methodCard));
      if (manage) { loadDevices(); costCenter(costBox).catch(e => clear(costBox, notice(e.message, "bad"))); }
      loadHistory();
    } catch (e) { if (e.status !== 401) clear(topBox, notice(e.message, "bad")); }
  }
  function statCard(label, value, sub) {
    return h("div", { class: "panel stat" }, h("span", { class: "label" }, label), h("span", { class: "value" }, value), sub ? h("span", { class: "sub" }, sub) : null);
  }
  function drawTailscale(ts, d, lan, active) {
    if (!ts) { clear(tsBox, notice("Adapter Tailscale tidak ditemukan", "bad")); return; }
    const live = ts.live;
    if (!live) { clear(tsBox, notice("Belum ada hasil pemeriksaan sejak NEXUS dimulai. Tekan \"Periksa semua sekarang\".", "warn"),
      kv([["Status tersimpan", badge(ts.status)], ["Dicek", dt(ts.last_check)], ["Error", ts.last_error || "—"]])); return; }
    const peers = d.peers || [];
    const android = peers.filter(p => (p.os || "").toLowerCase() === "android");
    clear(tsBox,
      h("div", { class: "grid cols-2" },
        kv([["Status", badge(live.state)], ["Tailnet", d.tailnet || (manage ? "—" : "(hanya admin)")], ["Hostname", d.dns_name || d.hostname || "—"],
          ["IP Tailscale", (live.addresses || []).join(", ") || "—"], ["IP LAN", lan.join(", ") || "—"],
          ["URL akses", active.method === "tailscale" && active.urls?.length ? h("span", {}, active.urls.map(u => h("div", {}, h("a", { href: u }, u)))) : "—"],
          ["Mode", d.mode || "—"], ["Control server", d.control_type || "—"]]),
        kv([["Peer online", d.peers_online ?? "—"], ["Android terhubung", manage ? (android.filter(p => p.online).map(p => p.hostname).join(", ") || "tidak ada") : "(hanya admin)"],
          ["Subnet routing", (d.advertised_routes || []).length ? `diiklankan: ${d.advertised_routes.join(", ")} · aktif: ${(d.primary_routes || []).join(", ") || "belum disetujui"}` : "tidak diaktifkan"],
          ["Kunci node kedaluwarsa", d.key_expiry ? dt(Date.parse(d.key_expiry) / 1000) : "tidak (node bertag)"],
          ["Sukses terakhir", ts.last_success ? `${dt(ts.last_success)} (${ago(ts.last_success)})` : "—"],
          ["Dicek", `${dt(live.checked_at)} · ${d.check_ms ?? "—"} ms`], ["Catatan", d.note || "—"]])),
      testsList(live.tests),
      manage && peers.length ? h("div", {}, h("h3", {}, "Perangkat di tailnet"), table([
        { key: "hostname", label: "Nama", sort: true }, { key: "os", label: "OS", sort: true },
        { key: "ips", label: "IP", render: p => (p.ips || []).join(", ") || h("span", { class: "faint" }, "tidak terlihat (ACL)") },
        { key: "online", label: "Status", render: p => badge(p.online ? "online" : "offline") },
        { key: "direct", label: "Jalur", render: p => p.direct ? "langsung" : p.relay ? `relay ${p.relay}` : "—" },
        { key: "last_handshake", label: "Handshake terakhir", render: p => p.last_handshake ? dt(Date.parse(p.last_handshake) / 1000) : "—", class: "hide-sm" },
      ], peers)) : null);
  }
  function testsList(tests = []) {
    return h("ul", { class: "tests" }, tests.map(t => h("li", {}, badge(t.status), h("div", {},
      h("div", {}, h("strong", {}, t.name), " — ", t.description || ""), h("div", { class: "muted wrap" }, t.actual || ""),
      t.error ? h("div", { class: "faint small wrap" }, t.error) : null,
      t.recommendation && t.status !== "PASS" ? h("div", { class: "rec wrap" }, "→ ", t.recommendation) : null))));
  }
  function methodCard(c) {
    const recheck = check ? h("button", { class: "small", onclick: () => busy(recheck, async () => { await api(`/api/remote/${c.method}/check`, { method: "POST" }); load(); }) }, "Periksa") : null;
    const guideBtn = h("button", { class: "small", onclick: () => showGuide(c.method) }, "Panduan");
    const manageBtn = manage && MANAGERS[c.method] ? h("button", { class: "small primary", onclick: () => busy(manageBtn, () => MANAGERS[c.method](load)) }, "Kelola") : null;
    const toggle = manage ? h("button", { class: "small", onclick: () => busy(toggle, async () => {
      await api(`/api/remote/${c.method}`, { method: "PATCH", body: { enabled: !c.enabled } }); load();
    }) }, c.enabled ? "Nonaktifkan" : "Aktifkan") : null;
    const prio = manage ? h("input", { type: "number", min: 1, max: 99, value: c.priority, class: "small", style: null, "aria-label": "Prioritas",
      onchange: e => busy(null, async () => { await api(`/api/remote/${c.method}`, { method: "PATCH", body: { priority: Number(e.target.value) } }); load(); }) }) : null;
    if (prio) prio.style.width = "64px";
    return h("section", { class: "panel" },
      h("h2", {}, c.title, badge(c.status), c.enabled ? h("span", { class: "badge plain" }, "aktif") : h("span", { class: "badge plain faint" }, "nonaktif"),
        h("span", { class: "actions" }, manageBtn, recheck, guideBtn, toggle)),
      kv([["Cakupan", c.full_network ? "jaringan penuh (VPN)" : "dashboard/API saja"], ["Prioritas", prio || String(c.priority)],
        ["Latensi", ms(c.latency_ms)], ["Dicek", c.last_check ? `${dt(c.last_check)} (${ago(c.last_check)})` : "—"],
        ["Sukses terakhir", dt(c.last_success)], ["Error", c.last_error || "—"]]),
      c.live && c.method !== "tailscale" ? h("details", {}, h("summary", { class: "small muted" }, "Hasil uji"), testsList(c.live.tests)) : null);
  }
  async function showGuide(method) {
    const g = await api(`/api/remote/${method}/guide`);
    modal(`Panduan — ${g.title}`, [h("ol", {}, g.steps.map(s => h("li", { class: "wrap" }, s))),
      g.official_docs ? h("p", { class: "small" }, "Dokumentasi resmi: ", h("a", { href: g.official_docs, target: "_blank", rel: "noopener noreferrer" }, g.official_docs)) : null,
      h("p", { class: "faint small" }, "NEXUS tidak menginstal, login, atau mengubah konfigurasi VPN secara otomatis.")]);
  }
  async function loadDevices() {
    const list = await api("/api/remote/devices");
    clear(devBox, table([
      { key: "name", label: "Nama", sort: true }, { key: "os", label: "OS", sort: true }, { key: "method", label: "Metode" },
      { key: "ip", label: "IP", render: d => d.ip || "—" }, { key: "is_online", label: "Status", render: d => badge(d.is_online ? "online" : "offline") },
      { key: "authorized", label: "Otorisasi VPN", render: d => d.authorized === null ? "—" : d.authorized ? "ya" : badge("warn", "belum"), class: "hide-sm" },
      { key: "last_seen", label: "Terakhir terlihat", render: d => ago(d.last_seen) },
      { key: "is_known", label: "Disetujui", render: d => {
        const b = h("button", { class: "small" + (d.is_known ? "" : " primary"), onclick: ev => { ev.stopPropagation(); busy(b, async () => {
          await api(`/api/remote/devices/${d.id}`, { method: "PATCH", body: { is_known: !d.is_known } }); loadDevices(); }); } },
          d.is_known ? "Cabut tanda" : "Tandai dikenal");
        return h("span", {}, d.is_known ? badge("ok", "dikenal") : badge("warn", "belum dikenal"), " ", b);
      } },
    ], list, { empty: "Belum ada perangkat remote" }),
      h("p", { class: "faint small" }, "Penandaan ini adalah catatan administrator NEXUS. Otorisasi jaringan sebenarnya diatur di admin console tailnet (ACL)."));
  }
  async function loadHistory() {
    const ev = await api("/api/remote/events", { query: { limit: 100 } });
    const label = { status_changed: "status berubah", device_new: "perangkat baru", active_changed: "jalur aktif berubah" };
    clear(histBox, table([
      { key: "ts", label: "Waktu", render: e => h("span", { class: "nowrap" }, dt(e.ts)) },
      { key: "method", label: "Metode" }, { key: "event", label: "Kejadian", render: e => label[e.event] || e.event },
      { key: "status", label: "Status", render: e => e.status ? badge(e.status) : "—" },
      { key: "detail", label: "Detail", render: e => h("span", { class: "small wrap" }, fmtDetail(e.detail)) },
    ], ev, { empty: "Belum ada riwayat" }));
  }
  function fmtDetail(raw) {
    try { const d = JSON.parse(raw || "{}");
      return Object.entries(d).filter(([, v]) => v !== null && v !== undefined).map(([k, v]) => `${k}: ${v}`).join(" · "); }
    catch { return raw || ""; }
  }
  await load();
  const refresh = debounce(load, 1000);
  const unsub = subscribe("remote.", refresh);
  const t = setInterval(load, 60000);
  return () => { unsub(); clearInterval(t); };
}
