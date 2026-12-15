// Remote-access management dialogs (Tahap 10): ZeroTier, WireGuard, Cloudflare Tunnel, Cost Center.
// Secrets are write-only: token inputs are never pre-filled and the API never returns them.
import { h, clear, api, busy, dt, ago, badge, modal, confirmDialog, toast, notice, kv, table, yesno } from "../core.js";

const field = (label, el, hint) => h("label", { class: "field" }, label, el, hint ? h("span", { class: "faint small" }, hint) : null);
const testsList = checks => h("ul", { class: "tests" }, checks.map(t => h("li", {}, badge(t.status), h("div", {},
  h("div", {}, h("strong", {}, t.name), " — ", t.description || ""), h("div", { class: "muted wrap" }, t.actual || ""),
  t.recommendation && t.status !== "PASS" ? h("div", { class: "rec wrap" }, "→ ", t.recommendation) : null))));

function downloadText(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function commandsList(cmds) {
  return h("ol", { class: "small" }, cmds.map(c => h("li", {}, h("div", { class: "muted" }, c.why), h("pre", { class: "wrap" }, c.cmd))));
}

async function saveConfig(method, patch) {
  const conn = await api(`/api/remote/${method}`);
  return api(`/api/remote/${method}`, { method: "PATCH", body: { config: { ...conn.config, ...patch } } });
}

// ===================================================================== ZeroTier
export async function manageZeroTier(refresh) {
  const conn = await api("/api/remote/zerotier");
  const body = h("div");
  const m = modal("Kelola ZeroTier", body, { wide: true });
  const nwid = h("input", { value: conn.config.network_id || "", maxlength: 16, placeholder: "16 karakter hex", pattern: "[0-9a-f]{16}" });
  const edition = h("select", {}, [["legacy", "Legacy Central (token pribadi)"], ["new", "New Central (service account, paket berbayar)"]]
    .map(([v, t]) => h("option", { value: v, selected: (conn.config.central_edition || "legacy") === v }, t)));
  const saveBtn = h("button", { class: "primary", onclick: () => busy(saveBtn, async () => {
    await saveConfig("zerotier", { network_id: nwid.value.trim(), central_edition: edition.value }); toast("Disimpan", "ok"); refresh(); loadMembers();
  }) }, "Simpan");
  const token = h("input", { type: "password", autocomplete: "off", placeholder: "tempel API token (tidak ditampilkan lagi)" });
  const tokBtn = h("button", { onclick: () => busy(tokBtn, async () => {
    const r = await api("/api/remote/zerotier/token", { method: "PUT", body: { token: token.value.trim() } });
    token.value = ""; toast(`Token tersimpan terenkripsi — ${r.detail}`, "ok"); loadMembers();
  }) }, "Simpan token");
  const delTok = h("button", { class: "danger", onclick: () => busy(delTok, async () => {
    if (!await confirmDialog("Hapus API token ZeroTier Central dari NEXUS?")) return;
    await api("/api/remote/zerotier/token", { method: "DELETE" }); toast("Token dihapus", "ok"); loadMembers();
  }) }, "Hapus token");
  const join = h("button", { onclick: () => busy(join, async () => {
    if (!await confirmDialog(`Server ini bergabung ke jaringan ZeroTier ${nwid.value}? Node harus diotorisasi setelahnya.`, { danger: false })) return;
    const r = await api("/api/remote/zerotier/join", { method: "POST", body: {} }); toast(`zerotier-cli: ${r.output}`, "ok"); refresh();
  }) }, "Join jaringan");
  const leave = h("button", { class: "danger", onclick: () => busy(leave, async () => {
    if (!await confirmDialog(`Server ini keluar dari jaringan ZeroTier ${nwid.value}? Akses lewat ZeroTier akan terputus.`)) return;
    const r = await api("/api/remote/zerotier/leave", { method: "POST", body: {} }); toast(`zerotier-cli: ${r.output}`, "ok"); refresh();
  }) }, "Leave");
  const membersBox = h("div");
  clear(body,
    h("div", { class: "grid cols-2" }, field("Network ID", nwid), field("Edisi ZeroTier Central", edition)),
    h("div", { class: "toolbar" }, saveBtn, join, leave),
    h("h3", {}, "API token ZeroTier Central (opsional)"),
    h("p", { class: "faint small" }, "Dipakai untuk daftar anggota dan otorisasi perangkat. Disimpan terenkripsi (AES-256-GCM), tidak pernah ditampilkan atau dicatat di log."),
    h("div", { class: "toolbar" }, token, tokBtn, delTok),
    h("h3", {}, "Anggota jaringan"), membersBox);
  async function loadMembers() {
    try {
      const r = await api("/api/remote/zerotier/members");
      clear(membersBox, kv([["Jaringan", `${r.network.name || r.network.id} · ${r.network.private ? "private" : "PUBLIC"}`],
        ["Anggota", `${r.network.authorized_members ?? "?"} terotorisasi / ${r.network.total_members ?? "?"} total`], ["Pool IP", r.network.ip_ranges.join(", ") || "—"]]),
        table([
          { key: "name", label: "Nama", render: x => x.name || x.description || h("span", { class: "faint" }, "(tanpa nama)") },
          { key: "node_id", label: "Node", render: x => h("code", {}, x.node_id) },
          { key: "ips", label: "IP", render: x => x.ips.join(", ") || "—" },
          { key: "online", label: "Status", render: x => badge(x.online ? "online" : "offline") },
          { key: "last_seen", label: "Terlihat", render: x => ago(x.last_seen), class: "hide-sm" },
          { key: "authorized", label: "Otorisasi", render: x => {
            const b = h("button", { class: "small" + (x.authorized ? " danger" : " primary"), onclick: () => busy(b, async () => {
              if (x.authorized && !await confirmDialog(`Cabut otorisasi ${x.name || x.node_id}? Perangkat langsung terputus dari jaringan.`)) return;
              await api(`/api/remote/zerotier/members/${x.node_id}`, { method: "PATCH", body: { authorized: !x.authorized } });
              toast("Otorisasi diubah", "ok"); loadMembers(); refresh();
            }) }, x.authorized ? "Cabut" : "Otorisasi");
            return h("span", {}, x.authorized ? badge("ok", "ya") : badge("warn", "belum"), " ", b);
          } },
        ], r.members, { empty: "Belum ada anggota" }));
    } catch (e) { clear(membersBox, notice(e.message, e.status === 409 ? "warn" : "bad")); }
  }
  loadMembers();
  return m;
}

// ===================================================================== WireGuard
export async function manageWireGuard(refresh) {
  const body = h("div");
  const m = modal("Kelola WireGuard", body, { wide: true });
  async function draw() {
    const st = await api("/api/remote/wireguard/server");
    const s = st.settings || st.defaults;
    const f = {
      interface: h("input", { value: s.interface, maxlength: 15 }), address: h("input", { value: s.address, maxlength: 43 }),
      listen_port: h("input", { type: "number", value: s.listen_port, min: 1, max: 65535 }),
      endpoint_host: h("input", { value: s.endpoint_host || "", maxlength: 253, placeholder: "IP publik atau nama DNS (DDNS)" }),
      endpoint_port: h("input", { type: "number", value: s.endpoint_port || "", min: 1, max: 65535, placeholder: "sama dengan listen port" }),
      lan_subnets: h("input", { value: (s.lan_subnets || []).join(", "), placeholder: "mis. 192.168.1.0/24" }),
      lan_interface: h("input", { value: s.lan_interface || "", maxlength: 15, placeholder: "mis. enp2s0" }),
      dns: h("input", { value: (s.dns || []).join(", "), placeholder: "opsional" }),
    };
    const lan = h("input", { type: "checkbox", checked: !!s.lan_access });
    const list = v => v.split(",").map(x => x.trim()).filter(Boolean);
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api("/api/remote/wireguard/server", { method: "PUT", body: {
        interface: f.interface.value.trim(), address: f.address.value.trim(), listen_port: Number(f.listen_port.value),
        endpoint_host: f.endpoint_host.value.trim(), endpoint_port: f.endpoint_port.value ? Number(f.endpoint_port.value) : null,
        lan_access: lan.checked, lan_subnets: list(f.lan_subnets.value), lan_interface: f.lan_interface.value.trim(), dns: list(f.dns.value) } });
      toast("Pengaturan server disimpan", "ok"); refresh(); draw();
    }) }, st.configured ? "Simpan pengaturan" : "Buat server WireGuard");
    const exportBtn = h("button", { onclick: () => busy(exportBtn, async () => {
      const r = await api("/api/remote/wireguard/export", { method: "POST" });
      toast(`File konfigurasi ditulis (${r.peers} peer)`, "ok"); draw();
    }) }, "Export konfigurasi server");
    const validateBox = h("div");
    const validate = h("button", { onclick: () => busy(validate, async () => {
      const r = await api("/api/remote/wireguard/validate"); clear(validateBox, testsList(r.checks));
    }) }, "Validasi");
    const rotate = h("button", { class: "danger", onclick: () => busy(rotate, async () => {
      if (!await confirmDialog("Ganti kunci server? SEMUA perangkat harus memakai konfigurasi baru (kunci publik server berubah).")) return;
      await api("/api/remote/wireguard/server/rotate-key", { method: "POST" }); toast("Kunci server diganti", "ok"); draw();
    }) }, "Ganti kunci server");

    const peerName = h("input", { maxlength: 48, placeholder: "nama perangkat, mis. A24" });
    const peerKey = h("input", { maxlength: 64, placeholder: "kunci publik dari aplikasi WireGuard (disarankan)" });
    const addPeer = h("button", { class: "primary", onclick: () => busy(addPeer, async () => {
      const r = await api("/api/remote/wireguard/peers", { method: "POST", body: { name: peerName.value.trim(), public_key: peerKey.value.trim() || null } });
      peerName.value = peerKey.value = ""; showOnce(r); draw(); refresh();
    }) }, "Tambah perangkat");

    clear(body,
      notice("NEXUS membuat dan memvalidasi konfigurasi. Mengaktifkan interface, membuka port di UFW/router, dan IP forwarding dilakukan administrator (perintah di bawah) — NEXUS tidak menjalankan perintah root.", "warn"),
      h("h3", {}, "Server"),
      st.configured ? kv([["Kunci publik server", h("code", { class: "wrap" }, st.server_public_key || "—")],
        ["Export", st.export ? `${dt(st.export.ts)} · ${st.export_current ? "sesuai pengaturan" : "KADALUARSA — export ulang"}` : "belum pernah"]]) : null,
      h("div", { class: "grid cols-2" }, field("Interface", f.interface), field("Alamat tunnel server", f.address, "subnet privat yang tidak bentrok dengan LAN/Tailscale"),
        field("Listen port (UDP)", f.listen_port), field("Endpoint publik", f.endpoint_host, "WireGuard butuh IP publik (bukan CGNAT) + port forwarding, atau VPS"),
        field("Port eksternal", f.endpoint_port), field("DNS untuk perangkat", f.dns)),
      h("label", { class: "check" }, lan, "Akses LAN (CCTV) lewat tunnel — butuh IP forwarding & aturan UFW oleh administrator"),
      h("div", { class: "grid cols-2" }, field("Subnet LAN", f.lan_subnets), field("Interface LAN (NAT)", f.lan_interface)),
      h("div", { class: "toolbar" }, save, st.configured ? exportBtn : null, st.configured ? validate : null, st.configured ? rotate : null),
      validateBox,
      st.configured ? [
        h("h3", {}, "Perangkat (peer)"),
        table([
          { key: "name", label: "Nama" }, { key: "address", label: "IP tunnel", render: p => h("code", {}, p.address) },
          { key: "public_key", label: "Kunci publik", render: p => h("code", { class: "small" }, p.public_key.slice(0, 12) + "…"), class: "hide-sm" },
          { key: "key_origin", label: "Kunci dibuat", render: p => p.key_origin === "device" ? "di perangkat" : "oleh NEXUS" },
          { key: "enabled", label: "Aktif", render: p => yesno(p.enabled) },
          { key: "id", label: "", render: p => h("span", { class: "actions" },
            h("button", { class: "small", onclick: ev => busy(ev.currentTarget, async () => {
              await api(`/api/remote/wireguard/peers/${p.id}`, { method: "PATCH", body: { enabled: !p.enabled } }); draw(); }) }, p.enabled ? "Nonaktifkan" : "Aktifkan"),
            h("button", { class: "small", onclick: ev => busy(ev.currentTarget, async () => {
              let pub = null;
              if (p.key_origin === "device") { pub = prompt("Tempel kunci publik BARU dari aplikasi WireGuard perangkat:"); if (!pub) return; }
              else if (!await confirmDialog(`Buat kunci baru untuk ${p.name}? Konfigurasi lama di perangkat berhenti bekerja setelah export.`)) return;
              showOnce(await api(`/api/remote/wireguard/peers/${p.id}/rotate`, { method: "POST", body: { public_key: pub } })); draw(); }) }, "Ganti kunci"),
            h("button", { class: "small danger", onclick: ev => busy(ev.currentTarget, async () => {
              if (!await confirmDialog(`Hapus peer ${p.name}?`)) return;
              await api(`/api/remote/wireguard/peers/${p.id}`, { method: "DELETE" }); draw(); refresh(); }) }, "Hapus")) },
        ], st.peers, { empty: "Belum ada perangkat" }),
        h("div", { class: "toolbar" }, peerName, peerKey, addPeer),
        h("p", { class: "faint small" }, "Disarankan: buat kunci di aplikasi WireGuard Android (Tambah → Buat dari awal), salin kunci publiknya ke sini. Private key tetap di HP. Tanpa kunci publik, NEXUS membuat pasangan kunci unik dan menampilkan konfigurasinya SEKALI."),
        h("h3", {}, "Langkah aktivasi (dijalankan administrator)"),
        st.export ? h("p", { class: "small" }, "File: ", h("code", {}, st.export.path)) : h("p", { class: "small muted" }, "Export konfigurasi server terlebih dahulu."),
        commandsList(st.commands)] : null);
  }
  function showOnce(r) {
    const once = modal(`Konfigurasi ${r.peer.name} — hanya ditampilkan sekali`, [
      notice("Simpan atau impor sekarang. Konfigurasi ini berisi preshared key" + (r.peer.key_origin === "generated" ? " dan PRIVATE KEY perangkat" : "") +
        " dan tidak dapat ditampilkan lagi (hanya bisa diganti dengan \"Ganti kunci\").", "warn"),
      h("pre", { class: "wrap secret-once" }, r.client_config),
      h("div", { class: "toolbar" }, h("button", { class: "primary", onclick: () => downloadText(r.filename, r.client_config) }, "Unduh .conf"),
        h("button", { onclick: () => navigator.clipboard?.writeText(r.client_config).then(() => toast("Disalin", "ok"), () => toast("Gagal menyalin", "bad")) }, "Salin")),
      h("p", { class: "faint small" }, "Android: aplikasi WireGuard → + → Impor dari file. Setelah menambah perangkat, export ulang konfigurasi server dan terapkan (wg syncconf)."),
    ], { wide: true });
    return once;
  }
  await draw();
  return m;
}

// ===================================================================== Cloudflare Tunnel
export async function manageCloudflare(refresh) {
  const body = h("div");
  const m = modal("Kelola Cloudflare Tunnel", body, { wide: true });
  async function draw() {
    const [conn, c] = await Promise.all([api("/api/remote/cloudflare"), api("/api/remote/cloudflare/connector")]);
    const cfg = conn.config;
    const hostname = h("input", { value: cfg.hostname || "", maxlength: 253, placeholder: "nexus.domain-anda.com" });
    const team = h("input", { value: cfg.access_team_domain || "", maxlength: 120, placeholder: "tim-anda.cloudflareaccess.com" });
    const aud = h("input", { value: cfg.access_aud || "", maxlength: 64, placeholder: "Application Audience (AUD) Tag — 64 hex" });
    const required = h("input", { type: "checkbox", checked: cfg.access_required !== false });
    const managed = h("input", { type: "checkbox", checked: cfg.managed === true });
    const streams = h("input", { type: "checkbox", checked: cfg.allow_camera_streams === true });
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      if (!required.checked && !await confirmDialog("Menonaktifkan kewajiban Cloudflare Access membuat hostname publik hanya dilindungi login NEXUS. Lanjutkan?")) return;
      if (streams.checked && !cfg.allow_camera_streams && !await confirmDialog("Izinkan video live lewat Cloudflare Tunnel? Pastikan sesuai ketentuan layanan Cloudflare untuk akun Anda.")) return;
      await saveConfig("cloudflare", { hostname: hostname.value.trim(), access_team_domain: team.value.trim(), access_aud: aud.value.trim(),
        access_required: required.checked, managed: managed.checked, allow_camera_streams: streams.checked });
      toast("Disimpan", "ok"); refresh(); draw();
    }) }, "Simpan");
    const token = h("input", { type: "password", autocomplete: "off", placeholder: "tempel tunnel token (dari perintah 'cloudflared service install <token>')" });
    const tokBtn = h("button", { onclick: () => busy(tokBtn, async () => {
      const r = await api("/api/remote/cloudflare/token", { method: "PUT", body: { token: token.value.trim() } });
      token.value = ""; toast(`Token tersimpan (tunnel ${r.tunnel_id})`, "ok"); draw();
    }) }, "Simpan token");
    const delTok = h("button", { class: "danger", onclick: () => busy(delTok, async () => {
      if (!await confirmDialog("Hapus tunnel token? Konektor yang dikelola NEXUS akan berhenti.")) return;
      await api("/api/remote/cloudflare/token", { method: "DELETE" }); toast("Token dihapus", "ok"); draw();
    }) }, "Hapus token");
    const restart = h("button", { onclick: () => busy(restart, async () => { await api("/api/remote/cloudflare/restart", { method: "POST" }); toast("Konektor dijalankan ulang", "ok"); setTimeout(draw, 1500); }) }, "Restart konektor");
    const k = c.connector;
    clear(body,
      notice("Cloudflare Tunnel hanya untuk dashboard/API (bukan VPN). RTSP, SSH, dan database tidak boleh dipublikasikan; NEXUS memeriksa aturan ingress tunnel.", "warn"),
      h("h3", {}, "Konektor"),
      kv([["Token", c.token_stored ? (c.token?.tunnel_id ? `tersimpan · tunnel ${c.token.tunnel_id}` : c.token?.error || "tersimpan") : "belum ada"],
        ["Dikelola NEXUS", yesno(k.managed)], ["Proses", k.running ? `berjalan (pid ${k.pid}, sejak ${ago(k.started_at)})` : "tidak berjalan"],
        ["Restart", String(k.restarts)], ["Error terakhir", k.last_error || "—"],
        ["Origin (isi di Cloudflare)", c.origin ? h("code", {}, c.origin) : "proxy.cloudflare_listen nonaktif"],
        ["Ingress dari Cloudflare", k.ingress ? k.ingress.map(r => `${r.hostname || "*"} → ${r.service}`).join(" · ") : "belum diterima"]]),
      h("div", { class: "toolbar" }, token, tokBtn, delTok, k.managed ? restart : null),
      h("h3", {}, "Pengaturan"),
      h("div", { class: "grid cols-2" }, field("Hostname publik", hostname), field("Team domain Cloudflare Access", team), field("AUD tag aplikasi Access", aud)),
      h("label", { class: "check" }, managed, "NEXUS menjalankan konektor cloudflared (sebagai user NEXUS, tanpa root)"),
      h("label", { class: "check" }, required, "Wajib Cloudflare Access (disarankan: tanpa token Access yang valid, NEXUS menolak semua request lewat tunnel)"),
      h("label", { class: "check" }, streams, "Izinkan video live CCTV lewat tunnel (default: tidak)"),
      h("div", { class: "toolbar" }, save),
      h("details", {}, h("summary", { class: "small muted" }, "Log konektor (40 baris terakhir)"),
        h("pre", { class: "small wrap" }, (k.log || []).map(l => `${l.time || ""} ${l.level || ""} ${l.message}${l.error ? " — " + l.error : ""}`).join("\n") || "—")));
  }
  await draw();
  return m;
}

// ===================================================================== Cost Center
export async function costCenter(box) {
  const c = await api("/api/remote/costs");
  const yn = v => v === true ? "ya" : v === false ? "tidak" : String(v);
  const totals = Object.entries(c.monthly_total_enabled).map(([cur, v]) => `${v.toLocaleString("id-ID")} ${cur}`).join(" + ") || "—";
  clear(box,
    table([
      { key: "title", label: "Metode", render: m => h("span", {}, m.title, m.enabled ? h("span", { class: "badge plain" }, "aktif") : null) },
      { key: "status", label: "Status", render: m => badge(m.status) },
      { key: "entered", label: "Paket / biaya", render: m => m.entered.plan || m.entered.monthly_cost != null
        ? `${m.entered.plan || ""} ${m.entered.monthly_cost != null ? `· ${m.entered.monthly_cost.toLocaleString("id-ID")} ${m.entered.currency || ""}/bln` : ""}` : h("span", { class: "faint" }, "belum diisi") },
      { key: "free", label: "Gratis?", render: m => m.entered.free_tier == null ? "?" : yn(m.entered.free_tier), class: "hide-sm" },
      { key: "needs", label: "Kebutuhan", render: m => h("span", { class: "small" }, `domain: ${yn(m.needs_domain)} · VPS: ${yn(m.needs_vps)} · IP publik: ${yn(m.needs_public_ip)}`), class: "hide-sm" },
      { key: "third_party", label: "Pihak ketiga", render: m => h("span", { class: "small" }, m.third_party), class: "hide-sm" },
      { key: "checked", label: "Ketentuan dicek", render: m => m.entered.terms_checked_at || h("span", { class: "faint" }, "—") },
      { key: "edit", label: "", render: m => h("button", { class: "small", onclick: () => editCost(m, () => costCenter(box)) }, "Ubah") },
    ], c.methods),
    h("p", { class: "small" }, h("strong", {}, "Estimasi biaya bulanan metode aktif: "), totals),
    h("p", { class: "faint small" }, "Biaya diisi administrator dari halaman harga resmi penyedia (cek ketentuan personal/organisasi/komersial). NEXUS tidak membeli layanan dan tidak menjamin paket tetap gratis."));
}

function editCost(m, done) {
  const e = m.entered || {};
  const plan = h("input", { value: e.plan || "", maxlength: 64 });
  const cost = h("input", { type: "number", min: 0, step: "any", value: e.monthly_cost ?? "" });
  const cur = h("input", { value: e.currency || "IDR", maxlength: 3, pattern: "[A-Z]{3}" });
  const free = h("select", {}, [["", "tidak diketahui"], ["true", "ya"], ["false", "tidak"]].map(([v, t]) => h("option", { value: v, selected: String(e.free_tier ?? "") === v }, t)));
  const usage = h("select", {}, [["personal", "personal"], ["organization", "organisasi"], ["commercial", "komersial"]].map(([v, t]) => h("option", { value: v, selected: (e.usage_type || "organization") === v }, t)));
  const checked = h("input", { type: "date", value: e.terms_checked_at || new Date().toISOString().slice(0, 10) });
  const notes = h("input", { value: e.notes || "", maxlength: 500 });
  const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
    await api(`/api/remote/costs/${m.method}`, { method: "PUT", body: { plan: plan.value.trim() || null, monthly_cost: cost.value === "" ? null : Number(cost.value),
      currency: cur.value.trim().toUpperCase() || null, free_tier: free.value === "" ? null : free.value === "true", usage_type: usage.value,
      terms_checked_at: checked.value || null, notes: notes.value.trim() || null } });
    md.close(); done();
  }) }, "Simpan");
  const md = modal(`Biaya — ${m.title}`, [
    m.pricing_url ? h("p", { class: "small" }, "Harga resmi: ", h("a", { href: m.pricing_url, target: "_blank", rel: "noopener noreferrer" }, m.pricing_url)) : null,
    h("div", { class: "grid cols-2" }, field("Paket", plan), field("Biaya per bulan", cost), field("Mata uang", cur), field("Paket gratis", free),
      field("Jenis penggunaan", usage), field("Ketentuan dicek pada", checked)), field("Catatan", notes), h("div", { class: "toolbar" }, save)]);
}
