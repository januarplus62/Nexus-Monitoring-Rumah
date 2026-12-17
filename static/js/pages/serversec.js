// Keamanan Server: SSH, port & koneksi, firewall/Fail2ban, integritas, hardening, log live.
// MONITOR SAJA: halaman ini tidak pernah mengubah sshd/UFW/Fail2ban. Perintah perbaikan hanya ditampilkan untuk
// dijalankan administrator lewat skrip /opt/nexus-security (backup + validasi + rollback).
import { h, clear, api, can, busy, dt, ago, badge, panel, pageHead, toast, notice, table, stat, kv, num, bytes,
         confirmDialog, timeOnly } from "../core.js";
import { lineChart } from "../chart.js";

const SEV = { critical: "kritis", warning: "peringatan", info: "info" };
const STATE = { OPEN: ["bad", "TERBUKA"], BLOCKED: ["ok", "DIBLOKIR UFW"], LOCAL: ["info", "LOKAL SAJA"],
                LISTENING: ["warn", "MENDENGARKAN"], CLOSED: ["off", "TERTUTUP"] };
const SSH_KIND = { success: ["ok", "berhasil"], failed: ["bad", "gagal"], invalid_user: ["bad", "user tidak valid"],
  not_allowed: ["warn", "ditolak AllowUsers"], preauth_closed: ["warn", "putus sebelum login"], max_auth: ["bad", "batas percobaan"],
  probe: ["warn", "probe/scan"], penalty: ["off", "penalti"] };
const yes = v => v === true ? badge("ok", "aktif") : v === false ? badge("bad", "tidak aktif") : badge("unknown", "tidak diketahui");
const ipCell = ip => h("code", {}, ip || "—");
const sevBadge = s => badge(s === "critical" ? "bad" : s === "warning" ? "warn" : "info", SEV[s] || s);

export async function render(root, { subscribe }) {
  const admin = can("system.manage");
  const TABS = [["overview", "Ringkasan"], ["ssh", "SSH"], ["ports", "Port & koneksi"], ["firewall", "Firewall & Fail2ban"],
                ["integrity", "Integritas & admin"], ["hardening", "Hardening"], ["live", "Log live"]];
  let current = "overview";
  const body = h("div");
  const tabBar = h("div", { class: "tabs", role: "tablist" }, TABS.map(([id, t]) =>
    h("button", { role: "tab", "data-tab": id, class: id === current ? "active" : null, onclick: () => show(id) }, t)));
  const refreshBtn = admin ? h("button", { class: "small", onclick: () => busy(refreshBtn, async () => {
    await api("/api/server-security/refresh", { method: "POST" }); toast("Data keamanan diperbarui", "ok"); show(current);
  }) }, "Periksa sekarang") : null;
  const liveLog = [];
  const liveBox = h("div");
  const chart = lineChart({ series: [], height: 180, yFormat: v => num(v, 0), xFormat: (v, full) => full ? dt(v) : timeOnly(v).slice(0, 5) });

  clear(root, pageHead("Keamanan Server", refreshBtn), tabBar, body);

  async function show(id) {
    current = id;
    for (const b of tabBar.children) b.classList.toggle("active", b.dataset.tab === id);
    clear(body, h("p", { class: "muted" }, "Memuat…"));
    try {
      await ({ overview, ssh, ports, firewall, integrity, hardening, live: drawLive })[id]();
    } catch (e) {
      if (current === id) clear(body, notice(e.message || String(e), "bad"));
    }
  }

  // ------------------------------------------------------------------ overview
  async function overview() {
    const [o, sus, ev] = await Promise.all([api("/api/server-security/overview"), api("/api/server-security/suspicious"),
      api("/api/server-security/events", { query: { limit: 15 } })]);
    if (current !== "overview") return;
    const lvl = { ok: ["ok", "Aman"], warning: ["warn", "Perlu perhatian"], critical: ["bad", "Bahaya"] }[o.level];
    const ns = o.nexus_security;
    const banners = [];
    if (!o.helper.available) banners.push(notice(["Helper baca-saja nexus-sec belum terpasang: log SSH, aturan UFW, jail Fail2ban dan nama proses per port belum terbaca. Pasang sekali: ",
      h("code", {}, "sudo /opt/nexus-network/nexus/scripts/install-security-helper.sh")], "warn"));
    if (ns.present && !ns.fresh) banners.push(notice(`status.json /opt/nexus-security tidak diperbarui sejak ${ago(Date.now() / 1000 - ns.age)} — periksa nexus-ssh-monitor.timer.`, "warn"));
    const errs = Object.entries(o.errors || {});
    clear(body, ...banners,
      h("div", { class: "grid cards" },
        stat("Status keamanan", badge(lvl[0], lvl[1]), `${o.events_24h.critical} kritis · ${o.events_24h.warning} peringatan (24 jam)`),
        stat("Login SSH 24 jam", `${o.ssh.success_24h} berhasil`, `${o.ssh.failed_24h} gagal dari ${o.ssh.failed_ips_24h} IP · brute-force ${o.ssh.bruteforce_24h}`),
        stat("Port", `${o.ports.listening} mendengarkan`, `${o.ports.open} terbuka ke jaringan · ${o.ports.new} baru · scan 24 jam ${o.ports.scans_24h}`),
        stat("Firewall UFW", yes(o.firewall.ufw_active), o.firewall.ufw_source === "helper" ? `${o.firewall.ufw_rules} aturan${o.firewall.ufw_changed ? " · BERUBAH" : ""}` : "aturan butuh helper"),
        stat("Fail2ban", yes(o.firewall.fail2ban_active), `${o.firewall.banned_now} IP diblokir sekarang`),
        stat("Koneksi aktif", String(o.connections.established ?? "—"), `${o.connections.remote_ips ?? 0} IP · ${o.connections.outbound_public ?? 0} keluar ke Internet`),
        stat("Integritas", o.integrity.changes ? badge("warn", `${o.integrity.changes} perubahan`) : badge("ok", "sesuai baseline"),
          `auditd: ${o.integrity.auditd ? "ya" : "belum"} · AIDE: ${o.integrity.aide ? "ya" : "belum"}`),
        stat("/opt/nexus-security", ns.present ? (ns.fresh ? badge("ok", "berjalan") : badge("warn", "tidak segar")) : badge("off", "tidak ada"),
          ns.present ? `profil SSH: ${ns.ssh_profile || "—"} · tailnet ${ns.tailscale && ns.tailscale.online ? "online" : "offline"}` : "")),
      h("div", { class: "grid cols-2" },
        panel("IP mencurigakan (24 jam)", suspiciousTable(sus.slice(0, 10))),
        panel("Kejadian keamanan terbaru", eventsTable(ev))),
      errs.length ? panel("Sumber data bermasalah", h("ul", { class: "small" }, errs.map(([k, v]) => h("li", {}, h("b", {}, k), ": ", v)))) : null);
    spaced();
  }

  function suspiciousTable(rows) {
    return table([
      { key: "ip", label: "IP", render: r => h("span", {}, ipCell(r.ip), r.public ? h("span", { class: "faint small" }, " publik") : null) },
      { key: "ssh_failures", label: "Gagal SSH", class: "right", sort: true },
      { key: "ports_probed", label: "Port dicoba", class: "right", sort: true },
      { key: "flags", label: "Tanda", render: r => h("span", {}, r.bruteforce ? badge("bad", "brute-force") : null, " ",
        r.scan ? badge("warn", "port scan") : null, " ", r.banned ? badge("ok", "diblokir") : null) },
      { key: "last", label: "Terakhir", render: r => r.last ? ago(r.last) : "—", sort: true },
    ], rows, { empty: "Tidak ada IP mencurigakan" });
  }

  function eventsTable(rows) {
    return table([
      { key: "ts", label: "Waktu", render: r => h("span", { class: "nowrap", title: dt(r.ts) }, ago(r.ts)) },
      { key: "severity", label: "Tingkat", render: r => sevBadge(r.severity) },
      { key: "title", label: "Kejadian", render: r => h("span", { class: "wrap" }, r.title,
        r.detail && r.detail.message ? h("div", { class: "faint small" }, r.detail.message) : null) },
    ], rows, { empty: "Belum ada kejadian" });
  }

  // ------------------------------------------------------------------ SSH
  async function ssh() {
    const filter = h("select", { onchange: () => load() }, [["", "Semua"], ["success", "Berhasil"], ["failed", "Gagal"], ["probe", "Probe/scan"]]
      .map(([v, t]) => h("option", { value: v }, t)));
    const box = h("div"), bf = h("div");
    const exp = h("button", { class: "small", onclick: () => download("ssh") }, "Export CSV");
    clear(body, panel("Brute-force & IP yang mencoba login", bf),
      h("section", { class: "panel" }, h("h2", {}, "Riwayat login SSH", h("span", { class: "actions" }, exp)),
        h("p", { class: "faint small" }, "Dibaca dari journal sshd lewat helper nexus-sec (tanpa helper: daftar login dari status.json /opt/nexus-security). Login lewat tailnet NEXUS tercatat dari 127.0.0.1."),
        h("div", { class: "toolbar" }, filter), box));
    spaced();
    async function load() {
      const rows = await api("/api/server-security/ssh", { query: { limit: 300, kind: filter.value || undefined } });
      clear(box, table([
        { key: "ts", label: "Waktu", render: r => h("span", { class: "nowrap" }, dt(r.ts)), sort: true },
        { key: "kind", label: "Hasil", render: r => badge(...(SSH_KIND[r.kind] || ["unknown", r.kind])) },
        { key: "username", label: "User", render: r => h("span", {}, r.username || "—", r.invalid_user ? h("span", { class: "faint small" }, " (tidak ada)") : null), sort: true },
        { key: "ip", label: "IP sumber", render: r => ipCell(r.ip), sort: true },
        { key: "method", label: "Metode", render: r => r.method ? `${r.method}${r.key_type ? " · " + r.key_type : ""}` : "—" },
        { key: "fingerprint", label: "Key", class: "hide-sm", render: r => r.fingerprint ? h("code", { class: "small", title: r.fingerprint }, r.fingerprint.slice(0, 20) + "…") : "—" },
      ], rows, { empty: "Belum ada data login SSH" }));
    }
    const sus = await api("/api/server-security/suspicious");
    clear(bf, suspiciousTable(sus.filter(x => x.ssh_failures > 0)));
    await load();
  }

  // ------------------------------------------------------------------ ports & connections
  async function ports() {
    const [rows, conn, procs] = await Promise.all([api("/api/server-security/ports"),
      api("/api/server-security/connections", { query: { hours: 24 } }), api("/api/server-security/processes")]);
    if (current !== "ports") return;
    const accept = admin ? h("button", { class: "small", onclick: () => busy(accept, async () => {
      if (!await confirmDialog("Jadikan semua port yang sekarang terbuka sebagai kondisi normal? (Hanya data NEXUS; server tidak diubah.)", { danger: false })) return;
      await api("/api/server-security/baseline/ports", { method: "POST" }); toast("Baseline port diperbarui", "ok"); ports();
    }) }, "Terima sebagai normal") : null;
    const exp = h("button", { class: "small", onclick: () => download("ports") }, "Export CSV");
    const n = conn.now || {};
    chart.update([
      { name: "Koneksi aktif", cls: "s1", points: conn.history.map(x => [x.ts, x.established]) },
      { name: "Keluar ke Internet", cls: "s2", points: conn.history.map(x => [x.ts, x.outbound_public]) },
      { name: "IP berbeda", cls: "s3", points: conn.history.map(x => [x.ts, x.remote_ips]) },
    ]);
    clear(body,
      h("section", { class: "panel" }, h("h2", {}, "Port yang mendengarkan", h("span", { class: "actions" }, exp, accept)),
        h("p", { class: "faint small" }, "TERBUKA = dapat dijangkau dari jaringan (UFW mengizinkan atau tidak aktif) · DIBLOKIR UFW = proses mendengarkan, firewall menolak · LOKAL SAJA = hanya 127.0.0.1/::1. ",
          "Port UDP sementara (klien) tidak dicantumkan. Status DIBLOKIR/TERBUKA butuh helper (aturan UFW hanya bisa dibaca root)."),
        table([
          { key: "port", label: "Port", sort: true, render: r => h("b", {}, String(r.port)) },
          { key: "proto", label: "Protokol", sort: true, render: r => r.proto.toUpperCase() },
          { key: "address", label: "Alamat", render: r => ipCell(r.address === "*" ? "semua" : r.address) },
          { key: "service", label: "Layanan / proses", sort: true },
          { key: "state", label: "Status", sort: true, render: r => badge(...(STATE[r.state] || ["unknown", r.state])) },
          { key: "known", label: "Baseline", render: r => r.known ? h("span", { class: "faint" }, "normal") : badge("warn", "BARU") },
          { key: "first_seen", label: "Pertama terlihat", render: r => dt(r.first_seen), sort: true },
        ], rows, { empty: "Belum ada data port" })),
      h("div", { class: "grid cols-2" },
        panel("Koneksi jaringan (24 jam)", chart.el, kv([["Koneksi aktif", n.established], ["Masuk ke layanan server", n.inbound],
          ["Keluar ke Internet", n.outbound_public], ["IP berbeda", n.remote_ips]])),
        panel("IP dengan koneksi terbanyak", table([
          { key: "ip", label: "IP", render: r => ipCell(r.ip) }, { key: "count", label: "Koneksi", class: "right" }], n.top_remote || []))),
      h("div", { class: "grid cols-2" },
        panel("Proses paling berat (CPU)", procTable(procs.cpu, "cpu")),
        panel("Proses paling berat (memori)", procTable(procs.memory, "rss"))));
    spaced();
  }

  function procTable(rows, key) {
    return table([{ key: "comm", label: "Proses" }, { key: "pid", label: "PID", class: "right" },
      { key: "cpu", label: "CPU", class: "right", render: r => r.cpu === null ? "—" : `${num(r.cpu, 0)}%` },
      { key: "rss", label: "Memori", class: "right", render: r => bytes(r.rss) }], rows || [], { empty: "Menunggu sampel kedua…" });
  }

  // ------------------------------------------------------------------ firewall
  async function firewall() {
    const [fw, bans] = await Promise.all([api("/api/server-security/firewall"), api("/api/server-security/bans", { query: { limit: 200 } })]);
    if (current !== "firewall") return;
    const ufw = fw.ufw || {}, f2b = fw.fail2ban || {};
    const accept = admin && ufw.changed ? h("button", { class: "small", onclick: () => busy(accept, async () => {
      if (!await confirmDialog("Jadikan aturan UFW saat ini sebagai baseline? (Hanya data NEXUS; firewall tidak diubah.)", { danger: false })) return;
      await api("/api/server-security/baseline/ufw", { method: "POST" }); toast("Baseline UFW diperbarui", "ok"); firewall();
    }) }, "Terima aturan sebagai baseline") : null;
    const jails = Object.entries(f2b.jails || {});
    clear(body,
      notice(["NEXUS hanya memantau firewall. Perubahan aturan dilakukan lewat ",
        h("code", {}, "sudo /opt/nexus-security/scripts/apply_firewall.sh"), " (backup otomatis, rollback 10 menit bila tidak dikonfirmasi) atau halaman Firewall Management."], ""),
      h("section", { class: "panel" }, h("h2", {}, "UFW", h("span", { class: "actions" }, accept)),
        kv([["Status", yes(ufw.active)], ["Default", ufw.default], ["Logging", ufw.logging],
            ["Sumber data", ufw.source || "—"], ["Berubah dari baseline", ufw.changed ? badge("warn", "ya") : "tidak"]]),
        ufw.error ? notice(ufw.error, "warn") : null,
        table([{ key: "num", label: "#", class: "right" }, { key: "to", label: "Ke" },
          { key: "action", label: "Aksi", render: r => badge(r.action === "ALLOW" ? "ok" : r.action === "LIMIT" ? "warn" : "bad", r.action) },
          { key: "direction", label: "Arah" }, { key: "from", label: "Dari" }], ufw.rules || [],
          { empty: ufw.source === "helper" ? "Tidak ada aturan" : "Aturan UFW hanya terbaca lewat helper nexus-sec" })),
      h("section", { class: "panel" }, h("h2", {}, "Fail2ban"),
        kv([["Status", yes(f2b.active)], ["Sumber data", f2b.source || "—"], ["IP diblokir sekarang", (f2b.banned || []).join(", ") || "tidak ada"]]),
        f2b.error ? notice(f2b.error, "warn") : null,
        table([{ key: "0", label: "Jail", render: ([n]) => h("b", {}, n) },
          { key: "f", label: "Gagal (kini/total)", render: ([, j]) => `${j.currently_failed ?? "—"} / ${j.total_failed ?? "—"}` },
          { key: "b", label: "Diblokir (kini/total)", render: ([, j]) => `${j.currently_banned ?? "—"} / ${j.total_banned ?? "—"}` },
          { key: "r", label: "maxretry · findtime · bantime", render: ([, j]) => `${j.maxretry ?? "—"} · ${j.findtime ?? "—"} · ${j.bantime ?? "—"}` },
          { key: "i", label: "Whitelist (ignoreip)", render: ([, j]) => h("span", { class: "small wrap" }, (j.ignoreip || []).join(" ") || "—") }],
          jails, { empty: "Detail jail butuh helper nexus-sec" })),
      panel("Riwayat ban / unban", table([
        { key: "ts", label: "Waktu", render: r => dt(r.ts), sort: true }, { key: "jail", label: "Jail" },
        { key: "action", label: "Aksi", render: r => badge(r.action === "ban" ? "bad" : "ok", r.action === "ban" ? "ban" : "unban") },
        { key: "ip", label: "IP", render: r => ipCell(r.ip) }], bans, { empty: "Belum ada ban tercatat" })));
    spaced();
  }

  // ------------------------------------------------------------------ integrity & admin activity
  async function integrity() {
    const [it, adminEv] = await Promise.all([api("/api/server-security/integrity"),
      api("/api/server-security/events", { query: { kind: "admin", limit: 150 } })]);
    if (current !== "integrity") return;
    const f = it.files || {}, idn = it.identity || {}, audit = it.audit || {}, aide = it.aide || {};
    const accept = what => admin ? h("button", { class: "small", onclick: e => busy(e.target, async () => {
      if (!await confirmDialog("Jadikan kondisi sekarang sebagai baseline? Lakukan hanya bila perubahan ini memang Anda buat. (Hanya data NEXUS.)", { danger: false })) return;
      await api(`/api/server-security/baseline/${what}`, { method: "POST" }); toast("Baseline diperbarui", "ok"); integrity();
    }) }, "Terima sebagai baseline") : null;
    const changeLabel = { added: ["warn", "baru"], removed: ["bad", "dihapus"], modified: ["warn", "berubah"] };
    clear(body,
      h("section", { class: "panel" }, h("h2", {}, "Integritas file sensitif", h("span", { class: "actions" }, accept("files"))),
        h("p", { class: "faint small" }, "SHA-256 + izin + pemilik untuk sshd_config, sudoers, passwd/shadow/group, aturan UFW, jail Fail2ban, authorized_keys, crontab, unit systemd. Isi file tidak pernah ditampilkan. ",
          f.source === "local" ? "Tanpa helper hanya file yang bisa dibaca user nexus yang diperiksa." : ""),
        kv([["Diperiksa", f.checked_at ? ago(f.checked_at) : "belum"], ["File", f.files], ["Tidak terbaca", f.unreadable],
            ["Baseline sejak", f.baseline_at ? dt(f.baseline_at) : "—"]]),
        table([{ key: "path", label: "File", render: r => h("code", {}, r.path) },
          { key: "change", label: "Perubahan", render: r => badge(...changeLabel[r.change]) },
          { key: "fields", label: "Apa", render: r => (r.fields || []).join(", ") || "—" }], f.changes || [],
          { empty: "Semua file sesuai baseline" })),
      h("section", { class: "panel" }, h("h2", {}, "User & grup administrator", h("span", { class: "actions" }, accept("identity"))),
        kv([["User", idn.users], ["User yang bisa login", idn.login_users],
            ...Object.entries(idn.admins || {}).map(([g, m]) => [`Grup ${g}`, m.join(", ") || "—"])]),
        table([{ key: "severity", label: "Tingkat", render: r => sevBadge(r.severity) }, { key: "title", label: "Perubahan" },
          { key: "message", label: "Detail" }], idn.changes || [], { empty: "Tidak ada user/grup baru" })),
      h("div", { class: "grid cols-2" },
        panel("auditd", audit.installed ? kv(Object.entries(audit.counts || {}).map(([k, v]) => [k, typeof v === "number" ? `${v} kejadian` : (v.error || "—")]))
          : notice(["Belum terpasang. ", h("code", {}, "sudo scripts/install-auditd-aide.sh --plan"), audit.error ? ` (${audit.error})` : ""], "")),
        panel("AIDE", aide.installed ? h("div", {}, kv([["Laporan", aide.report_time ? dt(aide.report_time) : "—"],
            ["Hasil", aide.clean ? badge("ok", "tidak ada perubahan") : badge("warn", `${aide.added} baru · ${aide.removed} hilang · ${aide.changed} berubah`)]]),
            (aide.paths || []).length ? h("pre", { class: "wrap small" }, aide.paths.slice(0, 30).join("\n")) : null)
          : notice(["Belum terpasang. ", h("code", {}, "sudo scripts/install-auditd-aide.sh --plan"), aide.error ? ` (${aide.error})` : ""], ""))),
      panel("Aktivitas administrator (sudo, auditd)", h("p", { class: "faint small" }, "Hanya nama program yang dicatat; argumen perintah tidak disimpan karena bisa berisi password."),
        table([{ key: "ts", label: "Waktu", render: r => h("span", { class: "nowrap" }, dt(r.ts)) },
          { key: "severity", label: "Tingkat", render: r => sevBadge(r.severity) },
          { key: "title", label: "Aktivitas", render: r => h("span", { class: "wrap" }, r.title) }], adminEv, { empty: "Belum ada aktivitas tercatat (butuh helper)" })));
    spaced();
  }

  // ------------------------------------------------------------------ hardening
  async function hardening() {
    const r = await api("/api/server-security/hardening");
    if (current !== "hardening") return;
    const st = { pass: ["ok", "LULUS"], fail: ["bad", "BELUM"], unknown: ["unknown", "?"] };
    const passed = r.items.filter(i => i.status === "pass").length;
    clear(body,
      notice(["Checklist ini hanya membaca konfigurasi. NEXUS tidak mengubah sshd, UFW atau Fail2ban. Jalankan perintah perbaikan sendiri di terminal: skrip /opt/nexus-security membuat backup, memvalidasi (",
        h("code", {}, "sshd -t"), "), dan otomatis rollback bila Anda tidak mengonfirmasi. Biarkan sesi SSH yang sedang terbuka tetap aktif sampai login baru berhasil. Darurat: ",
        h("code", {}, "sudo /opt/nexus-security/scripts/rollback.sh"), " dari console fisik."], "warn"),
      panel(`Hardening SSH & server — ${passed}/${r.items.length} lulus`,
        h("p", { class: "faint small" }, `Sumber konfigurasi sshd: ${r.source || "tidak terbaca"}`),
        table([
          { key: "status", label: "", render: i => badge(...st[i.status]) },
          { key: "title", label: "Rekomendasi", render: i => h("div", {}, h("b", {}, i.title), h("div", { class: "faint small" }, i.why)) },
          { key: "value", label: "Nilai sekarang", render: i => h("code", { class: "small" }, i.value === null || i.value === undefined ? "—" : String(i.value)) },
          { key: "fix", label: "Perintah perbaikan (dijalankan admin)", render: i => i.status === "pass" ? h("span", { class: "faint" }, "—")
            : h("div", {}, h("code", { class: "small wrap" }, i.fix), h("div", { class: "faint small" }, `Risiko: ${i.risk}`)) },
        ], r.items)));
    spaced();
  }

  // ------------------------------------------------------------------ live log
  function drawLive() {
    clear(liveBox, liveLog.length ? table([
      { key: "ts", label: "Waktu", render: r => timeOnly(r.ts) },
      { key: "severity", label: "Tingkat", render: r => sevBadge(r.severity) },
      { key: "title", label: "Kejadian", render: r => h("span", { class: "wrap" }, r.title, h("div", { class: "faint small" }, r.message || "")) },
      { key: "ip", label: "IP", render: r => r.ip ? ipCell(r.ip) : "—" }], liveLog)
      : h("p", { class: "muted" }, "Menunggu kejadian baru… (halaman ini menerima kejadian secara real-time lewat WebSocket)"));
    if (current === "live") clear(body, panel("Log keamanan real-time", liveBox));
  }

  function download(what) {
    const a = h("a", { href: `/api/server-security/export/${what}`, download: "" });
    document.body.append(a); a.click(); a.remove();
  }
  function spaced() { for (const c of body.children) c.style.marginBottom = "14px"; }

  const unsub = subscribe("serversec.", m => {
    if (m.topic === "serversec.event") {
      liveLog.unshift(m.payload); liveLog.splice(200);
      if (current === "live") drawLive();
      if (m.payload.severity === "critical") toast(`${m.payload.title}: ${m.payload.message}`, "bad", 8000);
    }
  });
  const timer = setInterval(() => { if (current === "overview" && !document.hidden) overview().catch(() => {}); }, 30000);
  await show("overview");
  return () => { unsub(); clearInterval(timer); };
}
