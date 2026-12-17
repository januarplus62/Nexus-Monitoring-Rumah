// Notification Center (Tahap 12): history with read/unread state, severity filters, live updates,
// and (administrators) alert rules, thresholds, Telegram / webhook / e-mail channels and the delivery log.
// Secrets are write-only: token/URL inputs are never pre-filled and the API never returns them.
import { h, clear, api, can, busy, dt, ago, badge, pageHead, panel, notice, toast, confirmDialog, table } from "../core.js";

const SEV_TEXT = { info: "info", warning: "peringatan", critical: "kritis" };
const GROUPS = [["", "Semua kategori"], ["device", "Perangkat"], ["camera", "CCTV"], ["network", "Router & jaringan"],
  ["remote", "Remote access"], ["server", "Server & pemulihan"], ["security", "Keamanan / login"]];
const field = (label, el, hint) => h("label", { class: "field" }, label, el, hint ? h("span", { class: "faint small" }, hint) : null);
const SEV_CHOICE = { info: "Semua: info, peringatan & kritis", warning: "Peringatan & kritis", critical: "Hanya kritis" };
const sevSelect = value => h("select", {}, Object.entries(SEV_CHOICE).map(([v, t]) =>
  h("option", { value: v, selected: v === value }, t)));

export async function render(root, { subscribe }) {
  const admin = can("system.manage"), manage = can("notifications.manage");
  const q = { unread: "", severity: "", category: "" };
  const listBox = h("div", { class: "notif-list" }), more = h("div", { class: "row" }), summaryBox = h("div", { class: "toolbar" });
  const settingsBox = h("div"), logBox = h("div");
  let nextBefore = null;

  const sel = (opts, key, label) => h("select", { "aria-label": label, onchange: e => { q[key] = e.target.value; load(); } },
    opts.map(([v, t]) => h("option", { value: v }, t)));
  const groups = GROUPS.filter(([v]) => v !== "security" || can("audit.view"));
  const readAll = manage ? h("button", { onclick: () => busy(readAll, async () => {
    const r = await api("/api/notifications/read", { method: "POST", body: {} });
    toast(`${r.changed} notifikasi ditandai dibaca`, "ok"); load();
  }) }, "Tandai semua dibaca") : null;

  const tabs = [["list", "Notifikasi"], ...(admin ? [["settings", "Aturan & kanal"], ["log", "Log pengiriman"]] : [])];
  const tabBtns = tabs.map(([id, t]) => h("button", { class: id === "list" ? "primary" : null, onclick: () => show(id) }, t));
  const sections = {
    list: h("div", {}, summaryBox,
      h("div", { class: "toolbar" }, sel([["", "Semua"], ["true", "Belum dibaca"], ["false", "Sudah dibaca"]], "unread", "Status baca"),
        sel([["", "Semua tingkat"], ["critical", "Kritis"], ["warning", "Peringatan"], ["info", "Info"]], "severity", "Tingkat"),
        sel(groups, "category", "Kategori")),
      listBox, more),
    settings: settingsBox, log: logBox,
  };
  function show(id) {
    tabs.forEach(([t], i) => tabBtns[i].className = t === id ? "primary" : "");
    for (const [k, el] of Object.entries(sections)) el.hidden = k !== id;
    if (id === "settings") loadSettings();
    if (id === "log") loadLog();
  }
  clear(root, pageHead("Notification Center", readAll), tabs.length > 1 ? h("div", { class: "toolbar" }, tabBtns) : null,
    ...Object.values(sections));
  sections.settings.hidden = sections.log.hidden = true;

  // ------------------------------------------------------------ list
  function item(n) {
    const toggle = manage ? h("button", { class: "small", onclick: () => busy(toggle, async () => {
      await api("/api/notifications/read", { method: "POST", body: { ids: [n.id], read: !n.is_read } });
      n.is_read = !n.is_read; el.replaceWith(item(n)); loadSummary();
    }) }, n.is_read ? "Tandai belum dibaca" : "Tandai dibaca") : null;
    const el = h("article", { class: `notif${n.is_read ? "" : " unread"}`, dataset: { id: String(n.id) } },
      badge(n.severity, SEV_TEXT[n.severity] || n.severity),
      h("div", {}, h("div", { class: "title" }, n.title), h("div", { class: "msg" }, n.message),
        h("div", { class: "meta" }, `${dt(n.ts)} · ${n.category}`,
          n.repeat_count > 1 ? ` · terjadi ${n.repeat_count}× (terakhir ${ago(n.last_ts)})` : "",
          n.is_read && n.read_at ? ` · dibaca ${ago(n.read_at)}` : "")),
      h("div", { class: "side" }, h("span", { class: "faint small nowrap" }, ago(n.last_ts || n.ts)), toggle));
    return el;
  }
  async function load(append = false) {
    try {
      const query = { ...q, limit: 50 };
      if (append && nextBefore) query.before_id = nextBefore;
      const r = await api("/api/notifications", { query });
      nextBefore = r.next_before_id;
      if (!append) clear(listBox);
      if (!append && !r.items.length) listBox.append(h("p", { class: "empty muted" },
        "Tidak ada notifikasi yang cocok. Notifikasi dibuat dari kejadian nyata (perangkat, CCTV, router, remote access, server, login)."));
      listBox.append(...r.items.map(item));
      clear(more, r.more ? h("button", { onclick: e => busy(e.currentTarget, () => load(true)) }, "Muat lebih lama") : null);
      loadSummary();
    } catch (e) { if (e.status !== 401) clear(listBox, notice(e.message, "bad")); }
  }
  async function loadSummary() {
    const s = await api("/api/notifications/summary");
    const by = s.unread_by_severity;
    clear(summaryBox, h("span", { class: "muted" }, `${s.unread} belum dibaca:`),
      badge("critical", `${by.critical} kritis`), badge("warning", `${by.warning} peringatan`), badge("info", `${by.info} info`));
  }
  function matches(n) {
    return (!q.severity || n.severity === q.severity) && (!q.category || n.category.startsWith(q.category + "."))
      && q.unread !== "false";
  }

  // ------------------------------------------------------------ settings (admin)
  async function loadSettings() {
    let s;
    try { s = await api("/api/notifications/settings"); }
    catch (e) { clear(settingsBox, notice(e.message, "bad")); return; }
    const ruleBoxes = Object.entries(s.categories).map(([cat, label]) =>
      [cat, h("input", { type: "checkbox", checked: s.rules[cat] !== false })]);
    const cooldown = h("input", { type: "number", min: 60, max: 86400, value: s.cooldown_s });
    const num = (v, min, max, step = 1) => h("input", { type: "number", min, max, step, value: v });
    const hs = s.health, lb = s.login_burst;
    const inp = { disk_warn: num(hs.disk_warn, 50, 99), disk_crit: num(hs.disk_crit, 50, 100), memory_warn: num(hs.memory_warn, 50, 99),
      memory_crit: num(hs.memory_crit, 50, 100), load_per_cpu: num(hs.load_per_cpu, 0.5, 20, 0.1),
      count: num(lb.count, 2, 100), window_s: num(lb.window_s, 60, 86400) };
    const saveRules = h("button", { class: "primary", onclick: () => busy(saveRules, async () => {
      await api("/api/notifications/settings", { method: "PUT", body: {
        rules: Object.fromEntries(ruleBoxes.map(([c, b]) => [c, b.checked])), cooldown_s: Number(cooldown.value),
        health: { disk_warn: Number(inp.disk_warn.value), disk_crit: Number(inp.disk_crit.value), memory_warn: Number(inp.memory_warn.value),
          memory_crit: Number(inp.memory_crit.value), load_per_cpu: Number(inp.load_per_cpu.value) },
        login_burst: { count: Number(inp.count.value), window_s: Number(inp.window_s.value) } } });
      toast("Aturan notifikasi disimpan", "ok");
    }) }, "Simpan aturan");

    clear(settingsBox,
      panel("Aturan peringatan",
        h("p", { class: "faint small" }, "Kategori yang dimatikan tidak dicatat sama sekali. Kejadian yang sama dalam masa jeda digabung menjadi satu notifikasi (jumlah kejadian tetap dihitung)."),
        h("div", { class: "checks" }, ruleBoxes.map(([cat, box]) => h("label", { class: "check" }, box, s.categories[cat]))),
        h("div", { class: "grid cols-2" },
          field("Masa jeda kejadian berulang (detik)", cooldown, "60–86400; 'perangkat tidak dikenal' memakai 24 jam"),
          field("Login gagal berulang: jumlah / jendela (detik)", h("div", { class: "toolbar" }, inp.count, inp.window_s))),
        h("h3", {}, "Batas kesehatan server"),
        h("p", { class: "faint small" }, "Dievaluasi dari data /proc nyata setiap interval health; status baru berubah setelah 3 sampel berturut-turut."),
        h("div", { class: "grid cols-2" },
          field("Disk: peringatan / kritis (%)", h("div", { class: "toolbar" }, inp.disk_warn, inp.disk_crit)),
          field("Memori: peringatan / kritis (%)", h("div", { class: "toolbar" }, inp.memory_warn, inp.memory_crit)),
          field("Load 5 menit per core (peringatan)", inp.load_per_cpu)),
        h("div", { class: "row" }, saveRules)),
      telegramPanel(s), botPanel(s), webhookPanel(s), emailPanel(s));
    for (const c of settingsBox.children) c.style.marginBottom = "14px";
  }

  function categoriesPicker(selected, categories) {
    const boxes = Object.entries(categories).map(([cat, label]) => [cat, h("input", { type: "checkbox", checked: selected.includes(cat) })]);
    const el = h("details", {}, h("summary", { class: "small" }, selected.length ? `${selected.length} kategori dipilih` : "Semua kategori (klik untuk membatasi)"),
      h("div", { class: "checks" }, boxes.map(([cat, b]) => h("label", { class: "check small" }, b, categories[cat]))));
    return { el, value: () => boxes.filter(([, b]) => b.checked).map(([c]) => c) };
  }

  function telegramPanel(s) {
    const t = s.channels.telegram, d = s.delivery.telegram;
    const token = h("input", { type: "password", autocomplete: "off", placeholder: t.token_set ? "token tersimpan — tempel untuk mengganti" : "123456789:AA…", maxlength: 100 });
    const chat = h("input", { value: t.chat_id, placeholder: "-1001234567890 atau @namachannel", maxlength: 40 });
    const enabled = h("input", { type: "checkbox", checked: t.enabled }), sev = sevSelect(t.min_severity);
    const cats = categoriesPicker(t.categories, s.categories);
    const saveTok = h("button", { onclick: () => busy(saveTok, async () => {
      const r = await api("/api/notifications/channels/telegram/token", { method: "PUT", body: { value: token.value.trim() } });
      token.value = ""; toast(`Token diverifikasi Telegram (bot @${r.bot_username}) dan disimpan terenkripsi`, "ok"); loadSettings();
    }) }, "Verifikasi & simpan token");
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api("/api/notifications/settings", { method: "PUT", body: { channels: { telegram: {
        enabled: enabled.checked, chat_id: chat.value.trim(), min_severity: sev.value, categories: cats.value() } } } });
      toast("Kanal Telegram disimpan", "ok"); loadSettings();
    }) }, "Simpan");
    const test = h("button", { onclick: () => busy(test, async () => {
      const r = await api("/api/notifications/channels/telegram/test", { method: "POST" });
      toast(r.ok ? `Pesan tes terkirim (${r.detail})` : `Gagal: ${r.detail}`, r.ok ? "ok" : "bad", 8000);
    }) }, "Kirim pesan tes");
    const chatList = h("div");
    const findChat = h("button", { disabled: !t.token_set, title: t.token_set ? "" : "Simpan token bot dulu", onclick: () => busy(findChat, async () => {
      const r = await api("/api/notifications/channels/telegram/chats");
      if (!r.chats.length) {
        clear(chatList, notice("Belum ada pesan ke bot. Buka bot Anda di Telegram, tekan Start / kirim pesan apa saja (untuk grup: tambahkan bot ke grup lalu kirim pesan di grup), lalu tekan Cari chat id lagi.", "warn"));
        return;
      }
      clear(chatList, h("p", { class: "small muted" }, "Pilih chat tujuan notifikasi:"),
        h("div", { class: "row" }, r.chats.map(c => h("button", { onclick: () => {
          chat.value = c.chat_id; clear(chatList, notice(`Chat id ${c.chat_id} (${c.name || c.username || c.type}) dipilih. Centang "Aktifkan pengiriman Telegram", tekan Simpan, lalu Kirim pesan tes.`, "ok"));
        } }, `${c.name || c.username || "(tanpa nama)"} · ${c.type === "private" ? "pribadi" : c.type} · ${c.chat_id}`))));
    }) }, "Cari chat id");
    const del = h("button", { class: "danger", disabled: !t.token_set, onclick: () => busy(del, async () => {
      if (!await confirmDialog("Hapus token bot Telegram dari NEXUS dan matikan kanal ini?")) return;
      await api("/api/notifications/channels/telegram", { method: "DELETE" }); toast("Token dihapus", "ok"); loadSettings();
    }) }, "Hapus token");
    return panel("Telegram",
      h("p", { class: "faint small" }, "Buat bot lewat @BotFather di Telegram, tempel tokennya di sini (diverifikasi ke api.telegram.org lalu disimpan terenkripsi, tidak pernah ditampilkan lagi). ",
        "Kirim satu pesan ke bot, lalu isi chat id Anda (angka) atau @channel tempat bot menjadi admin. Pesan dikirim sebagai teks biasa."),
      h("div", { class: "toolbar" }, badge(t.token_set ? "ok" : "not-configured", t.token_set ? "token tersimpan" : "token belum diisi"),
        badge(t.enabled ? "ok" : "off", t.enabled ? "aktif" : "nonaktif"),
        h("span", { class: "muted small" }, `terkirim ${d.sent} · gagal ${d.failed} · antre ${d.pending}${d.last_sent ? ` · terakhir ${ago(d.last_sent)}` : ""}`)),
      h("div", { class: "toolbar" }, token, saveTok, del),
      h("div", { class: "grid cols-2" }, field("Chat id", h("div", { class: "row chat-row" }, chat, findChat)), field("Tingkat yang dikirim", sev)),
      chatList,
      field("Kategori yang dikirim", cats.el),
      h("label", { class: "check" }, enabled, "Aktifkan pengiriman Telegram"),
      h("div", { class: "row" }, test, save));
  }

  // Telegram Command Center: read-only commands (plus /alarm on/off) from authorised chats, outbound long polling only
  function botPanel(s) {
    const box = h("div", {}, h("p", { class: "muted small" }, "Memuat…"));
    const draw = async () => {
      let b;
      try { b = await api("/api/notifications/bot"); } catch (e) { clear(box, notice(e.message, "bad")); return; }
      const st = b.settings;
      const enabled = h("input", { type: "checkbox", checked: st.enabled });
      const photos = h("input", { type: "checkbox", checked: st.photos });
      const daily = h("input", { type: "time", value: st.daily_summary || "" });
      const extra = h("input", { value: st.extra_chat_ids.join(", "), placeholder: "chat id angka, pisahkan dengan koma", maxlength: 240 });
      const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
        await api("/api/notifications/bot", { method: "PUT", body: { enabled: enabled.checked, photos: photos.checked,
          daily_summary: daily.value || "", extra_chat_ids: extra.value.split(/[,\s]+/).map(x => x.trim()).filter(Boolean) } });
        toast(enabled.checked ? "Bot perintah aktif — kirim /status ke bot Anda" : "Bot perintah dimatikan", "ok"); draw();
      }) }, "Simpan");
      const state = !b.configured ? badge("not-configured", "isi token & chat id Telegram dulu")
        : !st.enabled ? badge("off", "nonaktif")
        : b.polling ? badge("ok", "mendengarkan") : badge("warn", "menyambung…");
      clear(box,
        h("p", { class: "faint small" }, "Tanya kondisi NEXUS dari HP lewat bot Telegram yang sama: ketik /status, /kamera, /foto 3, /perangkat, /internet … ",
          "Hanya membaca data, kecuali /alarm on/off (Alarm Orang) dan /restart ya (restart NEXUS, maks. sekali per 10 menit); keduanya dicatat di audit log. Hanya chat id notifikasi di atas (dan chat id tambahan di bawah) yang dijawab; chat lain tidak dibalas dan dicatat di audit log. ",
          "NEXUS sendiri yang menghubungi api.telegram.org — tidak perlu domain atau membuka port."),
        h("div", { class: "toolbar" }, state, b.bot ? h("span", { class: "muted small" }, `@${b.bot}`) : null,
          h("span", { class: "muted small" }, `perintah dijawab ${b.handled} · ditolak ${b.denied}${b.last_command_at ? ` · terakhir /${b.last_command} ${ago(b.last_command_at)}` : ""}`)),
        b.last_error ? notice(`Telegram: ${b.last_error}`, "warn") : null,
        h("label", { class: "check" }, enabled, "Aktifkan bot perintah"),
        h("label", { class: "check" }, photos, "Izinkan /foto (gambar kamera dikirim ke Telegram)"),
        h("div", { class: "grid cols-2" },
          field("Laporan harian otomatis (jam)", daily, "kosongkan untuk mematikan; dikirim ke chat id notifikasi"),
          field("Chat id tambahan yang boleh bertanya", extra, "mis. HP rekan kerja; cari id-nya lewat tombol Cari chat id")),
        h("details", {}, h("summary", { class: "small" }, "Daftar perintah"),
          h("ul", { class: "small" }, b.commands.map(c => h("li", {}, h("code", {}, `/${c.command}`), ` — ${c.description}`)))),
        h("div", { class: "row" }, save));
    };
    draw();
    return panel("Telegram Command Center (bot perintah)", box);
  }

  function webhookPanel(s) {
    const w = s.channels.webhook, d = s.delivery.webhook;
    const url = h("input", { type: "password", autocomplete: "off", placeholder: w.url_set ? `tersimpan: ${w.url_hint} — tempel untuk mengganti` : "https://…", maxlength: 2048 });
    const secret = h("input", { type: "password", autocomplete: "off", placeholder: "signing secret (opsional, min. 16 karakter)", maxlength: 256 });
    const enabled = h("input", { type: "checkbox", checked: w.enabled }), sev = sevSelect(w.min_severity);
    const cats = categoriesPicker(w.categories, s.categories);
    const saveUrl = h("button", { onclick: () => busy(saveUrl, async () => {
      const body = { url: url.value.trim() };
      if (secret.value) body.signing_secret = secret.value;
      const r = await api("/api/notifications/channels/webhook", { method: "PUT", body });
      url.value = secret.value = ""; toast(`Webhook disimpan terenkripsi (${r.url_hint}${r.signed ? ", ditandatangani" : ""})`, "ok"); loadSettings();
    }) }, "Simpan URL");
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api("/api/notifications/settings", { method: "PUT", body: { channels: { webhook: {
        enabled: enabled.checked, min_severity: sev.value, categories: cats.value() } } } });
      toast("Kanal webhook disimpan", "ok"); loadSettings();
    }) }, "Simpan");
    const test = h("button", { onclick: () => busy(test, async () => {
      const r = await api("/api/notifications/channels/webhook/test", { method: "POST" });
      toast(r.ok ? `Webhook menjawab ${r.detail}` : `Gagal: ${r.detail}`, r.ok ? "ok" : "bad", 8000);
    }) }, "Kirim tes");
    const del = h("button", { class: "danger", disabled: !w.url_set, onclick: () => busy(del, async () => {
      if (!await confirmDialog("Hapus URL webhook dan signing secret dari NEXUS?")) return;
      await api("/api/notifications/channels/webhook", { method: "DELETE" }); toast("Webhook dihapus", "ok"); loadSettings();
    }) }, "Hapus");
    return panel("Webhook (layanan lain)",
      h("p", { class: "faint small" }, "POST JSON ke layanan Anda (mis. ntfy/Gotify di LAN, Slack/Discord/Matrix bridge). https:// wajib, kecuali ke alamat IP privat/VPN. ",
        "URL disimpan terenkripsi karena sering berisi token; hanya host yang ditampilkan. Dengan signing secret, header ",
        h("code", {}, "X-Nexus-Signature"), " = sha256 HMAC dari ", h("code", {}, "<X-Nexus-Timestamp>.<body>"), ". Redirect tidak diikuti."),
      h("div", { class: "toolbar" }, badge(w.url_set ? "ok" : "not-configured", w.url_set ? `URL: ${w.url_hint}` : "URL belum diisi"),
        w.url_set ? badge(w.signing_secret_set ? "ok" : "off", w.signing_secret_set ? "ditandatangani" : "tanpa tanda tangan") : null,
        badge(w.enabled ? "ok" : "off", w.enabled ? "aktif" : "nonaktif"),
        h("span", { class: "muted small" }, `terkirim ${d.sent} · gagal ${d.failed} · antre ${d.pending}`)),
      h("div", { class: "toolbar" }, url, secret, saveUrl, del),
      h("div", { class: "grid cols-2" }, field("Tingkat yang dikirim", sev), field("Kategori yang dikirim", cats.el)),
      h("label", { class: "check" }, enabled, "Aktifkan pengiriman webhook"),
      h("div", { class: "row" }, test, save));
  }

  function emailPanel(s) {
    const e = s.channels.email, d = s.delivery.email || { sent: 0, failed: 0, pending: 0 };
    const host = h("input", { value: e.smtp_host, placeholder: "smtp.contoh.id", maxlength: 253 });
    const port = h("input", { type: "number", min: 1, max: 65535, value: e.smtp_port });
    const security = h("select", {}, [["starttls", "STARTTLS (port 587)"], ["ssl", "SSL/TLS (port 465)"], ["none", "tanpa TLS (hanya relay IP privat)"]]
      .map(([v, l]) => h("option", { value: v, selected: e.security === v }, l)));
    const user = h("input", { value: e.username, placeholder: "kosongkan bila tanpa login", maxlength: 254, autocomplete: "off" });
    const from = h("input", { value: e.from_addr, placeholder: "nexus@contoh.id", maxlength: 254 });
    const to = h("input", { value: e.to.join(", "), placeholder: "admin@contoh.id, rekan@contoh.id", maxlength: 1000 });
    const pass = h("input", { type: "password", autocomplete: "new-password", placeholder: e.password_set ? "tersimpan — isi untuk mengganti" : "password SMTP / app password", maxlength: 2048 });
    const enabled = h("input", { type: "checkbox", checked: e.enabled }), sev = sevSelect(e.min_severity);
    const cats = categoriesPicker(e.categories, s.categories);
    const savePass = h("button", { onclick: () => busy(savePass, async () => {
      if (!pass.value) { toast("Isi password dulu", "warn"); return; }
      await api("/api/notifications/channels/email/password", { method: "PUT", body: { value: pass.value } });
      pass.value = ""; toast("Password SMTP disimpan terenkripsi", "ok"); loadSettings();
    }) }, "Simpan password");
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api("/api/notifications/settings", { method: "PUT", body: { channels: { email: {
        enabled: enabled.checked, min_severity: sev.value, categories: cats.value(), smtp_host: host.value.trim(),
        smtp_port: Number(port.value), security: security.value, username: user.value.trim(), from_addr: from.value.trim(),
        to: to.value.split(/[,;\s]+/).map(x => x.trim()).filter(Boolean) } } } });
      toast("Kanal e-mail disimpan", "ok"); loadSettings();
    }) }, "Simpan");
    const test = h("button", { onclick: () => busy(test, async () => {
      const r = await api("/api/notifications/channels/email/test", { method: "POST" });
      toast(r.ok ? `E-mail ${r.detail}` : `Gagal: ${r.detail}`, r.ok ? "ok" : "bad", 8000);
    }) }, "Kirim tes");
    const del = h("button", { class: "danger", disabled: !e.password_set, onclick: () => busy(del, async () => {
      if (!await confirmDialog("Hapus password SMTP dari NEXUS dan matikan kanal e-mail?")) return;
      await api("/api/notifications/channels/email", { method: "DELETE" }); toast("Password SMTP dihapus", "ok"); loadSettings();
    }) }, "Hapus password");
    return panel("E-mail (SMTP)",
      h("p", { class: "faint small" }, "Kirim notifikasi lewat server SMTP Anda (mis. Gmail/Workspace dengan app password, atau relay kantor). ",
        "Sertifikat TLS diverifikasi; tanpa TLS hanya diizinkan ke relay di IP privat. Password disimpan terenkripsi dan tidak pernah ditampilkan lagi."),
      h("div", { class: "toolbar" }, badge(e.smtp_host ? "ok" : "not-configured", e.smtp_host ? `SMTP: ${e.smtp_host}:${e.smtp_port}` : "SMTP belum diisi"),
        badge(e.password_set ? "ok" : "off", e.password_set ? "password tersimpan" : "tanpa password"),
        badge(e.enabled ? "ok" : "off", e.enabled ? "aktif" : "nonaktif"),
        h("span", { class: "muted small" }, `terkirim ${d.sent} · gagal ${d.failed} · antre ${d.pending}`)),
      h("div", { class: "grid cols-2" },
        field("Server SMTP", host), field("Port", port), field("Keamanan", security), field("Username", user),
        field("Pengirim (From)", from), field("Penerima", to, "maks. 10 alamat, pisahkan dengan koma")),
      h("div", { class: "toolbar" }, pass, savePass, del),
      h("div", { class: "grid cols-2" }, field("Tingkat yang dikirim", sev), field("Kategori yang dikirim", cats.el)),
      h("label", { class: "check" }, enabled, "Aktifkan pengiriman e-mail"),
      h("div", { class: "row" }, test, save));
  }

  async function loadLog() {
    try {
      const rows = await api("/api/notifications/deliveries", { query: { limit: 100 } });
      clear(logBox, panel("Log pengiriman eksternal",
        h("p", { class: "faint small" }, "Gagal sementara (timeout, HTTP 429/5xx) dicoba ulang dengan jeda bertambah, maksimal 6 kali. Lebih dari 3 notifikasi sekaligus dikirim sebagai satu ringkasan; maksimal 20 pesan per menit per kanal."),
        table([
          { key: "created_at", label: "Dibuat", render: r => h("span", { class: "nowrap" }, dt(r.created_at)) },
          { key: "channel", label: "Kanal" },
          { key: "title", label: "Notifikasi", render: r => h("span", {}, badge(r.severity, SEV_TEXT[r.severity]), " ", r.title) },
          { key: "status", label: "Status", render: r => badge(r.status, { sent: "terkirim", failed: "gagal", pending: "antre" }[r.status]) },
          { key: "attempts", label: "Percobaan", class: "right" },
          { key: "last_error", label: "Keterangan", render: r => h("span", { class: "small wrap" },
            r.status === "sent" ? `terkirim ${dt(r.sent_at)}` : r.last_error || (r.status === "pending" ? `berikutnya ${dt(r.next_attempt)}` : "—")) },
        ], rows, { empty: "Belum ada pengiriman. Aktifkan Telegram, webhook atau e-mail di tab Aturan & kanal." })));
    } catch (e) { clear(logBox, notice(e.message, "bad")); }
  }

  await load();
  const unsub = subscribe("notification.", m => {
    if (m.topic === "notification.new" && matches(m.payload)) {
      listBox.querySelector(".empty")?.remove();
      listBox.prepend(item(m.payload));
      loadSummary();
    } else if (m.topic === "notification.repeat") {
      const old = listBox.querySelector(`[data-id="${Number(m.payload.id)}"]`);
      if (old) { old.remove(); if (matches(m.payload)) listBox.prepend(item(m.payload)); loadSummary(); } else load();
    } else if (m.topic === "notification.read") load();
  });
  return () => unsub();
}
