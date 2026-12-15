import { h, clear, api, busy, dt, ago, badge, panel, pageHead, modal, confirmDialog, toast, table, kv, state, can, notice } from "../core.js";

export async function render(root) {
  const sessBox = h("div"), tokBox = h("div"), histBox = h("div");
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const nw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const nw2 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const pwBtn = h("button", { class: "primary", type: "submit" }, "Ganti password");
  const pwForm = h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(pwBtn, async () => {
    if (nw.value !== nw2.value) throw new Error("Konfirmasi password tidak sama");
    await api("/api/auth/password", { method: "POST", body: { current_password: cur.value, new_password: nw.value } });
    cur.value = nw.value = nw2.value = "";
    const me = await api("/api/auth/me"); state.csrf = me.csrf_token;
    toast("Password diganti. Sesi lain telah dicabut.", "ok"); loadSessions();
  }); } }, h("label", { class: "field" }, "Password saat ini", cur), h("label", { class: "field" }, "Password baru (12–256 karakter, tidak memuat username)", nw),
    h("label", { class: "field" }, "Ulangi password baru", nw2), h("div", { class: "row" }, pwBtn));
  const newTok = h("button", { class: "primary small", onclick: () => tokenForm() }, "Buat token");
  const tfBox = h("div");
  clear(root, pageHead("Settings & Akun"),
    h("div", { class: "grid cols-2" },
      panel("Akun", kv([["Username", state.user.username], ["Peran", state.user.role], ["Metode login", state.user.auth === "token" ? "token API" : "sesi browser"],
        ["Izin", state.user.permissions.join(", ")]])),
      state.user.auth === "session" ? panel("Ganti password", pwForm) : panel("Ganti password", h("p", { class: "muted" }, "Hanya dari sesi browser."))),
    state.user.auth === "session" ? panel("Login 2 langkah (2FA)", tfBox) : null,
    panel("Sesi aktif saya", sessBox),
    h("section", { class: "panel" }, h("h2", {}, "Token API", h("span", { class: "actions" }, newTok)),
      h("p", { class: "faint small" }, "Untuk skrip atau klien non-browser (header Authorization: Bearer). Token hanya ditampilkan sekali, disimpan dalam bentuk hash."), tokBox),
    panel("Riwayat login saya", histBox),
    panel("Pengaturan sistem", h("p", { class: "muted small" }, "Pengaturan server (interval scan, batas stream CCTV, kebijakan sesi, remote access) ada di ",
      h("code", {}, "config/nexus.yaml"), " dan halaman Remote Access Center. Perubahan file konfigurasi berlaku setelah NEXUS di-restart.")));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  async function loadSessions() {
    const ss = await api("/api/auth/sessions");
    clear(sessBox, table([
      { key: "client_ip", label: "IP", render: s => h("span", {}, s.client_ip || "—", s.current ? h("span", { class: "badge plain" }, "sesi ini") : null) },
      { key: "user_agent", label: "Perangkat", render: s => h("span", { class: "small wrap" }, s.user_agent || "—") },
      { key: "created_at", label: "Masuk", render: s => dt(s.created_at), class: "hide-sm" },
      { key: "last_seen", label: "Aktif", render: s => ago(s.last_seen) },
      { key: "id", label: "", render: s => s.current ? "" : h("button", { class: "small danger", onclick: ev => busy(ev.currentTarget, async () => {
        await api(`/api/auth/sessions/${s.id}`, { method: "DELETE" }); toast("Sesi dicabut", "ok"); loadSessions(); }) }, "Cabut") },
    ], ss));
  }
  async function loadTokens() {
    const ts = await api("/api/auth/tokens");
    clear(tokBox, table([
      { key: "name", label: "Nama" }, { key: "prefix", label: "Awalan", render: t => h("code", {}, `${t.prefix}…`) },
      { key: "role", label: "Peran" },
      { key: "expires_at", label: "Kedaluwarsa", render: t => t.expires_at ? dt(t.expires_at) : "tidak" },
      { key: "last_used", label: "Terakhir dipakai", render: t => t.last_used ? `${ago(t.last_used)} (${t.last_ip || "?"})` : "belum" },
      { key: "revoked", label: "Status", render: t => t.revoked ? badge("off", "dicabut") : badge("ok", "aktif") },
      { key: "id", label: "", render: t => t.revoked ? "" : h("button", { class: "small danger", onclick: ev => busy(ev.currentTarget, async () => {
        if (!await confirmDialog(`Cabut token "${t.name}"? Klien yang memakainya langsung kehilangan akses.`)) return;
        await api(`/api/auth/tokens/${t.id}`, { method: "DELETE" }); loadTokens(); }) }, "Cabut") },
    ], ts, { empty: "Belum ada token" }));
  }
  async function loadHistory() {
    const rows = await api("/api/auth/login-history", { query: { limit: 30 } });
    clear(histBox, table([
      { key: "ts", label: "Waktu", render: r => dt(r.ts) }, { key: "success", label: "Hasil", render: r => r.success ? badge("ok", "berhasil") : badge("bad", r.reason || "gagal") },
      { key: "client_ip", label: "IP" }, { key: "user_agent", label: "Perangkat", render: r => h("span", { class: "small wrap" }, r.user_agent || "—"), class: "hide-sm" },
    ], rows));
  }
  function tokenForm() {
    const name = h("input", { required: true, maxlength: 64, placeholder: "mis. skrip-backup" });
    const roles = ["viewer", "operator", "admin"].filter(r => ["viewer", "operator", "admin"].indexOf(r) <= ["viewer", "operator", "admin"].indexOf(state.user.role));
    const role = h("select", {}, roles.map(r => h("option", { value: r }, r)));
    const days = h("select", {}, [["30", "30 hari"], ["90", "90 hari"], ["365", "1 tahun"], ["0", "tanpa kedaluwarsa"]].map(([v, t]) => h("option", { value: v, selected: v === "90" }, t)));
    const out = h("div");
    const save = h("button", { class: "primary", type: "submit" }, "Buat");
    modal("Token API baru", h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(save, async () => {
      const r = await api("/api/auth/tokens", { method: "POST", body: { name: name.value.trim(), role: role.value, days: Number(days.value) } });
      save.disabled = true;
      clear(out, h("p", { class: "small" }, "Salin token ini sekarang — tidak akan ditampilkan lagi:"), h("div", { class: "secret-once" }, r.token));
      loadTokens();
    }); } }, h("label", { class: "field" }, "Nama", name), h("label", { class: "field" }, "Peran (tidak bisa melebihi peran Anda)", role),
      h("label", { class: "field" }, "Masa berlaku", days), h("div", { class: "row" }, save), out));
  }
  // ---------------------------------------------------------------- two-factor authentication
  const TF_MSG = [[/password is incorrect/, "Password salah."], [/password or code is incorrect/, "Password atau kode salah."],
    [/code is not correct/, "Kode salah. Pastikan jam HP otomatis (sinkron) lalu ketik kode terbaru."],
    [/expired after 15 minutes|no pending setup/, "Waktu pengaturan habis (15 menit). Tutup lalu mulai lagi."],
    [/already enabled/, "2FA sudah aktif."]];
  const tfApi = (path, opts) => api(path, opts).catch(e => {
    const hit = TF_MSG.find(([re]) => re.test(e.message || ""));
    if (hit) e.message = hit[1];
    throw e;
  });
  async function loadTwoFactor() {
    if (state.user.auth !== "session") return;
    const st = await api("/api/auth/2fa");
    if (!st.enabled) {
      clear(tfBox,
        h("p", {}, badge("warn", "belum aktif"), " Akun ini hanya dilindungi password."),
        h("p", { class: "muted small" }, "Dengan 2FA, login juga meminta kode 6 angka dari aplikasi authenticator di HP (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS…). ",
          "Password yang bocor saja tidak cukup untuk masuk. Sangat disarankan untuk akun admin, terutama bila NEXUS diakses dari luar (Tailscale/Cloudflare)."),
        h("div", { class: "row" }, h("button", { class: "primary", onclick: setupTwoFactor }, "Aktifkan 2FA")));
      return;
    }
    const low = st.recovery_codes_left <= 3;
    clear(tfBox,
      h("p", {}, badge("ok", "aktif"), ` sejak ${dt(st.enabled_at)}`),
      h("p", { class: low ? "err small" : "muted small" }, `Kode cadangan tersisa: ${st.recovery_codes_left} dari 10.`, low ? " Buat kode baru sekarang." : ""),
      h("div", { class: "toolbar" },
        h("button", { onclick: () => confirmTwoFactor("Buat kode cadangan baru", "Kode cadangan lama langsung tidak berlaku.", "/api/auth/2fa/recovery-codes",
          r => showRecoveryCodes(r.recovery_codes)) }, "Buat kode cadangan baru"),
        h("button", { class: "danger", onclick: () => confirmTwoFactor("Nonaktifkan 2FA", "Login kembali hanya memakai password.", "/api/auth/2fa/disable",
          () => toast("2FA dinonaktifkan", "warn")) }, "Nonaktifkan 2FA")));
  }

  function setupTwoFactor() {
    const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
    const next = h("button", { class: "primary", type: "submit" }, "Lanjut");
    const body = h("div");
    const m = modal("Aktifkan 2FA", body, { onClose: () => loadTwoFactor() });
    clear(body, h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(next, async () => {
      const s = await tfApi("/api/auth/2fa/setup", { method: "POST", body: { password: pw.value } });
      pw.value = "";
      step2(s);
    }); } }, h("p", { class: "small muted" }, "Langkah 1 dari 3 — konfirmasi password Anda."),
      h("label", { class: "field" }, "Password saat ini", pw), h("div", { class: "row" }, next)));
    pw.focus();

    function step2(s) {
      const svg = new DOMParser().parseFromString(s.qr_svg, "image/svg+xml").documentElement;
      const code = h("input", { required: true, autocomplete: "one-time-code", inputmode: "numeric", maxlength: 7, pattern: "[0-9 ]{6,7}", class: "otp-input", "aria-label": "Kode 6 angka" });
      const ok = h("button", { class: "primary", type: "submit" }, "Aktifkan");
      clear(body, h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(ok, async () => {
        const r = await tfApi("/api/auth/2fa/enable", { method: "POST", body: { code: code.value.trim() } });
        showRecoveryCodes(r.recovery_codes, m);
      }); } },
        h("p", { class: "small muted" }, "Langkah 2 dari 3 — pindai kode QR ini dengan aplikasi authenticator di HP, lalu ketik kode 6 angka yang muncul."),
        h("div", { class: "tf-setup" }, h("div", { class: "tf-qr" }, document.importNode(svg, true)),
          h("div", { class: "tf-manual" }, h("p", { class: "small" }, "Tidak bisa memindai? Tambahkan akun secara manual:"),
            kv([["Akun", state.user.username], ["Kunci", h("code", { class: "tf-secret" }, s.secret.match(/.{1,4}/g).join(" "))], ["Jenis", "berbasis waktu (TOTP), 6 angka, 30 detik"]]),
            h("p", { class: "faint small" }, "Kunci ini rahasia: jangan difoto atau dikirim lewat chat. Berlaku 15 menit untuk diselesaikan."))),
        h("label", { class: "field" }, "Kode 6 angka dari aplikasi", code), h("div", { class: "row" }, ok)));
      code.focus();
    }
  }

  function showRecoveryCodes(codes, existing) {
    const text = `Kode cadangan 2FA NEXUS — ${state.user.username}\nDibuat ${new Date().toLocaleString("id-ID")}\nSetiap kode hanya bisa dipakai sekali.\n\n${codes.join("\n")}\n`;
    const done = h("input", { type: "checkbox" });
    const close = h("button", { class: "primary", disabled: true }, "Selesai");
    done.onchange = () => { close.disabled = !done.checked; };
    const content = h("div", { class: "form" },
      notice("2FA aktif. Simpan 10 kode cadangan ini di tempat aman (cetak, atau simpan di pengelola password). Kode ini dipakai bila HP hilang. Kode hanya ditampilkan sekali.", "ok"),
      h("ol", { class: "tf-codes" }, codes.map(c => h("li", {}, h("code", {}, c)))),
      h("div", { class: "toolbar" },
        h("button", { onclick: async ev => {
          try { await navigator.clipboard.writeText(text); toast("Kode disalin", "ok"); }
          catch { const r = document.createRange(); r.selectNodeContents(ev.currentTarget.closest(".form").querySelector(".tf-codes")); getSelection().removeAllRanges(); getSelection().addRange(r); toast("Tekan Ctrl+C untuk menyalin", "info"); }
        } }, "Salin"),
        h("button", { onclick: () => {
          const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
          const a = h("a", { href: url, download: `nexus-2fa-kode-cadangan-${state.user.username}.txt`, hidden: true });
          document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
        } }, "Unduh .txt"),
        h("button", { onclick: () => print() }, "Cetak")),
      h("label", { class: "check" }, done, "Saya sudah menyimpan kode cadangan"),
      h("div", { class: "row" }, close));
    let m;
    if (existing) { clear(existing.el.querySelector(".content"), content); m = existing; }
    else m = modal("Kode cadangan 2FA", content, { onClose: () => loadTwoFactor() });
    close.onclick = () => { m.close(); loadTwoFactor(); };
  }

  function confirmTwoFactor(title, warning, path, after) {
    const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
    const code = h("input", { required: true, autocomplete: "one-time-code", maxlength: 20, placeholder: "kode 6 angka atau kode cadangan" });
    const go = h("button", { class: "danger", type: "submit" }, title);
    const m = modal(title, h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(go, async () => {
      const r = await tfApi(path, { method: "POST", body: { password: pw.value, code: code.value.trim() } });
      pw.value = ""; m.close(); after(r); loadTwoFactor();
    }); } }, notice(warning, "warn"), h("label", { class: "field" }, "Password saat ini", pw),
      h("label", { class: "field" }, "Kode dari aplikasi authenticator", code), h("div", { class: "row" }, go)));
    pw.focus();
  }

  const run = fn => fn().catch(e => e.status !== 401 && toast(e.message, "bad"));
  await Promise.all([loadSessions, loadTokens, loadHistory, loadTwoFactor].map(run));
}
