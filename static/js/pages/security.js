import { h, clear, api, can, busy, dt, ago, badge, panel, pageHead, modal, confirmDialog, toast, notice, table, stat,
         downloadCsv, state, debounce } from "../core.js";

export async function render(root, { subscribe }) {
  const sumBox = h("div", { class: "grid cards" }), usersBox = h("div"), auditBox = h("div"), loginBox = h("div");
  const addUser = can("users.manage") ? h("button", { class: "primary small", onclick: () => userForm() }, "Tambah user") : null;
  const audit = { action: "", hours: "", limit: 100, offset: 0 };
  const actionIn = h("input", { type: "search", placeholder: "Filter aksi (mis. auth.login, camera.)", maxlength: 64,
    oninput: debounce(() => { audit.action = actionIn.value.trim(); audit.offset = 0; loadAudit(); }, 400) });
  const hoursSel = h("select", { "aria-label": "Periode", onchange: e => { audit.hours = e.target.value; audit.offset = 0; loadAudit(); } },
    [["", "Semua waktu"], ["1", "1 jam"], ["24", "24 jam"], ["168", "7 hari"], ["720", "30 hari"]].map(([v, t]) => h("option", { value: v }, t)));
  const auditExport = h("button", { class: "small", onclick: () => busy(auditExport, exportAudit) }, "Export CSV");
  clear(root, pageHead("Security Center"), sumBox,
    can("users.manage") ? h("section", { class: "panel" }, h("h2", {}, "Pengguna", h("span", { class: "actions" }, addUser)), usersBox) : null,
    h("section", { class: "panel" }, h("h2", {}, "Audit log", h("span", { class: "actions" }, auditExport)),
      h("div", { class: "toolbar" }, actionIn, hoursSel), auditBox),
    panel("Riwayat login (semua pengguna)", loginBox));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  async function loadSummary() {
    const s = await api("/api/security/summary");
    const failed = Object.entries(s.failed_logins_24h_by_ip || {});
    clear(sumBox,
      stat("Pengguna", String(s.users), `${s.admins} administrator`),
      stat("Sesi aktif", String(s.active_sessions), "semua pengguna"),
      stat("Akun terkunci", String(s.locked_accounts.length), s.locked_accounts.join(", ") || "tidak ada"),
      stat("Login gagal 24 jam", String(failed.reduce((a, [, n]) => a + n, 0)), failed.map(([ip, n]) => `${ip}: ${n}`).join(" · ") || "tidak ada"),
      h("div", { class: "panel small muted" }, s.network_vs_app_auth));
  }
  async function loadUsers() {
    const users = await api("/api/users");
    clear(usersBox, table([
      { key: "username", label: "Username", sort: true, render: u => h("span", {}, u.username, u.id === state.user.id ? h("span", { class: "faint" }, " (Anda)") : null) },
      { key: "role", label: "Peran", sort: true },
      { key: "is_active", label: "Status", render: u => !u.is_active ? badge("off", "nonaktif") : u.locked ? badge("bad", "terkunci") : badge("ok", "aktif") },
      { key: "two_factor", label: "2FA", render: u => u.two_factor ? badge("ok", "aktif") : h("span", { class: "faint" }, "tidak") },
      { key: "must_change_password", label: "Wajib ganti PW", render: u => u.must_change_password ? "ya" : "" , class: "hide-sm" },
      { key: "last_login", label: "Login terakhir", render: u => u.last_login ? ago(u.last_login) : "belum pernah", sort: true },
      { key: "id", label: "", render: u => h("button", { class: "small", onclick: () => userDetail(u) }, "Kelola") },
    ], users));
  }
  function userForm() {
    const name = h("input", { required: true, minlength: 3, maxlength: 32, autocomplete: "off", pattern: "[A-Za-z0-9_.\\-]{3,32}" });
    const pw = h("input", { type: "password", required: true, minlength: 12, autocomplete: "new-password" });
    const role = h("select", {}, ["viewer", "operator", "admin"].map(r => h("option", { value: r }, r)));
    const must = h("input", { type: "checkbox", checked: true });
    const save = h("button", { class: "primary", type: "submit" }, "Buat");
    const m = modal("Tambah pengguna", h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(save, async () => {
      await api("/api/users", { method: "POST", body: { username: name.value.trim(), password: pw.value, role: role.value, must_change_password: must.checked } });
      pw.value = ""; toast("Pengguna dibuat", "ok"); m.close(); loadUsers(); loadSummary();
    }); } }, h("label", { class: "field" }, "Username (3–32: huruf, angka, _ . -)", name), h("label", { class: "field" }, "Password awal (min. 12 karakter)", pw),
      h("label", { class: "field" }, "Peran", role), h("label", { class: "check" }, must, "Wajib ganti password saat login pertama"),
      h("p", { class: "faint small" }, "viewer: hanya melihat (termasuk CCTV) · operator: + scan, kelola perangkat & kamera · admin: semua termasuk pengguna & remote access."),
      h("div", { class: "row" }, save)));
  }
  async function userDetail(u) {
    const self = u.id === state.user.id;
    const role = h("select", { disabled: self }, ["viewer", "operator", "admin"].map(r => h("option", { value: r, selected: r === u.role }, r)));
    const saveRole = h("button", { disabled: self, onclick: () => busy(saveRole, async () => {
      await api(`/api/users/${u.id}`, { method: "PATCH", body: { role: role.value } }); toast("Peran diubah (sesi & token pengguna dicabut)", "ok"); m.close(); loadUsers();
    }) }, "Simpan peran");
    const toggle = h("button", { disabled: self, class: u.is_active ? "danger" : "", onclick: () => busy(toggle, async () => {
      await api(`/api/users/${u.id}`, { method: "PATCH", body: { is_active: !u.is_active } }); toast(u.is_active ? "Pengguna dinonaktifkan" : "Pengguna diaktifkan", "ok"); m.close(); loadUsers(); loadSummary();
    }) }, u.is_active ? "Nonaktifkan" : "Aktifkan");
    const unlock = u.locked ? h("button", { onclick: () => busy(unlock, async () => {
      await api(`/api/users/${u.id}`, { method: "PATCH", body: { unlock: true } }); toast("Akun dibuka", "ok"); m.close(); loadUsers(); loadSummary();
    }) }, "Buka kunci") : null;
    const npw = h("input", { type: "password", minlength: 12, autocomplete: "new-password", placeholder: "password sementara baru" });
    const reset = h("button", { onclick: () => busy(reset, async () => {
      await api(`/api/users/${u.id}/password`, { method: "POST", body: { new_password: npw.value } }); npw.value = "";
      toast("Password direset; pengguna wajib menggantinya saat login", "ok");
    }) }, "Reset password");
    const tfReset = u.two_factor && !self ? h("button", { class: "danger", onclick: () => busy(tfReset, async () => {
      if (!await confirmDialog(`Hapus 2FA ${u.username}? Pakai ini bila HP dan kode cadangannya hilang. Login berikutnya cukup dengan password; minta pengguna segera mengaktifkan 2FA lagi.`)) return;
      await api(`/api/users/${u.id}/2fa`, { method: "DELETE" }); toast("2FA pengguna dihapus", "ok"); m.close(); loadUsers();
    }) }, "Reset 2FA") : null;
    const del = h("button", { class: "danger", disabled: self, onclick: () => busy(del, async () => {
      if (!await confirmDialog(`Hapus pengguna ${u.username}? Semua sesi dan token API-nya dicabut.`)) return;
      await api(`/api/users/${u.id}`, { method: "DELETE" }); toast("Pengguna dihapus", "ok"); m.close(); loadUsers(); loadSummary();
    }) }, "Hapus");
    const sessBox = h("div");
    const loadSess = async () => {
      const ss = await api(`/api/users/${u.id}/sessions`);
      clear(sessBox, table([
        { key: "client_ip", label: "IP" }, { key: "user_agent", label: "Perangkat", render: s => h("span", { class: "small wrap" }, s.user_agent || "—") },
        { key: "last_seen", label: "Aktif", render: s => ago(s.last_seen) }, { key: "expires_at", label: "Berakhir", render: s => dt(s.expires_at), class: "hide-sm" },
        { key: "id", label: "", render: s => h("button", { class: "small danger", onclick: ev => busy(ev.currentTarget, async () => {
          await api(`/api/users/${u.id}/sessions/${s.id}`, { method: "DELETE" }); loadSess(); }) }, "Cabut") },
      ], ss, { empty: "Tidak ada sesi aktif" }));
    };
    const m = modal(`Pengguna — ${u.username}`, [
      self ? notice("Anda tidak dapat menurunkan peran, menonaktifkan, atau menghapus akun Anda sendiri.", "warn") : null,
      h("div", { class: "toolbar" }, h("label", { class: "field" }, "Peran", role), saveRole, toggle, unlock, del),
      h("div", { class: "toolbar" }, npw, reset, tfReset),
      h("p", { class: "faint small" }, u.two_factor ? "2FA aktif untuk pengguna ini." : "Pengguna ini belum memakai 2FA (diaktifkan sendiri di Settings & Akun)."),
      h("h3", {}, "Sesi aktif"), sessBox], { wide: true });
    loadSess().catch(e => toast(e.message, "bad"));
  }
  let lastAudit = [];
  async function loadAudit() {
    const rows = await api("/api/security/audit", { query: { action: audit.action || undefined, hours: audit.hours || undefined, limit: audit.limit, offset: audit.offset } });
    lastAudit = rows;
    clear(auditBox, table([
      { key: "ts", label: "Waktu", render: a => h("span", { class: "nowrap" }, dt(a.ts)) },
      { key: "username", label: "Pengguna", render: a => a.username || h("span", { class: "faint" }, "sistem") },
      { key: "action", label: "Aksi", render: a => h("code", {}, a.action) },
      { key: "target", label: "Target", render: a => h("span", { class: "wrap" }, a.target || "—") },
      { key: "success", label: "Hasil", render: a => a.success ? badge("ok", "sukses") : badge("bad", "gagal") },
      { key: "client_ip", label: "IP", render: a => a.client_ip || "—", class: "hide-sm" },
      { key: "detail", label: "Detail", render: a => h("span", { class: "small wrap faint" }, a.detail || ""), class: "hide-sm" },
    ], rows, { empty: "Tidak ada entri" }),
      h("div", { class: "pager" },
        h("button", { disabled: audit.offset === 0, onclick: () => { audit.offset = Math.max(0, audit.offset - audit.limit); loadAudit(); } }, "‹ Lebih baru"),
        h("span", { class: "muted small" }, `entri ${audit.offset + 1}–${audit.offset + rows.length}`),
        h("button", { disabled: rows.length < audit.limit, onclick: () => { audit.offset += audit.limit; loadAudit(); } }, "Lebih lama ›")));
  }
  async function exportAudit() {
    const rows = await api("/api/security/audit", { query: { action: audit.action || undefined, hours: audit.hours || undefined, limit: 1000 } });
    downloadCsv(`nexus-audit-${new Date().toISOString().slice(0, 10)}.csv`, [
      { label: "Waktu", value: a => dt(a.ts) }, { key: "username", label: "Pengguna" }, { key: "action", label: "Aksi" }, { key: "target", label: "Target" },
      { label: "Hasil", value: a => a.success ? "sukses" : "gagal" }, { key: "client_ip", label: "IP" }, { key: "detail", label: "Detail" }], rows);
  }
  async function loadLogins() {
    const rows = await api("/api/security/login-history", { query: { limit: 100 } });
    clear(loginBox, table([
      { key: "ts", label: "Waktu", render: r => h("span", { class: "nowrap" }, dt(r.ts)) }, { key: "username", label: "Username" },
      { key: "success", label: "Hasil", render: r => r.success ? badge("ok", "berhasil") : badge("bad", r.reason || "gagal") },
      { key: "client_ip", label: "IP" }, { key: "user_agent", label: "Perangkat", render: r => h("span", { class: "small wrap" }, r.user_agent || "—"), class: "hide-sm" },
    ], rows, { empty: "Belum ada percobaan login" }));
  }
  const run = fn => fn().catch(e => e.status !== 401 && toast(e.message, "bad"));
  await Promise.all([loadSummary, can("users.manage") ? loadUsers : async () => {}, loadAudit, loadLogins].map(run));
  const refresh = debounce(() => { run(loadSummary); run(loadLogins); if (audit.offset === 0) run(loadAudit); }, 1500);
  const unsub = subscribe("security.", refresh);
  return () => unsub();
}
