// Firewall Management (spec section 7): rules are drafts until an administrator applies them; every applied change
// must be confirmed within the helper's timeout or it is rolled back automatically.
import { h, clear, api, can, busy, dt, badge, pageHead, panel, notice, toast, confirmDialog, modal, table } from "../core.js";

const DIR_TEXT = { in: "Akses ke server", both: "Putus total" };
const DIR_HELP = {
  in: "Perangkat tidak bisa membuka koneksi ke server ini (SSH, layanan di server). Pemantauan NEXUS ke perangkat tetap jalan.",
  both: "Semua lalu lintas antara perangkat dan server diputus, termasuk ping/pemantauan, live view kamera dan rekaman.",
};
const TYPE_TEXT = { mac: "MAC", ip: "IP", cidr: "Jaringan" };
const ACTION_TEXT = { block: "Blokir", allow: "Izinkan (pengecualian)" };
const HIST_TEXT = {
  "firewall.rule_create": "Aturan dibuat", "firewall.rule_update": "Aturan diubah", "firewall.rule_delete": "Aturan dihapus",
  "firewall.apply": "Diterapkan (menunggu konfirmasi)", "firewall.confirm": "Dikonfirmasi", "firewall.rollback": "Dibatalkan (rollback)",
};

export async function render(root, { subscribe }) {
  const admin = can("firewall.manage");
  const statusBox = h("div"), rulesBox = h("div"), histBox = h("div"), pendingBox = h("div");
  let st = null, data = { rules: [], warnings: [] }, devices = [], countdown = null, stopped = false;

  const addBtn = admin ? h("button", { class: "primary", onclick: () => editRule() }, "Tambah aturan") : null;
  const applyBtn = admin ? h("button", { onclick: () => busy(applyBtn, applyChanges) }, "Terapkan perubahan") : null;
  clear(root, pageHead("Firewall Management", addBtn, applyBtn),
    notice("Server NEXUS bukan gateway jaringan: blokir di sini hanya berlaku untuk lalu lintas antara perangkat dan server ini " +
      "(dashboard, SSH, layanan di server). Internet perangkat tidak terputus — untuk itu gunakan MAC filter di router ZTE F670 (192.168.1.1).", "warn"),
    pendingBox, statusBox, rulesBox, histBox);

  async function load() {
    try {
      [st, data] = await Promise.all([api("/api/firewall/status"), api("/api/firewall/rules")]);
      if (admin && !devices.length) devices = await api("/api/devices", { query: { per_page: 500 } }).then(r => r.items || r).catch(() => []);
      drawStatus(); drawRules(); drawPending();
      clear(histBox, panel("Riwayat perubahan firewall", historyTable(await api("/api/firewall/history"))));
    } catch (e) { if (e.status !== 401) clear(statusBox, notice(e.message, "bad")); }
  }

  function drawStatus() {
    if (!st.installed || !st.available) {
      clear(statusBox, panel("Status",
        h("div", { class: "toolbar" }, badge("not-configured", "helper belum terpasang")),
        h("p", { class: "small" }, st.error || ""),
        h("p", { class: "small muted" }, "Firewall dijalankan oleh helper kecil terpisah (nexus-fw.service) yang hanya mengelola tabel nftables miliknya " +
          "(inet nexus_fw); UFW dan SSH tidak disentuh. Pasang sekali dari terminal server:"),
        h("pre", { class: "small" }, "cd /opt/nexus-network/nexus\nsudo scripts/install-firewall-helper.sh"),
        h("p", { class: "small muted" }, "Aturan tetap bisa disiapkan sekarang; penerapan aktif setelah helper berjalan.")));
      return;
    }
    const drops = Object.entries(st.counters || {}).reduce((a, [k, v]) => a + (k.includes("nexus") ? v : 0), 0);
    const prot = st.protected || { ips: {}, macs: {} };
    clear(statusBox, panel("Status",
      h("div", { class: "toolbar" }, badge("ok", "helper aktif"), badge(st.table ? "ok" : "off", st.table ? "tabel nexus_fw aktif" : "belum ada aturan di kernel"),
        badge(st.ufw_active ? "ok" : "warn", st.ufw_active ? "UFW aktif (tidak diubah)" : "UFW tidak aktif"),
        h("span", { class: "muted small" }, `${st.nft || ""} · paket diblok sejak start: ${drops}`)),
      h("details", { class: "small" }, h("summary", {}, `Dilindungi otomatis (tidak bisa diblokir): ${Object.keys(prot.ips).length} alamat`),
        h("ul", {}, Object.entries(prot.ips).map(([ip, why]) => h("li", {}, h("code", {}, ip), ` — ${why}`)),
          Object.entries(prot.macs).map(([mac, why]) => h("li", {}, h("code", {}, mac), ` — ${why}`))))));
  }

  function drawRules() {
    const active = new Set(st.active_rule_ids || []), pend = new Set(st.pending?.rule_ids || []);
    const warnBy = Object.fromEntries((data.warnings || []).map(w => [w.target, w]));
    const changed = data.rules.some(r => r.enabled !== active.has(r.id)) || (st.active_rule_ids || []).some(id => !data.rules.find(r => r.id === id));
    if (applyBtn) { applyBtn.disabled = !st.available || !!st.pending; applyBtn.classList.toggle("primary", changed && !st.pending); }
    clear(rulesBox, panel("Aturan",
      changed && st.available && !st.pending ? notice("Ada perubahan yang belum diterapkan. Tekan \"Terapkan perubahan\" untuk memberlakukannya.", "warn") : null,
      table([
        { key: "name", label: "Nama", sort: true, render: r => h("span", {}, r.name, r.comment ? h("div", { class: "faint small" }, r.comment) : null) },
        { key: "target", label: "Target", sort: true, render: r => h("span", {}, h("code", {}, r.target), h("span", { class: "faint small" }, ` ${TYPE_TEXT[r.target_type]}`)) },
        { key: "action", label: "Aksi", render: r => badge(r.action === "block" ? "bad" : "ok", ACTION_TEXT[r.action]) },
        { key: "direction", label: "Cakupan", render: r => r.action === "block" ? h("span", { title: DIR_HELP[r.direction] }, DIR_TEXT[r.direction]) : "—" },
        { key: "enabled", label: "Aktif", render: r => admin ? h("input", { type: "checkbox", checked: r.enabled, "aria-label": `Aktifkan ${r.name}`,
            onchange: e => toggle(r, e.target.checked) }) : (r.enabled ? "ya" : "tidak") },
        { key: "state", label: "Di kernel", render: r => st.pending ? (pend.has(r.id) ? badge("warn", "menunggu konfirmasi") : badge("off", "tidak dalam perubahan ini"))
            : active.has(r.id) ? badge("ok", "berlaku") : badge("off", "belum diterapkan") },
        { key: "warn", label: "", render: r => warnBy[r.target] ? h("span", { class: "warn-text small", title: warnBy[r.target].effect }, `⚠ kamera: ${warnBy[r.target].cameras.join(", ")}`) : "" },
        ...(admin ? [{ key: "act", label: "", render: r => h("span", { class: "nowrap" },
          h("button", { class: "ghost small", onclick: () => editRule(r) }, "Ubah"),
          h("button", { class: "ghost small danger", onclick: () => removeRule(r) }, "Hapus")) }] : []),
      ], data.rules, { empty: "Belum ada aturan. Tambah aturan atau buka Device Management → perangkat → Blokir." })));
  }

  function drawPending() {
    clearInterval(countdown);
    if (!st.pending) { clear(pendingBox); return; }
    const left = h("strong"), tick = () => {
      const s = Math.max(0, Math.round(st.pending.deadline - Date.now() / 1000));
      left.textContent = `${s} detik`;
      if (s <= 0) { clearInterval(countdown); setTimeout(load, 1500); }
    };
    const ok = h("button", { class: "primary", onclick: () => busy(ok, async () => {
      const r = await api("/api/firewall/confirm", { method: "POST" }); toast(`Perubahan dikonfirmasi (${r.confirmed} aturan berlaku)`, "ok"); load();
    }) }, "Konfirmasi — koneksi saya normal");
    const undo = h("button", { onclick: () => busy(undo, async () => {
      await api("/api/firewall/rollback", { method: "POST" }); toast("Perubahan dibatalkan, aturan sebelumnya dipulihkan", "ok"); load();
    }) }, "Batalkan sekarang");
    clear(pendingBox, h("div", { class: "notice warn fw-pending" },
      h("p", {}, "Perubahan firewall sudah berlaku dan menunggu konfirmasi. Pastikan koneksi Anda dan perangkat penting masih normal. ",
        "Tanpa konfirmasi dalam ", left, " aturan sebelumnya dipulihkan otomatis."),
      admin ? h("div", { class: "row" }, undo, ok) : null));
    tick(); countdown = setInterval(tick, 1000);
  }

  async function toggle(r, on) {
    try { await api(`/api/firewall/rules/${r.id}`, { method: "PATCH", body: { enabled: on } }); await load(); }
    catch (e) { toast(e.message, "bad"); load(); }
  }

  async function removeRule(r) {
    if (!await confirmDialog(`Hapus aturan "${r.name}"? ${r.applied ? "Aturan ini masih berlaku di kernel sampai perubahan berikutnya diterapkan." : ""}`)) return;
    try { await api(`/api/firewall/rules/${r.id}`, { method: "DELETE" }); toast("Aturan dihapus", "ok"); load(); } catch (e) { toast(e.message, "bad"); }
  }

  function editRule(r = null) {
    const isNew = !r;
    const dev = h("select", { disabled: !isNew }, h("option", { value: "" }, "— isi manual —"),
      devices.filter(d => d.mac || d.ip).map(d => h("option", { value: d.id }, `${d.display_name || d.hostname || d.ip} · ${d.ip || ""} ${d.mac || ""}`)));
    const ttype = h("select", { disabled: !isNew }, Object.entries(TYPE_TEXT).map(([v, t]) => h("option", { value: v, selected: r?.target_type === v }, t)));
    const target = h("input", { value: r?.target || "", disabled: !isNew, placeholder: "aa:bb:cc:dd:ee:ff / 192.168.1.50 / 192.168.5.0/24", maxlength: 64 });
    const action = h("select", { disabled: !isNew }, Object.entries(ACTION_TEXT).map(([v, t]) => h("option", { value: v, selected: r?.action === v }, t)));
    const direction = h("select", {}, Object.entries(DIR_TEXT).map(([v, t]) => h("option", { value: v, selected: (r?.direction || "in") === v }, t)));
    const help = h("p", { class: "small muted" });
    const name = h("input", { value: r?.name || "", maxlength: 80, placeholder: "otomatis dari nama perangkat" });
    const comment = h("input", { value: r?.comment || "", maxlength: 300, placeholder: "alasan (opsional)" });
    const showHelp = () => { help.textContent = action.value === "allow" ? "Pengecualian: alamat ini tidak terkena blokir NEXUS (mis. satu IP di dalam jaringan yang diblokir)." : DIR_HELP[direction.value]; };
    dev.onchange = () => {
      const d = devices.find(x => String(x.id) === dev.value);
      if (!d) return;
      ttype.value = d.mac ? "mac" : "ip"; target.value = d.mac || d.ip; if (!name.value) name.placeholder = d.display_name || d.hostname || "";
    };
    action.onchange = showHelp; direction.onchange = showHelp; showHelp();
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      if (isNew) await api("/api/firewall/rules", { method: "POST", body: { target_type: ttype.value, target: target.value.trim(), action: action.value,
        direction: direction.value, name: name.value.trim() || null, comment: comment.value.trim() || null } });
      else await api(`/api/firewall/rules/${r.id}`, { method: "PATCH", body: { direction: direction.value, name: name.value.trim(), comment: comment.value } });
      m.close(); toast("Aturan disimpan (belum diterapkan)", "ok"); load();
    }) }, "Simpan");
    const m = modal(isNew ? "Tambah aturan firewall" : `Ubah aturan — ${r.name}`, h("div", { class: "form" },
      isNew ? h("label", { class: "field" }, "Pilih perangkat", dev) : null,
      h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Jenis target", ttype), h("label", { class: "field" }, "Target", target)),
      h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Aksi", action), h("label", { class: "field" }, "Cakupan blokir", direction)),
      help,
      h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Nama", name), h("label", { class: "field" }, "Keterangan", comment)),
      h("p", { class: "faint small" }, "Aturan disimpan sebagai draf. Tidak ada yang berubah di server sampai Anda menekan \"Terapkan perubahan\" dan mengonfirmasinya."),
      h("div", { class: "row" }, save)));
  }

  async function applyChanges() {
    const chk = await api("/api/firewall/check", { method: "POST" });
    if (!chk.ok) {
      modal("Perubahan ditolak", h("div", {}, notice("Helper firewall menolak perubahan ini karena menyentuh alamat yang dilindungi. Tidak ada yang diterapkan.", "bad"),
        h("ul", {}, (chk.refused || []).map(x => h("li", {}, h("code", {}, x.target), ` — ${x.reason}`))), chk.error ? h("p", { class: "small" }, chk.error) : null));
      return;
    }
    const warn = (chk.warnings || []).map(w => `• ${w.target}: ${w.cameras.join(", ")} — ${w.effect}`).join("\n");
    if (!await confirmDialog(`Terapkan ${chk.rules} aturan aktif ke firewall server sekarang?\n\n` +
      (warn ? `Perhatian, menyentuh kamera:\n${warn}\n\n` : "") +
      "Setelah diterapkan Anda punya waktu untuk mengonfirmasi; tanpa konfirmasi aturan sebelumnya dipulihkan otomatis.", { okText: "Terapkan" })) return;
    try {
      const r = await api("/api/firewall/apply", { method: "POST" });
      toast(`${r.applied} aturan diterapkan — konfirmasi dalam ${r.timeout} detik`, "warn", 8000);
    } catch (e) {
      const d = e.detail;
      toast(d?.refused ? `Ditolak: ${d.refused.map(x => `${x.target} (${x.reason})`).join("; ")}` : e.message, "bad", 10000);
    }
    load();
  }

  function friendly(detail) {
    let d; try { d = JSON.parse(detail); } catch { return detail || ""; }
    if (!d || typeof d !== "object") return String(d ?? "");
    const parts = [];
    if (d.target) parts.push(`${TYPE_TEXT[d.target_type] || ""} ${d.target}`.trim());
    if (d.action) parts.push(ACTION_TEXT[d.action] || d.action);
    if (d.direction) parts.push(DIR_TEXT[d.direction] || d.direction);
    if ("enabled" in d) parts.push(d.enabled ? "aktif" : "nonaktif");
    if ("rules" in d) parts.push(`${d.rules} aturan`);
    if (d.timeout) parts.push(`konfirmasi ${d.timeout} dtk`);
    if ("confirmed" in d) parts.push(`${d.confirmed} aturan berlaku`);
    if (d.was_applied) parts.push("sempat berlaku");
    if (d.error) parts.push(`ditolak: ${d.error}`);
    if (d.refused?.length) parts.push(d.refused.map(x => `${x.target} (${x.reason})`).join("; "));
    return parts.join(", ");
  }

  function historyTable(rows) {
    return table([
      { key: "ts", label: "Waktu", render: r => h("span", { class: "nowrap" }, dt(r.ts)) },
      { key: "username", label: "Oleh" },
      { key: "action", label: "Kejadian", render: r => h("span", {}, r.success ? "" : badge("bad", "gagal"), " ", HIST_TEXT[r.action] || r.action) },
      { key: "detail", label: "Detail", render: r => h("span", { class: "small wrap" }, [r.target && r.target.replace("firewall:", "aturan #"), friendly(r.detail)].filter(Boolean).join(" · ")) },
    ], rows.slice(0, 50), { empty: "Belum ada perubahan firewall." });
  }

  await load();
  const timer = setInterval(() => { if (!stopped && !document.hidden) load(); }, 15000);
  return () => { stopped = true; clearInterval(timer); clearInterval(countdown); };
}
