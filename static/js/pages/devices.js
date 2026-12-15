import { miniUptime } from "../uptime_view.js";
import { h, clear, api, can, busy, num, ms, dt, ago, badge, pageHead, modal, confirmDialog, toast, notice, kv,
         downloadCsv, debounce, yesno } from "../core.js";

const SORTS = { ip: "IP", name: "Nama", status: "Status", category: "Kategori", last_seen: "Terakhir terlihat",
                first_seen: "Pertama terlihat", latency: "Latensi" };

function span(days) {
  const hours = Math.max(0, Math.floor(days * 24));
  return hours >= 24 ? `${Math.floor(hours / 24)} hari ${hours % 24} jam` : `${hours} jam`;
}

/** How far a not-yet-known device is towards automatic "dikenal" (uninterrupted online for `after` days). */
function knownProgress(d, after) {
  if (d.known_source === "manual") return "ditetapkan admin: tidak ditandai dikenal otomatis";
  if (!after) return "penandaan otomatis nonaktif";
  if (d.status !== "online" || !d.online_since) return `menunggu online ${after} hari tanpa putus`;
  return `online tanpa putus ${span((Date.now() / 1000 - d.online_since) / 86400)} dari ${after} hari`;
}

function knownWhy(d, after) {
  return d.known_source === "auto" ? `otomatis: online ${after || 3} hari tanpa putus` : "ditandai admin";
}

/** Green "dikenal" / original-colour "belum dikenal" label. */
function knownBadge(d, after) {
  if (d.is_self) return null;
  return d.is_known
    ? h("span", { class: "badge s-ok", title: `Dikenal — ${knownWhy(d, after)} (${dt(d.known_at)})` }, "dikenal")
    : h("span", { class: "badge s-warn", title: `Belum dikenal — ${knownProgress(d, after)}` }, "belum dikenal");
}

export async function render(root, { subscribe }) {
  const q = { search: "", status: "", category: "", page: 1, per_page: 50, sort: "ip", order: "asc", new_hours: "", known: "", named: "" };
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const categories = await api("/api/devices/categories");

  const search = h("input", { type: "search", placeholder: "Cari IP, MAC, hostname, vendor, nama…", maxlength: 64,
    oninput: debounce(() => { q.search = search.value.trim(); q.page = 1; load(); }, 350) });
  const sel = (opts, key, label) => h("select", { "aria-label": label, onchange: e => { q[key] = e.target.value; q.page = 1; load(); } },
    opts.map(([v, t]) => h("option", { value: v }, t)));
  const statusSel = sel([["", "Semua status"], ["online", "Online"], ["offline", "Offline"], ["unknown", "Tidak diketahui"]], "status", "Status");
  const catSel = sel([["", "Semua kategori"], ...categories.map(c => [c.name, c.name])], "category", "Kategori");
  const newSel = sel([["", "Semua waktu"], ["1", "Baru 1 jam"], ["24", "Baru 24 jam"], ["168", "Baru 7 hari"]], "new_hours", "Perangkat baru");
  const knownSel = sel([["", "Dikenal & belum"], ["false", "Belum dikenal"], ["true", "Dikenal"]], "known", "Dikenal");
  const namedSel = sel([["", "Bernama & belum"], ["false", "Belum diberi nama"], ["true", "Sudah diberi nama"]], "named", "Nama");
  const sortSel = sel(Object.entries(SORTS), "sort", "Urutkan");
  const orderBtn = h("button", { onclick: () => { q.order = q.order === "asc" ? "desc" : "asc"; orderBtn.textContent = q.order === "asc" ? "↑" : "↓"; load(); },
    "aria-label": "Arah urutan" }, "↑");
  const exportBtn = h("button", { onclick: () => busy(exportBtn, exportCsv) }, "Export CSV");
  let current = [];
  const manage = can("devices.manage");
  const selected = new Set();
  const tidyBtn = manage ? h("button", { onclick: () => tidy() }, "Rapikan daftar…") : null;
  const knownBtn = can("devices.manage") ? h("button", { onclick: () => busy(knownBtn, async () => {
    const ids = current.filter(d => !d.is_known && !d.is_self).map(d => d.id);
    if (!ids.length) { toast("Semua perangkat di halaman ini sudah ditandai dikenal", "info"); return; }
    if (!await confirmDialog(`Tandai ${ids.length} perangkat yang tampil di halaman ini sebagai dikenal? Notifikasi "perangkat tidak dikenal" tidak lagi dikirim untuk perangkat tersebut.`, { danger: false })) return;
    const r = await api("/api/devices/mark-known", { method: "POST", body: { ids } });
    toast(`${r.changed.length} perangkat ditandai dikenal`, "ok"); load();
  }) }, "Tandai halaman ini dikenal") : null;
  const bulkBar = h("div", { class: "bulkbar hidden", role: "region", "aria-label": "Aksi untuk perangkat terpilih" });
  const body = h("div"), pager = h("div", { class: "pager" }), info = h("span", { class: "muted small" });

  clear(root, pageHead("Device Management", tidyBtn, knownBtn, exportBtn),
    h("div", { class: "toolbar" }, search, statusSel, catSel, newSel, knownSel, namedSel, sortSel, orderBtn), bulkBar, body, pager,
    h("p", { class: "faint small" }, "Status online/offline berdasarkan bukti nyata (ARP/ND/ICMP/TCP) dan baru berubah setelah beberapa scan berturut-turut."));

  async function load() {
    try {
      const r = await api("/api/devices", { query: q });
      current = r.items;
      const pageBoxes = [];
      const allBox = manage ? h("input", { type: "checkbox", "aria-label": "Pilih semua di halaman ini",
        checked: r.items.length > 0 && r.items.every(d => selected.has(d.id)),
        onchange: e => { r.items.forEach(d => e.target.checked ? selected.add(d.id) : selected.delete(d.id));
          pageBoxes.forEach(b => { b.checked = e.target.checked; }); renderBulk(); } }) : null;
      const rowBox = d => {
        const b = h("input", { type: "checkbox", checked: selected.has(d.id), "aria-label": `Pilih ${d.display_name}`,
          onclick: e => e.stopPropagation(),
          onchange: e => { e.target.checked ? selected.add(d.id) : selected.delete(d.id);
            allBox.checked = r.items.every(x => selected.has(x.id)); renderBulk(); } });
        pageBoxes.push(b);
        return h("td", { class: "sel", onclick: e => { e.stopPropagation(); if (e.target === e.currentTarget) b.click(); } }, b);
      };
      clear(body, h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, manage ? h("th", { class: "sel" }, allBox) : null,
          ["Perangkat", "IP", "MAC", "Vendor", "Kategori", "Status", "Latensi", "Terakhir terlihat"].map((t, i) =>
          h("th", { class: [2, 3, 6].includes(i) ? "hide-sm" : null }, t)))),
        h("tbody", {}, r.items.length ? r.items.map(d => h("tr", { class: "clickable", "data-id": d.id, onclick: () => detail(d.id) },
          manage ? rowBox(d) : null,
          h("td", {}, h("div", {}, d.display_name), d.hostname && d.custom_name ? h("div", { class: "faint small" }, d.hostname) : null,
            d.camera_names ? h("span", { class: "badge plain", title: "Kamera di alamat ini" }, `kamera: ${d.camera_names}`) : null,
            d.is_self ? h("span", { class: "badge plain" }, "server ini") : null, !d.is_monitored ? h("span", { class: "badge plain" }, "tidak dipantau") : null,
            knownBadge(d, r.known_after_days)),
          h("td", {}, h("code", {}, d.ip || "—")),
          h("td", { class: "hide-sm" }, h("code", {}, d.mac || "—"), d.mac_random ? h("div", { class: "faint small" }, "MAC acak") : null),
          h("td", { class: "hide-sm wrap" }, d.vendor || "—"),
          h("td", {}, d.category || "—"),
          h("td", {}, badge(d.status)),
          h("td", { class: "hide-sm right nowrap" }, ms(d.last_response_ms)),
          h("td", { class: "nowrap" }, ago(d.last_seen))))
          : h("tr", {}, h("td", { colspan: manage ? 9 : 8, class: "empty" }, "Tidak ada perangkat yang cocok"))))));
      renderBulk();
      clear(pager, info, h("button", { disabled: q.page <= 1, onclick: () => { q.page--; load(); } }, "‹ Sebelumnya"),
        h("span", {}, `Hal. ${r.page} / ${r.pages || 1}`),
        h("button", { disabled: r.page >= r.pages, onclick: () => { q.page++; load(); } }, "Berikutnya ›"));
      info.textContent = `${r.total} perangkat`;
    } catch (e) { if (e.status !== 401) clear(body, notice(e.message, "bad")); }
  }

  function renderBulk() {
    if (!manage || !selected.size) { bulkBar.classList.add("hidden"); clear(bulkBar); return; }
    const ids = () => [...selected];
    const catPick = h("select", { "aria-label": "Kategori untuk perangkat terpilih" }, h("option", { value: "" }, "Ubah kategori…"),
      h("option", { value: "auto" }, "Otomatis (klasifikasi)"), categories.map(c => h("option", { value: c.name }, c.name)));
    const run = (btn, body, msg) => busy(btn, async () => {
      const r = await api("/api/devices/bulk-update", { method: "POST", body: { ids: ids(), ...body } });
      toast(`${msg}: ${r.changed.length} perangkat berubah`, "ok"); load();
    });
    catPick.onchange = () => { if (catPick.value) run(catPick, { category: catPick.value }, `Kategori → ${catPick.value === "auto" ? "otomatis" : catPick.value}`); };
    const knownB = h("button", { onclick: () => run(knownB, { is_known: true }, "Ditandai dikenal") }, "Tandai dikenal");
    const monB = h("button", { onclick: () => run(monB, { is_monitored: true }, "Dipantau") }, "Pantau");
    const unmonB = h("button", { onclick: () => run(unmonB, { is_monitored: false }, "Tidak dipantau") }, "Berhenti pantau");
    const delB = h("button", { class: "danger", onclick: () => busy(delB, async () => {
      if (!await confirmDialog(`Hapus ${selected.size} perangkat terpilih beserta riwayatnya? Server NEXUS sendiri dilewati. ` +
        "Perangkat yang masih aktif akan muncul lagi pada scan berikutnya.")) return;
      const r = await api("/api/devices/bulk-delete", { method: "POST", body: { ids: ids() } });
      r.deleted.forEach(id => selected.delete(id));
      toast(`${r.deleted.length} perangkat dihapus${r.skipped ? `, ${r.skipped} dilewati` : ""}`, "ok"); load();
    }) }, "Hapus…");
    const none = h("button", { class: "ghost", onclick: () => { selected.clear(); load(); } }, "Batal pilih");
    bulkBar.classList.remove("hidden");
    clear(bulkBar, h("strong", {}, `${selected.size} dipilih`), knownB, catPick, monB, unmonB, delB, none);
  }

  const REASON = {
    stale: x => `offline ${x.offline_days >= 1 ? Math.floor(x.offline_days) + " hari" : "< 1 hari"}`,
    replaced: x => `IP kini dipakai ${x.replaced_by.map(o => o.display_name).join(", ")}`,
    random_mac: () => "MAC acak (HP/laptop sudah ganti MAC)",
  };
  const PROTECT = { named: "punya nama", notes: "ada catatan", manual_category: "kategori manual", camera: "tertaut kamera",
    known_fixed: "dikenal, MAC tetap" };
  const SOURCE = { camera: "dari daftar kamera", router: "gateway", hostname: "hostname", vendor: "vendor + IP", category: "kategori + IP" };

  function tidy() {
    const content = h("div");
    const m = modal("Rapikan daftar perangkat", content, { wide: true, onClose: () => load() });
    const tabs = [["stale", "Perangkat usang"], ["names", "Beri nama"], ["auto", "Pembersihan otomatis"]];
    const tabBar = h("div", { class: "tabs", role: "tablist" });
    const pane = h("div", { class: "tab-pane" });
    const show = key => {
      tabBar.querySelectorAll("button").forEach(b => { b.classList.toggle("active", b.dataset.tab === key); b.setAttribute("aria-selected", b.dataset.tab === key); });
      clear(pane, h("p", { class: "muted" }, "Memuat…"));
      ({ stale: staleTab, names: namesTab, auto: autoTab })[key](pane).catch(e => { if (e.status !== 401) clear(pane, notice(e.message, "bad")); });
    };
    tabs.forEach(([k, t]) => tabBar.append(h("button", { role: "tab", dataset: { tab: k }, onclick: () => show(k) }, t)));
    clear(content, tabBar, pane);
    show("stale");
    return m;
  }

  async function staleTab(pane, days = 7) {
    const c = await api("/api/devices/cleanup/candidates", { query: { offline_days: days } });
    const picked = new Set(c.items.filter(x => x.recommended).map(x => x.id));
    const daySel = h("select", { "aria-label": "Batas offline", onchange: () => staleTab(pane, Number(daySel.value)) },
      [1, 3, 7, 14, 30, 60, 90, 180, 365].map(d => h("option", { value: d, selected: d === days }, `offline > ${d} hari`)));
    const delBtn = h("button", { class: "danger" });
    const label = () => { delBtn.textContent = `Hapus ${picked.size} terpilih`; delBtn.disabled = !picked.size; };
    const boxes = c.items.map(x => h("input", { type: "checkbox", checked: picked.has(x.id), "aria-label": `Pilih ${x.display_name}`,
      onchange: e => { e.target.checked ? picked.add(x.id) : picked.delete(x.id); label(); } }));
    const recBtn = h("button", { onclick: () => { picked.clear(); c.items.forEach((x, i) => { boxes[i].checked = x.recommended; if (x.recommended) picked.add(x.id); }); label(); } },
      "Pilih yang disarankan");
    delBtn.onclick = () => busy(delBtn, async () => {
      if (!await confirmDialog(`Hapus ${picked.size} perangkat usang beserta riwayatnya? Bila perangkat itu aktif lagi, ia akan muncul kembali sebagai perangkat baru.`)) return;
      const r = await api("/api/devices/bulk-delete", { method: "POST", body: { ids: [...picked] } });
      toast(`${r.deleted.length} perangkat usang dihapus`, "ok");
      await staleTab(pane, days);
    });
    label();
    clear(pane,
      h("p", { class: "muted small" }, "Perangkat offline yang sudah lama tidak terlihat, atau yang alamat IP-nya kini dipakai perangkat lain ",
        "(biasanya HP yang mengganti MAC acaknya). Yang punya nama, catatan, kategori manual, tertaut kamera, atau sudah dikenal dengan MAC tetap ",
        "tidak dicentang otomatis."),
      h("div", { class: "toolbar" }, daySel, h("span", { class: "muted small grow" }, `${c.total} kandidat, ${c.recommended} disarankan dihapus`),
        c.items.length ? recBtn : null, c.items.length ? delBtn : null),
      c.items.length ? h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", { class: "sel" }), h("th", {}, "Perangkat"), h("th", {}, "IP"), h("th", { class: "hide-sm" }, "MAC"),
          h("th", {}, "Terakhir terlihat"), h("th", {}, "Alasan"), h("th", {}, "Dilindungi"))),
        h("tbody", {}, c.items.map((x, i) => h("tr", { "data-id": x.id },
          h("td", { class: "sel" }, boxes[i]),
          h("td", {}, h("div", {}, x.display_name), h("div", { class: "faint small" }, [x.vendor, x.category].filter(Boolean).join(" · "))),
          h("td", {}, h("code", {}, x.ip || "—")),
          h("td", { class: "hide-sm" }, h("code", {}, x.mac || "—")),
          h("td", { class: "nowrap" }, ago(x.last_seen)),
          h("td", { class: "small" }, x.reasons.map(k => h("div", {}, REASON[k](x)))),
          h("td", { class: "small" }, x.protections.length ? x.protections.map(k => h("span", { class: "badge plain" }, PROTECT[k])) : "—"))))))
        : h("p", { class: "empty" }, `Tidak ada perangkat usang (offline lebih dari ${days} hari atau tergantikan). Daftar sudah rapi.`));
  }

  async function namesTab(pane, includeOffline = false) {
    const rows = await api("/api/devices/cleanup/names", { query: { include_offline: includeOffline } });
    const offBox = h("input", { type: "checkbox", checked: includeOffline, onchange: () => namesTab(pane, offBox.checked) });
    const saveBtn = h("button", { class: "primary" });
    const entries = rows.map(x => {
      const box = h("input", { type: "checkbox", checked: x.source !== "category", "aria-label": `Pakai nama untuk ${x.ip || x.mac}`, onchange: label });
      const input = h("input", { value: x.suggestion, maxlength: 64, "aria-label": `Nama untuk ${x.ip || x.mac}`,
        oninput: () => { box.checked = input.value.trim().length > 0; label(); } });
      return { x, box, input };
    });
    function label() { const n = entries.filter(e => e.box.checked && e.input.value.trim()).length; saveBtn.textContent = `Simpan ${n} nama`; saveBtn.disabled = !n; }
    saveBtn.onclick = () => busy(saveBtn, async () => {
      const items = entries.filter(e => e.box.checked && e.input.value.trim()).map(e => ({ id: e.x.id, name: e.input.value.trim() }));
      const r = await api("/api/devices/bulk-rename", { method: "POST", body: { items } });
      toast(`${r.changed.length} perangkat diberi nama`, "ok");
      await namesTab(pane, includeOffline);
    });
    label();
    clear(pane,
      h("p", { class: "muted small" }, "Saran nama diambil dari daftar kamera, gateway, hostname, atau vendor + akhir IP. Ubah sesuai kebutuhan ",
        "(misalnya ganti \"Smartphone .29\" dengan nama pemilik HP). Yang bersumber dari kategori saja tidak dicentang otomatis."),
      h("div", { class: "toolbar" }, h("label", { class: "check grow" }, offBox, "Tampilkan juga yang offline"),
        rows.length ? saveBtn : null),
      rows.length ? h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", { class: "sel" }), h("th", {}, "Perangkat sekarang"), h("th", {}, "Nama baru"), h("th", { class: "hide-sm" }, "Sumber saran"))),
        h("tbody", {}, entries.map(({ x, box, input }) => h("tr", { "data-id": x.id },
          h("td", { class: "sel" }, box),
          h("td", {}, h("code", {}, x.ip || x.mac || "—"), " ", badge(x.status),
            h("div", { class: "faint small" }, [x.vendor, x.category, x.mac_random ? "MAC acak" : null, x.hostname].filter(Boolean).join(" · "))),
          h("td", { class: "name-cell" }, input),
          h("td", { class: "hide-sm small muted" }, SOURCE[x.source] || x.source))))))
        : h("p", { class: "empty" }, "Semua perangkat sudah punya nama."));
  }

  async function autoTab(pane) {
    const st = await api("/api/devices/cleanup/auto");
    const s = st.settings;
    const en = h("input", { type: "checkbox", checked: s.enabled });
    const days = h("select", { "aria-label": "Hapus setelah offline" },
      st.offline_days_options.map(d => h("option", { value: d, selected: d === s.offline_days }, `${d} hari`)));
    const rnd = h("input", { type: "checkbox", checked: s.random_mac_only });
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api("/api/devices/cleanup/auto", { method: "PUT", body: { enabled: en.checked, offline_days: Number(days.value), random_mac_only: rnd.checked } });
      toast("Pengaturan pembersihan otomatis disimpan", "ok"); await autoTab(pane);
    }) }, "Simpan");
    const runNow = h("button", { onclick: () => busy(runNow, async () => {
      if (!await confirmDialog(`Jalankan aturan sekarang? ${st.would_delete} perangkat akan dihapus (aturan yang tersimpan).`)) return;
      const r = await api("/api/devices/cleanup/auto/run", { method: "POST" });
      toast(`${r.deleted.length} perangkat dihapus`, "ok"); await autoTab(pane);
    }) }, "Jalankan sekarang");
    const last = st.state.last_run;
    clear(pane,
      h("p", { class: "muted small" }, "Sekali per jam NEXUS menghapus entri yang offline lebih lama dari batas di bawah. ",
        "Perangkat yang punya nama, catatan, kategori manual, tertaut kamera, atau dikenal dengan MAC tetap tidak pernah dihapus otomatis. ",
        "Setiap penghapusan dicatat di Audit Log."),
      h("div", { class: "form" },
        h("label", { class: "check" }, en, "Aktifkan pembersihan otomatis"),
        h("label", { class: "field" }, "Hapus setelah offline lebih dari", days),
        h("label", { class: "check" }, rnd, "Hanya perangkat ber-MAC acak (HP/laptop modern). Matikan untuk ikut menghapus perangkat MAC tetap tanpa nama."),
        kv([["Akan dihapus dengan aturan tersimpan", `${st.would_delete} perangkat`],
          ["Terakhir dijalankan", last ? `${dt(last)} (${st.state.last_deleted} dihapus)` : "belum pernah"],
          ["Total dihapus otomatis", st.state.total_deleted || 0]]),
        h("div", { class: "row" }, st.would_delete ? runNow : null, save)));
  }

  async function exportCsv() {
    const rows = []; let page = 1, pages = 1;
    do {
      const r = await api("/api/devices", { query: { ...q, page, per_page: 500 } });
      rows.push(...r.items); pages = r.pages; page++;
    } while (page <= pages && page <= 20);
    downloadCsv(`nexus-devices-${new Date().toISOString().slice(0, 10)}.csv`, [
      { key: "display_name", label: "Nama" }, { key: "ip", label: "IP" }, { key: "ipv6", label: "IPv6" }, { key: "mac", label: "MAC" },
      { key: "vendor", label: "Vendor" }, { key: "hostname", label: "Hostname" }, { key: "category", label: "Kategori" },
      { key: "status", label: "Status" }, { key: "last_response_ms", label: "Latensi (ms)" }, { key: "detection_method", label: "Deteksi" },
      { key: "os_guess", label: "Perkiraan OS" }, { label: "Port terbuka", value: r => (r.open_ports || []).join(" ") },
      { label: "Pertama terlihat", value: r => dt(r.first_seen) }, { label: "Terakhir terlihat", value: r => dt(r.last_seen) },
      { key: "notes", label: "Catatan" }], rows);
    toast(`${rows.length} perangkat diekspor`, "ok");
  }

  async function detail(id) {
    const [d, hist] = await Promise.all([api(`/api/devices/${id}`), api(`/api/devices/${id}/history`)]);
    const content = h("div", { class: "grid" });
    const m = modal(d.display_name, content, { wide: true });
    const name = h("input", { value: d.custom_name || "", maxlength: 64, placeholder: d.hostname || d.ip || "" });
    const cat = h("select", {}, h("option", { value: "auto" }, "Otomatis (klasifikasi)"),
      categories.map(c => h("option", { value: c.name, selected: d.category_manual && c.name === d.category }, c.name)));
    const notes = h("textarea", { rows: 3, maxlength: 2000, value: d.notes || "" });
    const mon = h("input", { type: "checkbox", checked: d.is_monitored });
    const known = h("input", { type: "checkbox", checked: d.is_known || d.is_self, disabled: d.is_self });
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      await api(`/api/devices/${id}`, { method: "PATCH", body: { custom_name: name.value.trim(), category: cat.value, notes: notes.value, is_monitored: mon.checked,
        ...(d.is_self ? {} : { is_known: known.checked }) } });
      toast("Perangkat disimpan", "ok"); m.close(); load();
    }) }, "Simpan");
    const del = h("button", { class: "danger", disabled: d.is_self, onclick: () => busy(del, async () => {
      if (!await confirmDialog(`Hapus ${d.display_name} beserta riwayatnya? Perangkat akan muncul lagi bila terdeteksi pada scan berikutnya.`)) return;
      await api(`/api/devices/${id}`, { method: "DELETE" }); toast("Perangkat dihapus", "ok"); m.close(); load();
    }) }, "Hapus");
    const blockBtn = can("firewall.manage") && !d.is_self && (d.mac || d.ip) ? h("button", { class: "danger", onclick: () => busy(blockBtn, async () => {
      if (!await confirmDialog(`Buat aturan blokir untuk ${d.display_name}? Perangkat tidak akan bisa mengakses server NEXUS ini (internetnya tidak terputus). ` +
        "Aturan disimpan sebagai draf; berlaku setelah Anda menerapkan dan mengonfirmasinya di Firewall Management.", { okText: "Buat aturan" })) return;
      try {
        await api("/api/firewall/rules", { method: "POST", body: { target_type: d.mac ? "mac" : "ip", target: d.mac || d.ip, direction: "in",
          name: d.display_name } });
        toast("Aturan blokir dibuat (belum diterapkan)", "ok"); m.close(); location.hash = "#/firewall";
      } catch (e) { toast(e.message, "bad"); }
    }) }, "Blokir akses ke server…") : null;
    clear(content,
      h("div", { class: "grid cols-2" },
        kv([["Status", badge(d.status)], ["IP", h("code", {}, d.ip || "—")], ["IPv6", d.ipv6 || "—"], ["MAC", h("code", {}, d.mac || "—")],
          ["MAC acak", yesno(d.mac_random)], ["Dikenal", d.is_self ? "server ini" : h("span", {}, knownBadge(d, d.known_after_days), " ",
            h("span", { class: "faint small" }, d.is_known ? `${knownWhy(d, d.known_after_days)} · ${dt(d.known_at)}` : knownProgress(d, d.known_after_days)))], ["Firewall", d.is_blocked ? badge("bad", "diblokir dari server") : "tidak diblokir"], ["Vendor", d.vendor || "—"], ["Hostname", d.hostname || "—"], ["Interface", d.interface || "—"]]),
        kv([["Kategori", `${d.category || "—"}${d.category_manual ? " (manual)" : ""}`], ["Alasan", d.category_reason || "—"],
          ["Perkiraan OS", d.os_guess || "—"], ["TTL", d.ttl ?? "—"], ["Deteksi", d.detection_method || "—"], ["Latensi", ms(d.last_response_ms)],
          ["Port terbuka", (d.open_ports || []).join(", ") || "—"], ["Pertama / terakhir", `${dt(d.first_seen)} / ${dt(d.last_seen)}`],
          ["Online tanpa putus sejak", d.online_since ? `${dt(d.online_since)} (${span((Date.now() / 1000 - d.online_since) / 86400)})` : "—"]])),
      miniUptime("device", id),
      can("devices.manage") ? h("div", { class: "form" },
        h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Nama kustom", name), h("label", { class: "field" }, "Kategori", cat)),
        h("label", { class: "field" }, "Catatan", notes), h("label", { class: "check" }, mon, "Pantau perangkat ini"),
        h("label", { class: "check" }, known, "Perangkat dikenal (milik sendiri / sudah diperiksa)"),
        h("div", { class: "faint small" }, d.known_after_days
          ? `Perangkat yang online ${d.known_after_days} hari tanpa putus otomatis ditandai dikenal. Jika Anda mengubah centang ini, keputusan Anda dipakai dan tidak diubah otomatis lagi.`
          : "Penandaan dikenal otomatis nonaktif (network.known_after_days = 0)."),
        h("div", { class: "row" }, blockBtn, del, save)) : blockBtn,
      h("h3", {}, "Riwayat"),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Waktu"), h("th", {}, "Kejadian"), h("th", {}, "Status"),
        h("th", {}, "IP"), h("th", { class: "right" }, "Respons"), h("th", { class: "hide-sm" }, "Detail"))),
        h("tbody", {}, hist.length ? hist.map(x => h("tr", {}, h("td", { class: "nowrap" }, dt(x.ts)), h("td", {}, x.event), h("td", {}, badge(x.status)),
          h("td", {}, x.ip || "—"), h("td", { class: "right" }, ms(x.response_ms)), h("td", { class: "hide-sm small" }, x.detail || "")))
          : h("tr", {}, h("td", { colspan: 6, class: "empty" }, "Belum ada riwayat"))))));
  }

  await load();
  if (params.get("id")) detail(Number(params.get("id"))).catch(e => toast(e.message, "bad"));
  const refresh = debounce(() => { if (!document.querySelector(".modal-back")) load(); }, 2000);
  const unsub = subscribe("device.", refresh);
  const unsub2 = subscribe("network.scan_complete", refresh);
  return () => { unsub(); unsub2(); };
}
