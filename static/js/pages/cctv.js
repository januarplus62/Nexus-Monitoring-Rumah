import { miniUptime } from "../uptime_view.js";
import { h, clear, api, can, busy, num, ms, dt, ago, badge, pageHead, modal, confirmDialog, toast, notice, kv, yesno,
         debounce, downloadCsv, ipKey } from "../core.js";
import { makeLayer, liveDetector, detectPref, setDetectPref } from "../detect_overlay.js";

export async function render(root, { subscribe }) {
  let cams = [], filter = { q: "", status: "" };
  const search = h("input", { type: "search", placeholder: "Cari nama, IP, model, lokasi…",
    oninput: debounce(() => { filter.q = search.value.trim().toLowerCase(); draw(); }, 200) });
  const statusSel = h("select", { "aria-label": "Status", onchange: e => { filter.status = e.target.value; draw(); } },
    [["", "Semua status"], ["online", "Online"], ["degraded", "Degraded"], ["offline", "Offline"], ["unknown", "Belum dicek"], ["authfail", "Login ditolak"]].map(([v, t]) => h("option", { value: v }, t)));
  const grid = h("div", { class: "cams" }), summary = h("div", { class: "muted small" }), streamsBox = h("div");
  const manage = can("cameras.manage");
  const discoverBtn = manage ? h("button", { onclick: () => busy(discoverBtn, discover) }, "Cari kamera (ONVIF)") : null;
  const importBtn = manage ? h("button", { onclick: () => busy(importBtn, importFromDevices) }, "Impor dari perangkat") : null;
  const addBtn = manage ? h("button", { class: "primary", onclick: () => editForm(null) }, "Tambah kamera") : null;
  const credBtn = manage ? h("button", { onclick: () => bulkCredentials() }, "Kredensial massal") : null;
  const exportBtn = h("button", { onclick: () => exportCsv() }, "Export CSV");
  clear(root, pageHead("CCTV Monitoring", discoverBtn, importBtn, credBtn, addBtn, exportBtn),
    h("div", { class: "toolbar" }, search, statusSel, summary), streamsBox, grid,
    h("p", { class: "faint small" }, "Video diambil melalui server NEXUS; port RTSP kamera tidak pernah dibuka ke internet. " +
      "Pengakses remote (VPN) otomatis mendapat substream. Kredensial kamera disimpan terenkripsi dan tidak pernah ditampilkan."));

  async function load() {
    try {
      const [list, streams] = await Promise.all([api("/api/cameras"), api("/api/cameras/streams")]);
      cams = list.sort((a, b) => ipKey(a.ip).localeCompare(ipKey(b.ip)));
      clear(streamsBox, streams.length ? h("div", { class: "notice small" }, `Stream aktif: ${streams.map(s => `${s.camera_id ?? s.id ?? "?"} (${s.quality || ""}, ${s.viewers ?? "?"} penonton)`).join(", ")}`) : null);
      draw();
    } catch (e) { if (e.status !== 401) clear(grid, notice(e.message, "bad")); }
  }
  function draw() {
    const rows = cams.filter(c => (!filter.status || c.status === filter.status || (filter.status === "unknown" && !c.status) ||
      (filter.status === "authfail" && c.auth_ok === false)) &&
      (!filter.q || [c.name, c.ip, c.model, c.location, c.manufacturer].some(x => (x || "").toLowerCase().includes(filter.q))));
    const by = cams.reduce((a, c) => (a[c.status || "unknown"] = (a[c.status || "unknown"] || 0) + 1, a), {});
    const rejected = cams.filter(c => c.auth_ok === false).length;
    clear(summary, `${cams.length} kamera · ${by.online || 0} online · ${by.degraded || 0} degraded · ${by.offline || 0} offline`,
      rejected ? h("a", { href: "#", class: "auth-fail-link", onclick: ev => { ev.preventDefault(); statusSel.value = "authfail"; filter.status = "authfail"; draw(); } },
        ` · ${rejected} login ditolak`) : null);
    clear(grid, rows.length ? rows.map(card) : h("p", { class: "muted" }, cams.length ? "Tidak ada kamera yang cocok" : "Belum ada kamera. Gunakan \"Cari kamera\" atau \"Impor dari perangkat\"."));
  }
  function card(c) {
    const view = h("div", { class: "view" }, h("span", {}, c.model || "IP camera"));
    const canView = can("cameras.live");
    return h("article", { class: "cam" }, view, h("div", { class: "body" },
      h("div", { class: "title" }, h("strong", { title: c.name }, c.name),
        h("span", { class: "badges" }, c.auth_ok === false ? badge("bad", "Login ditolak") : null, badge(c.status || "unknown", c.status || "belum dicek"))),
      h("div", { class: "small muted" }, h("code", {}, c.ip + (c.channel ? ` · ch ${c.channel}` : "")), c.location ? ` · ${c.location}` : "", c.response_ms !== null ? ` · ${ms(c.response_ms)}` : ""),
      h("div", { class: "small" }, "RTSP ", c.rtsp_ok === null ? "—" : c.rtsp_ok ? "✓" : "✗", " · ONVIF ", c.onvif_ok === null ? "—" : c.onvif_ok ? "✓" : "✗",
        " · kredensial ", c.has_credentials ? "✓" : "belum", c.video_codec ? ` · ${codecLabel(c.video_codec)}` : ""),
      c.last_error ? h("div", { class: "small", style: null }, h("span", { class: "faint" }, errText(c.last_error))) : null,
      h("div", { class: "actions" },
        canView ? h("button", { class: "small", onclick: ev => busy(ev.currentTarget, () => snapshot(c, view)) }, "Snapshot") : null,
        canView ? h("button", { class: "small", onclick: () => liveView(c) }, "Live") : null,
        h("button", { class: "small", onclick: () => detail(c.id) }, "Detail"))));
  }

  // camera errors come from the server in English (also used in logs/API): show them in Indonesian
  function errText(e) {
    if (!e) return e;
    let m;
    if ((m = e.match(/automatic login paused until (\d\d:\d\d)/))) {
      const why = /refused \(\d+/.test(e) ? "Kamera menolak login (akun kamera kemungkinan terkunci)" :
        /authentication failed/.test(e) ? "Login ditolak kamera: username/password salah" : "Login ditolak kamera";
      return `${why} — login otomatis dijeda sampai ${m[1]} agar akun kamera tidak terkunci. Uji password di Detail.`;
    }
    if (/RTSP authentication failed/.test(e)) return "Login RTSP ditolak: username/password salah.";
    if ((m = e.match(/too many password tests.* in (\d+) s/)))
      return `Belum diuji: kamera ini baru saja diuji (perlindungan akun kamera). Coba lagi dalam ${m[1]} detik.`;
    if ((m = e.match(/RTSP login refused \((\d+)[^)]*\)/)))
      return `Kamera menolak login (${m[1]}): akun kamera kemungkinan terkunci karena terlalu banyak percobaan salah. Tunggu beberapa menit atau reboot kamera.`;
    if ((m = e.match(/RTSP port (\d+) timed out/))) return `Port RTSP ${m[1]} tidak menjawab (timeout).`;
    if ((m = e.match(/RTSP port (\d+) refused/))) return `Port RTSP ${m[1]} menolak koneksi.`;
    if (/host unreachable/.test(e)) return "Kamera tidak terjangkau (tidak ada jawaban RTSP, ping, maupun ONVIF).";
    return e;
  }
  function pausedText(c) {
    return c.login_paused_until ? new Date(c.login_paused_until * 1000).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" }) : null;
  }

  function testPassword(c) {
    const user = h("input", { maxlength: 64, autocomplete: "off", required: true, value: c.username || "admin" });
    const pw = h("input", { type: "password", autocomplete: "new-password", maxlength: 128,
      placeholder: c.has_credentials ? "kosongkan = uji password tersimpan" : "" });
    const out = h("div", { class: "cred-test-out" });
    const save = h("input", { type: "checkbox", checked: true });
    const btn = h("button", { class: "primary", type: "submit" }, "Uji login");
    const form = h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(btn, async () => {
      const body = { username: user.value.trim() };
      const typed = pw.value;
      if (typed) body.password = typed;
      else if (!c.has_credentials) throw new Error("Isi password yang ingin diuji.");
      let r;
      try { r = await api(`/api/cameras/${c.id}/credentials/test`, { method: "POST", body }); }
      catch (e) {
        if (e.status === 429) { clear(out, notice("Terlalu sering menguji kamera ini (maks. 1× per 20 detik, 5× per 10 menit) — untuk melindungi akun kamera dari penguncian. Coba lagi sebentar lagi.", "warn")); return; }
        throw e;
      }
      if (r.ok === true) {
        if (typed && save.checked) {
          await api(`/api/cameras/${c.id}`, { method: "PATCH", body: { username: body.username, password: typed } });
          await api(`/api/cameras/${c.id}/check`, { method: "POST" }).catch(() => {});
          clear(out, notice(`Login berhasil — password disimpan (terenkripsi) dan kamera dicek ulang.`, "ok"));
          load();
        } else clear(out, notice(`Login berhasil${typed ? " (belum disimpan)" : " — password tersimpan benar"}.`, "ok"));
        if (!typed) load();
      } else if (r.ok === false) {
        clear(out, notice(r.locked ? errText("RTSP login refused (" + (r.status || 403) + ")") : "Login ditolak: username/password salah.", "bad"),
          r.realm ? h("p", { class: "faint small" }, `Realm kamera: ${r.realm} · skema ${r.scheme || "—"}`) : null);
      } else clear(out, notice(`Tidak bisa diuji: ${errText(r.error) || "kamera tidak meminta login"}`, "warn"));
      pw.value = "";
    }); } },
      h("p", { class: "faint small" }, `Satu kali login RTSP ke ${c.name} (${c.ip}). Password tidak pernah dicatat di log. ` +
        "Dibatasi 1× per 20 detik dan 5× per 10 menit per kamera, karena kamera mengunci akun setelah beberapa kali salah."),
      h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Username kamera", user), h("label", { class: "field" }, "Password kamera", pw)),
      h("label", { class: "check" }, save, "Bila berhasil, simpan password ini untuk kamera ini"),
      h("div", { class: "row" }, h("button", { type: "button", onclick: () => m.close() }, "Tutup"), btn), out);
    const m = modal(`Uji password — ${c.name}`, form);
  }

  function codecLabel(v) {
    return { H265: "H.265 (HEVC)", H264: "H.264", MJPEG: "MJPEG", MPEG4: "MPEG-4" }[v] || v || "—";
  }
  function needsSetup(c) {
    if (!c.has_credentials && c.auth_required !== false) return "Kredensial kamera belum diisi (Kredensial massal, atau Detail → Edit).";
    if (!c.sub_stream_path) return c.onvif_xaddr ? "Path stream belum diketahui: Detail → Query ONVIF." :
      "Perangkat ini tidak mengumumkan ONVIF dan path stream belum diisi: isi path substream di Detail → Edit (atau perangkat ini bukan kamera RTSP).";
    return null;
  }
  async function snapshot(c, view) {
    const res = await api(`/api/cameras/${c.id}/snapshot`, { raw: true, query: { quality: "sub" } });
    if (!res.ok) { let m = `HTTP ${res.status}`; try { m = (await res.json()).detail || m; } catch {} throw new Error(`${c.name}: ${m}`); }
    const url = URL.createObjectURL(await res.blob());
    const img = h("img", { src: url, alt: `Snapshot ${c.name}` });
    img.onload = () => setTimeout(() => URL.revokeObjectURL(url), 1000);
    clear(view, img);
  }
  function liveView(c) {
    const status = h("p", { class: "muted small" }, "Membuka stream…");
    const img = h("img", { class: "live-view", alt: `Live ${c.name}` });
    const warn = needsSetup(c);
    const layer = makeLayer(), detInfo = h("span", { class: "small det-info" });
    const detBox = h("input", { type: "checkbox", checked: detectPref(), onchange: e => setDetectPref(e.target.checked) });
    const stopDetect = liveDetector(c.id, img, layer, detInfo);
    const m = modal(`Live — ${c.name}`, [warn ? notice(warn, "warn") : null, h("div", { class: "live-wrap" }, img, layer), status,
      h("div", { class: "toolbar" }, h("label", { class: "inline small" }, detBox, " Deteksi orang"), detInfo),
      h("p", { class: "faint small" }, "Kualitas substream. Stream otomatis berhenti saat jendela ini ditutup atau melewati batas sesi. " +
        "Kotak hijau = orang terlihat, magenta = kamera mode infrared (malam), kotak tebal berdenyut = orang bergerak.")],
      { wide: true, onClose: () => { stopDetect(); img.removeAttribute("src"); } });
    img.onload = () => { status.textContent = `Live · ${new Date().toLocaleTimeString("id-ID")}`; };
    img.onerror = async () => {
      // the MJPEG <img> cannot show the error body: ask the API for a reason via a snapshot attempt
      status.textContent = "Stream gagal dibuka.";
      try {
        const r = await api(`/api/cameras/${c.id}/snapshot`, { raw: true });
        if (!r.ok) { const d = await r.json().catch(() => ({})); status.textContent = `Stream gagal: ${d.detail || "HTTP " + r.status}`; }
      } catch (e) { status.textContent = `Stream gagal: ${e.message}`; }
    };
    img.src = `/api/cameras/${c.id}/live?quality=sub&_=${Date.now()}`;
    return m;
  }

  async function detail(id) {
    const [c, hist] = await Promise.all([api(`/api/cameras/${id}`), api(`/api/cameras/${id}/history`)]);
    const out = h("div");
    const checkBtn = manage ? h("button", { onclick: () => busy(checkBtn, async () => {
      const r = await api(`/api/cameras/${id}/check`, { method: "POST" });
      toast(`${c.name}: ${r.status}${r.error ? " — " + errText(r.error) : ""}`, r.status === "online" ? "ok" : "warn"); m.close(); await load(); detail(id);
    }) }, "Cek sekarang") : null;
    const testBtn = manage ? h("button", { onclick: () => testPassword(c) }, "Uji password") : null;
    const retryBtn = manage && c.login_paused_until ? h("button", { onclick: () => busy(retryBtn, async () => {
      try {
        const r = await api(`/api/cameras/${id}/check`, { method: "POST", query: { retry_login: true } });
        toast(`${c.name}: ${r.status}${r.error ? " — " + errText(r.error) : ""}`, r.status === "online" ? "ok" : "warn");
      } catch (e) { toast(e.status === 429 ? "Terlalu sering mencoba login ke kamera ini — tunggu sebentar." : e.message, "warn"); return; }
      m.close(); await load(); detail(id);
    }) }, "Uji ulang login sekarang") : null;
    const onvifBtn = manage ? h("button", { onclick: () => busy(onvifBtn, async () => {
      const r = await api(`/api/cameras/${id}/onvif`, { method: "POST" });
      clear(out, h("h3", {}, "Hasil ONVIF"), kv(Object.entries(r).filter(([k]) => !["profiles"].includes(k)).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)])),
        r.profiles ? h("pre", { class: "small wrap" }, JSON.stringify(r.profiles, null, 2)) : null);
      load();
    }) }, "Query ONVIF") : null;
    const detectBtn = manage ? h("button", { title: "Coba format URL RTSP umum (untuk kamera tanpa ONVIF)", onclick: () => busy(detectBtn, async () => {
      const r = await api(`/api/cameras/${id}/detect-rtsp`, { method: "POST" });
      const d = r.detection;
      clear(out, h("h3", {}, "Hasil deteksi RTSP"), kv([["Format", d.format], ["Path main", h("code", {}, d.main_path || "/")],
        ["Path substream", h("code", {}, d.sub_path || "/")], ["Codec", `${codecLabel(d.video_codec)} / ${codecLabel(d.sub_codec)}`],
        ["Format dicoba", String(d.tried)]]));
      toast(`${c.name}: format ${d.format}`, "ok"); load();
    }) }, "Deteksi RTSP") : null;
    const editBtn = manage ? h("button", { onclick: () => { m.close(); editForm(c); } }, "Edit") : null;
    const delBtn = manage ? h("button", { class: "danger", onclick: () => busy(delBtn, async () => {
      if (!await confirmDialog(`Hapus kamera ${c.name}? Riwayat kamera ikut terhapus.`)) return;
      await api(`/api/cameras/${id}`, { method: "DELETE" }); toast("Kamera dihapus", "ok"); m.close(); load();
    }) }, "Hapus") : null;
    const m = modal(c.name, [
      h("div", { class: "toolbar" }, checkBtn, testBtn, retryBtn, onvifBtn, detectBtn, editBtn, delBtn),
      c.auth_ok === false ? notice(c.login_paused_until
        ? `Kamera menolak password tersimpan. Agar akun kamera tidak terkunci, NEXUS tidak mencoba login lagi sampai ${pausedText(c)} ` +
          "(jeda bertambah 30 menit → 6 jam). Gunakan \"Uji password\" untuk mencoba password lain tanpa menyimpannya."
        : "Kamera menolak password tersimpan. Gunakan \"Uji password\".", "bad") : null,
      needsSetup(c) ? notice(needsSetup(c), "warn") : null,
      h("div", { class: "grid cols-2" },
        kv([["Status", badge(c.status || "unknown", c.status || "belum dicek")], ["IP", h("code", {}, c.ip + (c.channel ? ` · channel ${c.channel}` : ""))], ["Lokasi", c.location || "—"],
          ["Pabrikan / model", `${c.manufacturer || "—"} / ${c.model || "—"}`], ["Firmware", c.firmware || "—"], ["Serial", c.serial || "—"],
          ["PTZ", yesno(c.ptz)], ["Aktif", yesno(c.enabled)]]),
        kv([["RTSP", `${c.rtsp_ok === null ? "—" : c.rtsp_ok ? "OK" : "gagal"} · port ${c.rtsp_port ?? "—"}`], ["ONVIF", c.onvif_ok === null ? "—" : c.onvif_ok ? "OK" : "gagal"],
          ["ONVIF xaddr", c.onvif_xaddr || "—"], ["Butuh login", yesno(c.auth_required)], ["Login kamera OK", yesno(c.auth_ok)],
          ["Kredensial tersimpan", yesno(c.has_credentials)], ["Codec / resolusi", `${codecLabel(c.video_codec)} · main ${c.resolution_main || "—"} · sub ${c.resolution_sub || "—"}`],
          ["Dicek", `${dt(c.last_checked)} · respons ${ms(c.response_ms)}`], ["Terakhir online", dt(c.last_online)], ["Error terakhir", errText(c.last_error) || "—"]])),
      miniUptime("camera", id),
      out,
      h("h3", {}, "Riwayat (terbaru)"),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Waktu", "Status", "RTSP", "ONVIF", "Respons", "Error"].map(t => h("th", {}, t)))),
        h("tbody", {}, hist.slice(0, 50).map(x => h("tr", {}, h("td", { class: "nowrap" }, dt(x.ts)), h("td", {}, badge(x.status)),
          h("td", {}, x.rtsp_ok === null ? "—" : x.rtsp_ok ? "✓" : "✗"), h("td", {}, x.onvif_ok === null ? "—" : x.onvif_ok ? "✓" : "✗"),
          h("td", { class: "right nowrap" }, ms(x.response_ms)), h("td", { class: "small wrap" }, errText(x.error) || "")))))),
    ], { wide: true });
  }

  function editForm(c) {
    const f = {};
    const field = (key, label, attrs = {}) => { f[key] = h("input", { value: c?.[key] ?? "", ...attrs }); return h("label", { class: "field" }, label, f[key]); };
    const pw = h("input", { type: "password", autocomplete: "new-password", maxlength: 128, placeholder: c?.has_credentials ? "(tersimpan — kosongkan untuk tidak mengubah)" : "" });
    const clearCred = h("input", { type: "checkbox" });
    const enabled = h("input", { type: "checkbox", checked: c ? c.enabled : true });
    const save = h("button", { class: "primary", type: "submit" }, "Simpan");
    // suggestions: common RTSP URL formats (channel 1); the "Deteksi RTSP" button tries them automatically
    const mainList = h("datalist", { id: "rtsp-main-formats" }), subList = h("datalist", { id: "rtsp-sub-formats" });
    const pathLists = h("div", { hidden: true }, mainList, subList);
    api("/api/cameras/rtsp-formats").then(fs => {
      const fill = t => t.replaceAll("{ch}", "1").replaceAll("{ch0}", "0").replaceAll("{ch2}", "01");
      for (const f of fs) {
        mainList.append(h("option", { value: fill(f.main), label: f.name }));
        if (f.sub) subList.append(h("option", { value: fill(f.sub), label: f.name }));
      }
    }).catch(() => {});
    const form = h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(save, async () => {
      const body = {};
      for (const [k, el] of Object.entries(f)) {
        const v = el.value.trim();
        if (["rtsp_port", "http_port"].includes(k)) { if (v) body[k] = Number(v); }
        else if (k === "channel") { if (v) body.channel = Number(v); else if (c?.channel) body.channel = 0; }
        else if (v || c) body[k] = v;
      }
      if (pw.value) body.password = pw.value;
      if (c && clearCred.checked) body.clear_credentials = true;
      body.enabled = enabled.checked;
      if (c) await api(`/api/cameras/${c.id}`, { method: "PATCH", body });
      else await api("/api/cameras", { method: "POST", body });
      pw.value = "";
      toast("Kamera disimpan", "ok"); m.close(); load();
    }); } },
      h("div", { class: "grid cols-2" }, field("name", "Nama", { required: true, maxlength: 64 }), field("ip", "Alamat IP", { required: true, maxlength: 45 }),
        field("channel", "Channel DVR/NVR (kosongkan untuk kamera biasa)", { type: "number", min: 1, max: 256, placeholder: "mis. 2" }),
        field("location", "Lokasi", { maxlength: 128 }), field("rtsp_port", "Port RTSP", { type: "number", min: 1, max: 65535 }),
        field("main_stream_path", "Path main stream", { maxlength: 256, placeholder: "mis. Streaming/Channels/101", list: "rtsp-main-formats" }),
        field("sub_stream_path", "Path substream", { maxlength: 256, placeholder: "mis. Streaming/Channels/102", list: "rtsp-sub-formats" }),
        pathLists,
        field("username", "Username kamera", { maxlength: 64, autocomplete: "off" }), h("label", { class: "field" }, "Password kamera", pw),
        field("http_port", "Port HTTP", { type: "number", min: 1, max: 65535 }), field("snapshot_path", "Path snapshot HTTP", { maxlength: 256 })),
      h("label", { class: "check" }, enabled, "Aktifkan pemantauan"),
      c?.has_credentials ? h("label", { class: "check" }, clearCred, "Hapus kredensial tersimpan") : null,
      h("p", { class: "faint small" }, "Path stream bisa dikosongkan bila kamera mendukung ONVIF (diisi otomatis lewat Query ONVIF). Untuk kamera yang hanya bisa dilihat lewat DVR/NVR: isi IP DVR dan nomor channel-nya."),
      h("div", { class: "row" }, h("button", { type: "button", onclick: () => m.close() }, "Batal"), save));
    const m = modal(c ? `Edit — ${c.name}` : "Tambah kamera", form, { wide: true });
  }

  function bulkCredentials() {
    const user = h("input", { maxlength: 64, autocomplete: "off", required: true, value: "admin" });
    const pw = h("input", { type: "password", autocomplete: "new-password", maxlength: 128, required: true });
    const rejectedNow = cams.filter(x => x.auth_ok === false).length;
    const onlyFailed = h("input", { type: "checkbox", checked: rejectedNow > 0, onchange: () => { if (onlyFailed.checked) onlyMissing.checked = false; } });
    const onlyMissing = h("input", { type: "checkbox", checked: rejectedNow === 0, onchange: () => { if (onlyMissing.checked) onlyFailed.checked = false; } });
    const verify = h("input", { type: "checkbox", checked: true });
    const onvif = h("input", { type: "checkbox", checked: true });
    const out = h("div");
    const save = h("button", { class: "primary", type: "submit" }, "Simpan & uji");
    const form = h("form", { class: "form", onsubmit: ev => { ev.preventDefault(); busy(save, async () => {
      const r = await api("/api/cameras/credentials", { method: "POST", body: {
        username: user.value.trim(), password: pw.value, only_missing: onlyMissing.checked, only_failed: onlyFailed.checked,
        verify_first: verify.checked, onvif: onvif.checked } });
      pw.value = "";
      const ns = r.not_saved || [];
      clear(out, notice(`${r.updated} kamera diperbarui — login RTSP berhasil ${r.auth_ok}, ditolak ${r.auth_failed}.` +
          (ns.length ? ` ${ns.length} kamera tidak disimpan (password lama tetap dipakai).` : ""),
          r.auth_failed ? "warn" : ""),
        ns.length ? h("div", { class: "table-wrap" }, h("table", { class: "not-saved" }, h("thead", {}, h("tr", {}, ["Kamera", "IP", "Hasil uji", "Keterangan"].map(t => h("th", {}, t)))),
          h("tbody", {}, ns.map(x => h("tr", {}, h("td", {}, x.name), h("td", {}, x.ip),
            h("td", {}, x.tested === false ? badge("bad", x.locked ? "terkunci?" : "ditolak") : badge("warn", "tidak diuji")),
            h("td", { class: "small" }, errText(x.error) || "")))))) : null,
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["IP", "ONVIF", "Format RTSP", "Status", "Login RTSP", "Keterangan"].map(t => h("th", {}, t)))),
          h("tbody", {}, r.results.map(x => h("tr", {}, h("td", {}, x.ip), h("td", {}, x.onvif ?? "—"), h("td", { class: "small" }, x.rtsp_format || (x.rtsp_detect_error ? "tidak terdeteksi" : "—")), h("td", {}, badge(x.status)),
            h("td", {}, yesno(x.rtsp_auth_ok)), h("td", { class: "small" }, x.error || x.rtsp_detect_error || "")))))));
      load();
    }); } },
      h("p", { class: "faint small" }, "Satu username/password untuk banyak kamera. Disimpan terenkripsi (AES-256-GCM) dan tidak pernah ditampilkan lagi. " +
        "Setelah disimpan NEXUS membaca profil stream via ONVIF dan langsung menguji login RTSP setiap kamera."),
      h("div", { class: "grid cols-2" }, h("label", { class: "field" }, "Username kamera", user), h("label", { class: "field" }, "Password kamera", pw)),
      h("label", { class: "check" }, onlyFailed, `Hanya kamera yang login-nya ditolak (${rejectedNow})`),
      h("label", { class: "check" }, onlyMissing, "Hanya kamera yang belum punya kredensial"),
      h("label", { class: "check" }, verify, "Uji dulu — simpan hanya di kamera yang menerima password ini"),
      h("p", { class: "faint small" }, "Tips: punya beberapa kemungkinan password? Centang \"login ditolak\" + \"uji dulu\", lalu coba satu per satu. " +
        "Kamera yang cocok langsung hijau; sisanya tetap dengan password lama. Tiap kamera dicoba sekali per percobaan."),
      h("label", { class: "check" }, onvif, "Ambil profil stream via ONVIF"),
      h("div", { class: "row" }, h("button", { type: "button", onclick: () => m.close() }, "Tutup"), save), out);
    const m = modal("Kredensial massal", form, { wide: true });
  }

  async function discover() {
    const r = await api("/api/cameras/discover", { method: "POST", query: { timeout: 4 } });
    toast(`ONVIF: ${r.found} perangkat menjawab, ${r.updated_cameras} kamera diperbarui`, "ok"); load();
  }
  async function importFromDevices() {
    if (!await confirmDialog("Buat entri kamera untuk semua perangkat berkategori CCTV yang belum terdaftar?", { danger: false })) return;
    const r = await api("/api/cameras/import", { method: "POST", body: {} });
    toast(`${r.created} kamera ditambahkan`, "ok"); load();
  }
  function exportCsv() {
    downloadCsv(`nexus-cctv-${new Date().toISOString().slice(0, 10)}.csv`, [
      { key: "name", label: "Nama" }, { key: "ip", label: "IP" }, { key: "location", label: "Lokasi" }, { key: "manufacturer", label: "Pabrikan" },
      { key: "model", label: "Model" }, { key: "status", label: "Status" }, { label: "RTSP", value: c => c.rtsp_ok === null ? "" : c.rtsp_ok ? "OK" : "gagal" },
      { label: "ONVIF", value: c => c.onvif_ok === null ? "" : c.onvif_ok ? "OK" : "gagal" }, { key: "response_ms", label: "Respons (ms)" },
      { label: "Dicek", value: c => dt(c.last_checked) }, { key: "last_error", label: "Error terakhir" }], cams);
  }

  await load();
  const refresh = debounce(load, 1500);
  const unsub = subscribe("camera.", refresh);
  return () => unsub();
}
