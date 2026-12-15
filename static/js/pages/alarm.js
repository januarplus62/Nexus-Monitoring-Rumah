// Alarm Orang: schedule person detection on chosen cameras; alarms with photos go to Notification Center + Telegram.
import { h, clear, api, can, busy, badge, panel, notice, pageHead, toast, modal, dt, ago, num } from "../core.js";

const SENS = [[0.5, "Tinggi (lebih peka, bisa lebih banyak alarm palsu)"], [0.6, "Normal (disarankan)"], [0.75, "Rendah (hanya orang yang sangat jelas)"]];

export async function render(root, { subscribe }) {
  const manage = can("cameras.manage"), live = can("cameras.live");
  const statusBox = h("div"), formBox = h("div"), testBox = h("div"), gallery = h("div", { class: "alarm-grid" });
  const cams = (await api("/api/cameras")).sort((a, b) => a.name.localeCompare(b.name));
  clear(root, pageHead("Alarm Orang"),
    panel("Status", statusBox),
    manage ? panel("Pengaturan", formBox) : null,
    manage ? panel("Uji alarm", testBox) : null,
    panel("Riwayat alarm", gallery));
  [...root.children].forEach(c => c.style.marginBottom = "14px");

  let st = null;
  async function loadStatus() {
    st = await api("/api/alarm/status");
    const s = st.settings, n = st.stats.watching.length;
    const state = !s.enabled ? badge("off", "Mati")
      : st.armed ? badge("ok", `AKTIF — memantau ${n} kamera`)
      : badge("warn", s.mode === "always" ? "Menunggu" : `Siaga — aktif ${s.start}–${s.end}`);
    const tg = st.telegram;
    clear(statusBox,
      h("div", { class: "alarm-state" }, state,
        h("span", { class: "faint small" }, s.mode === "always" ? "24 jam" : `Jadwal ${s.start}–${s.end} · ${s.days.length === 7 ? "setiap hari" : s.days.map(d => st.days[d]).join(", ")}`)),
      !st.detector ? notice("Deteksi orang tidak tersedia di server ini (model atau OpenCV tidak terpasang), alarm tidak bisa berjalan.", "bad") : null,
      !tg.configured ? notice("Telegram belum dikonfigurasi: alarm hanya muncul di Notification Center. Atur bot di Notification Center.", "warn")
        : !tg.enabled ? notice("Kanal Telegram dimatikan di Notification Center: alarm tidak dikirim ke Telegram.", "warn")
        : !tg.gets_alarms ? notice("Kategori 'CCTV: orang terdeteksi' tidak dipilih untuk Telegram di Notification Center.", "warn")
        : h("p", { class: "small" }, "✓ Alarm dikirim ke Telegram beserta foto."),
      h("p", { class: "faint small" }, `Pemeriksaan: ${num(st.stats.checks, 0)} · terdeteksi: ${st.stats.hits} · tidak terkonfirmasi (diabaikan): ${st.stats.unconfirmed} · alarm: ${st.stats.alarms}`
        + (st.stats.last_cycle ? ` · putaran terakhir ${ago(st.stats.last_cycle)}` : "")),
      Object.keys(st.errors).length ? h("details", { class: "small" }, h("summary", {}, `${Object.keys(st.errors).length} kamera gagal diambil gambarnya`),
        h("ul", {}, Object.entries(st.errors).map(([id, e]) => h("li", {}, `${cams.find(c => c.id === Number(id))?.name || id}: ${e.error}`)))) : null);
  }

  function form() {
    const s = st.settings;
    const enabled = h("input", { type: "checkbox", checked: s.enabled });
    const mode = h("select", {}, h("option", { value: "schedule", selected: s.mode === "schedule" }, "Sesuai jadwal"), h("option", { value: "always", selected: s.mode === "always" }, "24 jam"));
    const start = h("input", { type: "time", value: s.start }), end = h("input", { type: "time", value: s.end });
    const days = st.days.map((d, i) => h("input", { type: "checkbox", checked: s.days.includes(i), value: i }));
    const sched = h("div", { class: "alarm-row" }, h("label", { class: "field" }, "Mulai", start), h("label", { class: "field" }, "Selesai", end),
      h("div", { class: "field" }, "Hari", h("div", { class: "rep-sections" }, days.map((cb, i) => h("label", {}, cb, " ", st.days[i])))));
    const allCams = h("input", { type: "checkbox", checked: !s.cameras.length });
    const camBoxes = cams.map(c => h("input", { type: "checkbox", value: c.id, checked: !s.cameras.length || s.cameras.includes(c.id) }));
    const camList = h("div", { class: "rep-sections alarm-cams" }, cams.map((c, i) => h("label", {}, camBoxes[i], " ", c.name)));
    const sens = h("select", {}, SENS.map(([v, t]) => h("option", { value: v, selected: Math.abs(s.min_score - v) < 0.01 }, t)));
    const interval = h("input", { type: "number", min: 3, max: 300, value: s.interval_s });
    const cooldown = h("input", { type: "number", min: 1, max: 1440, value: Math.round(s.cooldown_s / 60) });
    const confirm = h("input", { type: "checkbox", checked: s.confirm });
    const sync = () => { sched.hidden = mode.value === "always"; camList.classList.toggle("disabled", allCams.checked); camBoxes.forEach(b => b.disabled = allCams.checked); };
    mode.onchange = allCams.onchange = sync; sync();
    const save = h("button", { class: "primary", onclick: () => busy(save, async () => {
      const body = { enabled: enabled.checked, mode: mode.value, start: start.value, end: end.value,
        days: days.filter(d => d.checked).map(d => Number(d.value)),
        cameras: allCams.checked ? [] : camBoxes.filter(b => b.checked).map(b => Number(b.value)),
        min_score: Number(sens.value), interval_s: Number(interval.value), cooldown_s: Number(cooldown.value) * 60, confirm: confirm.checked };
      if (!allCams.checked && !body.cameras.length) throw new Error("Pilih minimal satu kamera");
      await api("/api/alarm/settings", { method: "PUT", body });
      toast("Pengaturan alarm disimpan", "ok"); await loadStatus();
    }) }, "Simpan");
    clear(formBox,
      h("label", { class: "alarm-switch" }, enabled, " Alarm orang aktif"),
      h("div", { class: "alarm-row" }, h("label", { class: "field" }, "Waktu aktif", mode)), sched,
      h("div", { class: "field" }, h("label", {}, allCams, " Semua kamera"), camList),
      h("div", { class: "alarm-row" },
        h("label", { class: "field" }, "Kepekaan", sens),
        h("label", { class: "field" }, "Periksa tiap kamera setiap (detik)", interval),
        h("label", { class: "field" }, "Jeda alarm per kamera (menit)", cooldown)),
      h("label", {}, confirm, " Konfirmasi dengan gambar kedua sebelum alarm (mengurangi alarm palsu)"),
      h("p", { class: "faint small" }, "Kamera diperiksa bergiliran. Gambar dari Video Wall dipakai ulang bila masih baru. Foto alarm disimpan 30 hari (maks. 500)."),
      save);
  }

  function testPanel() {
    const sel = h("select", { "aria-label": "Kamera uji" }, cams.map(c => h("option", { value: c.id }, c.name)));
    const out = h("div");
    const run = send => async e => busy(e.currentTarget, async () => {
      const r = await api("/api/alarm/test", { method: "POST", body: { camera_id: Number(sel.value), send } });
      clear(out, h("p", { class: "small" }, `${r.camera}: ${r.persons} orang terdeteksi (${r.candidates} kandidat) · ${r.infrared ? "inframerah" : "berwarna"} · ${num(r.seconds, 1)} dtk`),
        r.telegram ? notice(r.telegram.ok ? `Terkirim ke Telegram (${r.telegram.detail})` : `Gagal kirim ke Telegram: ${r.telegram.detail}`, r.telegram.ok ? "ok" : "bad") : null,
        h("img", { class: "alarm-test-img", src: `data:image/jpeg;base64,${r.image}`, alt: `Uji ${r.camera}` }));
    });
    const album = async e => busy(e.currentTarget, async () => {
      clear(out, h("p", { class: "faint small" }, "Mengambil gambar semua kamera dan menjalankan deteksi… (bisa ±1 menit)"));
      let r;
      try { r = await api("/api/alarm/test-telegram", { method: "POST" }); }
      catch (err) { clear(out, notice(`Uji gagal: ${err.message}`, "bad")); throw err; }
      const ok = r.cameras.filter(c => c.ok), bad = r.cameras.filter(c => !c.ok);
      clear(out,
        h("p", { class: "small" }, `${ok.length} foto dari ${r.cameras.length} kamera · ${num(r.seconds, 1)} dtk`
          + (r.skipped_over_max ? ` · ${r.skipped_over_max} kamera lain tidak ikut (batas 100 kamera per uji)` : "")),
        r.telegram.map(t => notice(t.ok ? `Terkirim ke chat ${t.chat_id}: ${t.detail}` : `Gagal kirim ke chat ${t.chat_id} (${t.sent}/${t.albums} album terkirim): ${t.detail}`, t.ok ? "ok" : "bad")),
        bad.length ? h("details", { class: "small" }, h("summary", {}, `${bad.length} kamera gagal diambil gambarnya`),
          h("ul", {}, bad.map(c => h("li", {}, `${c.camera}: ${c.error}`)))) : null,
        h("div", { class: "alarm-grid" }, ok.map(c => h("div", { class: `alarm-card${c.infrared ? " ir" : ""}` },
          h("img", { src: `data:image/jpeg;base64,${c.image}`, alt: `Uji ${c.camera}` }),
          h("div", { class: "alarm-meta" }, h("strong", {}, c.camera), h("span", { class: "faint small" }, `${c.persons} orang terdeteksi`))))));
    });
    clear(testBox, h("div", { class: "alarm-row" }, sel, h("button", { onclick: run(false) }, "Uji sekarang"),
      h("button", { onclick: album }, "Uji & kirim ke Telegram (semua kamera)")),
      h("p", { class: "faint small" }, "\"Uji sekarang\" memeriksa kamera yang dipilih. \"Uji & kirim ke Telegram\" memeriksa semua kamera yang dipantau alarm dan mengirim fotonya sebagai album berurutan (Telegram membatasi 10 foto per album) ke chat notifikasi dan chat id tambahan (Command Center). Tidak membuat alarm atau menyimpan foto."), out);
  }

  async function loadEvents() {
    const rows = await api("/api/alarm/events", { query: { limit: 60 } });
    if (!rows.length) { clear(gallery, h("p", { class: "faint empty" }, "Belum ada alarm.")); return; }
    clear(gallery, rows.map(r => {
      const img = live && r.photo_available ? h("img", { src: `/api/alarm/photo/${encodeURIComponent(r.photo)}`, alt: r.title, loading: "lazy" }) : h("div", { class: "alarm-nophoto faint small" }, live ? "foto tidak tersedia" : "foto perlu izin live view");
      const card = h("button", { class: `alarm-card${r.infrared ? " ir" : ""}`, title: r.message, onclick: () => {
        if (!(live && r.photo_available)) return;
        modal(r.title, [h("img", { class: "alarm-big", src: `/api/alarm/photo/${encodeURIComponent(r.photo)}`, alt: r.title }), h("p", { class: "small" }, r.message)], { wide: true });
      } }, img, h("div", { class: "alarm-meta" }, h("strong", {}, r.camera || r.title),
        h("span", { class: "faint small" }, `${dt(r.ts)}${r.repeat_count ? ` · +${r.repeat_count}x` : ""}${r.infrared ? " · malam" : ""}`)));
      return card;
    }));
  }

  await loadStatus();
  if (manage) { form(); testPanel(); }
  await loadEvents();
  let stopped = false;
  const timer = setInterval(() => { if (!stopped && !document.hidden) loadStatus().catch(() => {}); }, 15000);
  const unsub = subscribe("notification.", m => { if (m.payload?.category === "camera.person") loadEvents().catch(() => {}); });
  return () => { stopped = true; clearInterval(timer); unsub && unsub(); };
}
