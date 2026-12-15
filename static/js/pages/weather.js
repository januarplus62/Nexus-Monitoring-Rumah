// NEXUS Live Location & Weather. Two views:
//  * Lokasi NEXUS: the site location an administrator saved; weather refreshed by the server every 10 minutes.
//  * Lokasi saya: this browser's location, only after the user presses Detect (browser permission prompt) or picks a
//    place manually. Coordinates go to NEXUS in POST bodies, are not stored on the server and are remembered in this
//    browser only if the user ticks "Ingat di browser ini". No background tracking (getCurrentPosition, never watch).
import { h, clear, api, can, dt, ago, num, pageHead, notice, busy, toast, modal, confirmDialog, debounce } from "../core.js";
import { lineChart } from "../chart.js";
import { icon, temp, pct, hhmm, dayName, freshness } from "../weather_view.js";

const ME_KEY = "nexus.weather.me";
const SEV = { Extreme: "ekstrem", Severe: "berat", Moderate: "sedang", Minor: "ringan", Unknown: "—" };
const safe = u => /^https:\/\//i.test(u || "") ? u : null;
const fix = v => v === null || v === undefined ? "—" : Number(v).toFixed(5);
let leafletP = null;

function loadLeaflet() {
  if (!leafletP) {
    if (!document.querySelector('link[data-leaflet]'))
      document.head.append(h("link", { rel: "stylesheet", href: "/static/vendor/leaflet/leaflet.css", dataset: { leaflet: "1" } }));
    leafletP = import("/static/vendor/leaflet/leaflet-src.esm.js").then(L => { L.Icon.Default.imagePath = "/static/vendor/leaflet/images/"; return L; });
  }
  return leafletP;
}

export async function render(root, { subscribe }) {
  const admin = can("system.manage");
  const remembered = (() => { try { return JSON.parse(localStorage.getItem(ME_KEY) || "null"); } catch { return null; } })();
  const st = { mode: "site", site: null, me: remembered, meData: null, busyLoc: false };

  // ------------------------------------------------------------------ layout
  const btnDetect = h("button", { class: "primary", onclick: () => detect(btnDetect) }, "📍 Detect My Location");
  const btnRefresh = h("button", { onclick: () => refreshLocation(btnRefresh) }, "⟳ Refresh Location");
  const btnMaps = h("a", { class: "btn", target: "_blank", rel: "noopener noreferrer" }, "Open Google Maps ↗");
  const btnManual = h("button", { onclick: () => manualDialog() }, "🔎 Manual Location");
  const tabs = h("div", { class: "tabs", role: "tablist" });
  const consentLine = h("p", { class: "faint small wx-privacy" });
  const locCard = h("section", { class: "panel wx-loc" });
  const curCard = h("section", { class: "panel wx-cur" });
  const hourly = h("section", { class: "panel" });
  const weekly = h("section", { class: "panel" });
  const bmkgBox = h("section", { class: "panel" });
  const alertsBox = h("section", { class: "panel wx-alerts" });
  const mapEl = h("div", { class: "wx-map", role: "region", "aria-label": "Peta lokasi" });
  const mapBox = h("section", { class: "panel" }, h("div", { class: "env-head" }, h("h2", {}, "Peta Interaktif"),
    h("span", { class: "faint small" }, "Klik peta untuk memilih lokasi manual")), mapEl,
    h("p", { class: "faint small" }, "Peta © kontributor OpenStreetMap (ODbL), disajikan lewat server NEXUS dengan cache."));
  const apiBox = h("section", { class: "panel" });

  clear(root, pageHead("Lokasi & Cuaca", btnDetect, btnRefresh, btnMaps, btnManual), tabs, consentLine,
    h("div", { class: "grid wx-top" }, locCard, curCard), alertsBox, hourly,
    h("div", { class: "grid cols-2" }, weekly, bmkgBox), mapBox, apiBox);
  root.querySelectorAll(".grid").forEach(g => g.style.marginBottom = "14px");
  [alertsBox, hourly, mapBox].forEach(x => x.style.marginBottom = "14px");

  function drawTabs() {
    clear(tabs, [["site", "Lokasi NEXUS"], ["me", "Lokasi saya (browser ini)"]].map(([k, t]) =>
      h("button", { role: "tab", class: st.mode === k ? "active" : null, "aria-selected": String(st.mode === k),
        onclick: () => { st.mode = k; drawTabs(); draw(); if (k === "me" && st.me && !st.meData) loadMe(); } }, t)));
    consentLine.textContent = st.mode === "site"
      ? "Lokasi NEXUS disimpan di server oleh administrator dan dipakai untuk dashboard, ticker dan peringatan. Cuaca diperbarui otomatis tiap 10 menit."
      : "Lokasi browser hanya diambil saat Anda menekan Detect / Refresh (dengan izin browser) dan tidak disimpan di server. Tidak ada pelacakan di latar belakang.";
  }

  // ------------------------------------------------------------------ data
  const current = () => st.mode === "site" ? st.site : st.meData;
  const loc = () => {
    if (st.mode === "site") { const s = st.site && st.site.site; return s ? { ...s.place, ...s, place: s.place } : null; }
    return st.me;
  };

  async function loadSite() {
    try { st.site = await api("/api/weather/site"); }
    catch (e) { if (e.status !== 401) toast(e.message, "bad"); }
    if (st.mode === "site") draw();
  }

  async function loadMe() {
    if (!st.me) return draw();
    try {
      st.meData = await api("/api/weather/point", { method: "POST", body: { lat: st.me.lat, lon: st.me.lon, adm4: st.me.adm4 || null } });
    } catch (e) { if (e.status !== 401) toast(e.message, "bad"); }
    if (st.me.remember) localStorage.setItem(ME_KEY, JSON.stringify(st.me));
    draw();
  }

  async function setMe(lat, lon, extra = {}) {
    st.mode = "me"; drawTabs();
    clear(locCard, h("h2", {}, "Lokasi"), h("p", { class: "muted" }, h("span", { class: "spinner" }), " Mencari alamat…"));
    let place = {};
    try { place = await api("/api/weather/geocode/reverse", { method: "POST", body: { lat, lon } }); }
    catch (e) { if (e.status !== 401) toast(`Alamat tidak ditemukan: ${e.message}`, "warn"); }
    const cand = (place.bmkg_candidates || [])[0];
    st.me = { ...place, ...extra, lat, lon, name: extra.name || place.name || place.desa || `${lat.toFixed(4)}, ${lon.toFixed(4)}`,
      adm4: cand ? cand.kode : null, wilayah: cand || null, remember: st.me ? !!st.me.remember : false };
    delete st.me.address; delete st.me.bmkg_candidates;
    st.meData = null;
    await loadMe();
  }

  // ------------------------------------------------------------------ location actions
  function geolocate() {
    return new Promise((resolve, reject) => {
      if (!window.isSecureContext) return reject(new Error("Lokasi browser hanya tersedia lewat HTTPS (mis. alamat Tailscale https://…). Gunakan Manual Location."));
      if (!navigator.geolocation) return reject(new Error("Browser ini tidak mendukung Geolocation. Gunakan Manual Location."));
      navigator.geolocation.getCurrentPosition(resolve, err => reject(Object.assign(new Error(
        err.code === 1 ? "Izin lokasi ditolak. Anda bisa memilih lokasi secara manual."
          : err.code === 3 ? "Waktu habis saat mencari lokasi. Coba lagi atau pilih manual." : "Lokasi tidak tersedia. Pilih lokasi manual."), { code: err.code })),
        { enableHighAccuracy: true, timeout: 20000, maximumAge: 60000 });
    });
  }

  async function detect(btn, { askConsent = true } = {}) {
    if (askConsent && sessionStorage.getItem("nexus.geo.consent") !== "1") {
      const ok = await confirmDialog("NEXUS akan meminta lokasi perangkat ini dari browser (Anda akan melihat permintaan izin). " +
        "Lokasi dipakai sekali untuk menampilkan alamat dan cuaca, tidak disimpan di server, dan tidak dilacak di latar belakang. Lanjutkan?",
        { danger: false, okText: "Ya, deteksi lokasi" });
      if (!ok) return;
      sessionStorage.setItem("nexus.geo.consent", "1");
    }
    await busy(btn, async () => {
      try {
        const p = await geolocate();
        await setMe(p.coords.latitude, p.coords.longitude, { accuracy: Math.round(p.coords.accuracy), source: "gps" });
        toast("Lokasi terdeteksi", "ok");
      } catch (e) {
        toast(e.message, "warn", 7000);
        if (e.code === 1 || !window.isSecureContext) manualDialog();
      }
    });
  }

  async function refreshLocation(btn) {
    if (st.mode === "site" || !st.me) return detect(btn);
    if (st.me.source === "gps") return detect(btn, { askConsent: false });
    await busy(btn, loadMe);           // manual location: refresh the weather for it
  }

  function manualDialog() {
    const q = h("input", { type: "search", placeholder: "Nama tempat, desa, kecamatan atau kota…", maxlength: 120, autocomplete: "off" });
    const list = h("div", { class: "wx-results" });
    const latI = h("input", { inputmode: "decimal", placeholder: "-6.2088", maxlength: 12 });
    const lonI = h("input", { inputmode: "decimal", placeholder: "106.8456", maxlength: 12 });
    const go = h("button", { class: "primary", type: "submit" }, "Cari");
    const m = modal("Manual Location", [
      h("form", { class: "form", onsubmit: async ev => {
        ev.preventDefault();
        const r = await busy(go, () => api("/api/weather/geocode/search", { method: "POST", body: { q: q.value } }));
        if (!r) return;
        clear(list, r.items.length ? r.items.map(p => h("button", { class: "wx-result", type: "button", onclick: () => { m.close(); setMe(p.place_lat, p.place_lon, { name: p.name, source: "manual" }); } },
          h("strong", {}, p.name || p.desa || "—"), h("span", { class: "faint small" }, p.display_name),
          p.bmkg_candidates?.[0] ? h("span", { class: "small wx-bmkg" }, `BMKG: ${p.bmkg_candidates[0].label}`) : null))
          : notice("Tidak ditemukan. Coba nama lain atau isi koordinat.", "warn"));
      } }, h("label", {}, "Cari lokasi (OpenStreetMap)", h("div", { class: "row" }, q, go))),
      list,
      h("form", { class: "form", onsubmit: ev => {
        ev.preventDefault();
        const lat = Number(latI.value.replace(",", ".")), lon = Number(lonI.value.replace(",", "."));
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return toast("Koordinat tidak valid", "bad");
        m.close(); setMe(lat, lon, { source: "manual" });
      } }, h("label", {}, "Atau koordinat (latitude, longitude)", h("div", { class: "row" }, latI, lonI, h("button", { type: "submit" }, "Pakai")))),
      h("p", { class: "faint small" }, "Tip: Anda juga bisa mengklik peta di halaman ini.")]);
    q.focus();
  }

  function bmkgDialog(onPick) {
    const q = h("input", { type: "search", placeholder: "Nama desa/kelurahan (min. 3 huruf)…", maxlength: 80 });
    const list = h("div", { class: "wx-results" });
    const sels = [0, 1, 2, 3].map(i => h("select", { "aria-label": ["Provinsi", "Kabupaten/Kota", "Kecamatan", "Desa/Kelurahan"][i], disabled: i > 0 }));
    const fill = async (i, parent) => {
      const r = await api("/api/weather/wilayah", { query: parent ? { parent } : {} });
      clear(sels[i], h("option", { value: "" }, ["— Provinsi —", "— Kabupaten/Kota —", "— Kecamatan —", "— Desa/Kelurahan —"][i]),
        r.items.map(x => h("option", { value: x.kode }, x.nama)));
      sels[i].disabled = false;
      for (let j = i + 1; j < 4; j++) { clear(sels[j]); sels[j].disabled = true; }
    };
    sels.forEach((s, i) => s.addEventListener("change", () => {
      if (!s.value) return;
      if (i < 3) fill(i + 1, s.value);
      else { m.close(); onPick(s.value, sels.map(x => x.selectedOptions[0]?.textContent).reverse().join(", ")); }
    }));
    q.addEventListener("input", debounce(async () => {
      if (q.value.trim().length < 3) return clear(list);
      try {
        const r = await api("/api/weather/wilayah", { query: { q: q.value.trim() } });
        clear(list, r.items.map(x => h("button", { class: "wx-result", type: "button", onclick: () => { m.close(); onPick(x.kode, x.label); } },
          h("strong", {}, x.desa), h("span", { class: "faint small" }, `${x.label} · ${x.kode}`))));
      } catch (e) { clear(list, notice(e.message, "bad")); }
    }, 300));
    const m = modal("Wilayah prakiraan BMKG (desa/kelurahan)", [h("label", {}, "Cari", q), list,
      h("p", { class: "faint small" }, "atau pilih bertingkat:"), h("div", { class: "form" }, sels),
      h("p", { class: "faint small" }, "Kode wilayah Kepmendagri 2025; BMKG menyediakan prakiraan per desa/kelurahan.")], { wide: true });
    fill(0, null);
  }

  async function saveAsSite() {
    const me = st.me;
    const ok = await confirmDialog(`Simpan "${me.name}" (${fix(me.lat)}, ${fix(me.lon)}) sebagai lokasi NEXUS? Koordinat ini akan disimpan di server ` +
      "dan dipakai untuk Environment Status, ticker dan peringatan dini BMKG untuk semua pengguna NEXUS.", { danger: false, okText: "Ya, simpan" });
    if (!ok) return;
    const name = me.name;
    const r = await busy(null, () => api("/api/weather/site", { method: "PUT", body: { name, lat: me.lat, lon: me.lon, adm4: me.adm4 || null,
      place: { desa: me.desa, kecamatan: me.kecamatan, kotkab: me.kotkab, provinsi: me.provinsi, negara: me.negara,
        country_code: me.country_code, display_name: me.display_name } } }));
    if (r) { st.site = r; st.mode = "site"; drawTabs(); draw(); toast("Lokasi NEXUS disimpan", "ok"); }
  }

  // ------------------------------------------------------------------ drawing
  function drawLocation() {
    const l = loc();
    if (!l) {
      clear(locCard, h("h2", {}, "Lokasi"), st.mode === "site"
        ? notice(admin ? "Lokasi NEXUS belum diatur. Tekan Detect My Location atau Manual Location, lalu \"Jadikan lokasi NEXUS\"."
          : "Lokasi NEXUS belum diatur oleh administrator. Anda tetap bisa melihat cuaca lokasi Anda sendiri.", "")
        : notice("Tekan Detect My Location (browser akan meminta izin) atau Manual Location.", ""));
      btnMaps.removeAttribute("href"); btnMaps.classList.add("disabled");
      return;
    }
    btnMaps.href = `https://www.google.com/maps/search/?api=1&query=${l.lat},${l.lon}`; btnMaps.classList.remove("disabled");
    const wil = l.wilayah;
    const changeBmkg = (st.mode === "me" || admin) ? h("button", { class: "small", onclick: () => bmkgDialog(async (kode, label) => {
      if (st.mode === "me") { st.me.adm4 = kode; st.me.wilayah = { kode, label }; st.meData = null; await loadMe(); }
      else {
        const s = st.site.site;
        const r = await busy(null, () => api("/api/weather/site", { method: "PUT", body: { name: s.name, lat: s.lat, lon: s.lon, adm4: kode, place: s.place } }));
        if (r) { st.site = r; draw(); toast("Wilayah BMKG diperbarui", "ok"); }
      }
    }) }, wil ? "Ganti" : "Pilih") : null;
    const remember = st.mode === "me" ? h("label", { class: "check small" }, h("input", { type: "checkbox", checked: !!st.me.remember, onchange: ev => {
      st.me.remember = ev.target.checked;
      if (ev.target.checked) localStorage.setItem(ME_KEY, JSON.stringify(st.me)); else localStorage.removeItem(ME_KEY);
    } }), "Ingat lokasi ini di browser ini") : null;
    clear(locCard,
      h("div", { class: "env-head" }, h("h2", {}, st.mode === "site" ? "Lokasi NEXUS" : "Lokasi saya"),
        st.mode === "me" ? h("span", { class: "faint small" }, l.source === "gps" ? `GPS/browser ±${l.accuracy ?? "?"} m` : "manual") : null),
      h("div", { class: "wx-place" }, l.name),
      h("dl", { class: "kv" },
        h("dt", {}, "Desa/Kelurahan"), h("dd", {}, l.desa || wil?.desa || "—"),
        h("dt", {}, "Kecamatan"), h("dd", {}, l.kecamatan || wil?.kecamatan || "—"),
        h("dt", {}, "Kota/Kabupaten"), h("dd", {}, l.kotkab || wil?.kotkab || "—"),
        h("dt", {}, "Provinsi"), h("dd", {}, l.provinsi || wil?.provinsi || "—"),
        h("dt", {}, "Negara"), h("dd", {}, l.negara || "—"),
        h("dt", {}, "Latitude, Longitude"), h("dd", { class: "mono" }, `${fix(l.lat)}, ${fix(l.lon)}`),
        h("dt", {}, "Wilayah BMKG"), h("dd", {}, wil ? h("span", {}, wil.label, h("span", { class: "faint" }, ` (${wil.kode})`)) : h("span", { class: "faint" }, "belum dipilih"), " ", changeBmkg)),
      remember,
      st.mode === "me" && admin ? h("div", { class: "row-actions left" }, h("button", { class: "small", onclick: saveAsSite }, "Jadikan lokasi NEXUS")) : null,
      st.mode === "site" && admin && st.site?.site ? h("div", { class: "row-actions left" },
        h("button", { class: "small", onclick: ev => busy(ev.target, async () => { st.site = await api("/api/weather/refresh", { method: "POST" }); draw(); toast("Data cuaca diperbarui", "ok"); }) }, "Perbarui data sekarang"),
        h("button", { class: "small danger", onclick: async () => {
          if (await confirmDialog("Hapus lokasi NEXUS dari server? Environment Status dan peringatan lokasi akan berhenti.")) {
            await busy(null, () => api("/api/weather/site", { method: "DELETE" })); await loadSite();
          } } }, "Hapus lokasi NEXUS")) : null,
      st.mode === "site" && st.site?.site ? h("p", { class: "faint small" }, `Disimpan oleh ${st.site.site.saved_by || "—"} · ${dt(st.site.site.saved_at)}`) : null);
  }

  function drawCurrent() {
    const d = current(), om = d && d.open_meteo, c = om && om.data && om.data.current;
    if (!c) { clear(curCard, h("h2", {}, "Cuaca Saat Ini"), om && om.error ? notice(`Open-Meteo: ${om.error}`, "bad") : h("p", { class: "muted" }, loc() ? "Memuat…" : "Pilih lokasi terlebih dahulu.")); return; }
    const kv = (k, v) => h("div", { class: "wx-cell" }, h("span", { class: "faint small" }, k), h("strong", {}, v));
    clear(curCard,
      h("div", { class: "env-head" }, h("h2", {}, "Cuaca Saat Ini"), freshness(om, "Open-Meteo")),
      h("div", { class: "wx-now" },
        h("span", { class: "wx-big-icon", "aria-hidden": "true" }, icon(c.icon, c.is_day)),
        h("div", {}, h("div", { class: "wx-big" }, temp(c.temperature)), h("div", { class: "wx-cond" }, c.condition),
          h("div", { class: "muted small" }, `Terasa ${temp(c.feels_like)}`))),
      h("div", { class: "wx-grid" },
        kv("Kelembapan", pct(c.humidity)), kv("Angin", `${num(c.wind_speed, 1)} km/j ${c.wind_dir_text || ""}`),
        kv("Arah angin", c.wind_dir === null ? "—" : `${Math.round(c.wind_dir)}°`), kv("Tekanan", c.pressure === null ? "—" : `${num(c.pressure, 0)} hPa`),
        kv("Awan", pct(c.cloud_cover)), kv("Curah hujan", c.precipitation === null ? "—" : `${num(c.precipitation, 1)} mm`),
        kv("Indeks UV", c.uv_index === null ? "—" : num(c.uv_index, 1)), kv("Jarak pandang", c.visibility === null ? "—" : `${num(c.visibility / 1000, 1)} km`),
        kv("Matahari terbit", hhmm(c.sunrise)), kv("Matahari terbenam", hhmm(c.sunset)),
        kv("Peluang hujan", pct(c.rain_prob))),
      h("p", { class: "faint small" }, "Kondisi saat ini adalah analisis model cuaca Open-Meteo untuk grid ±1–10 km, bukan pengamatan stasiun."));
  }

  function drawHourly() {
    const om = current()?.open_meteo, hrs = om?.data?.hourly || [];
    if (!hrs.length) { clear(hourly, h("h2", {}, "Prakiraan 24 Jam"), h("p", { class: "muted" }, "Belum ada data.")); return; }
    const pts = k => hrs.map(x => [x.time * 1000, x[k]]);
    const tChart = lineChart({ series: [{ name: "Suhu (°C)", cls: "s2", points: pts("temperature") }], yMin: null,
      yFormat: v => `${num(v, 0)}°`, xFormat: v => hhmm(v / 1000), height: 170 });
    const rChart = lineChart({ series: [{ name: "Peluang hujan (%)", cls: "s4", points: pts("rain_prob") }], yMin: 0, yMax: 100,
      yFormat: v => `${Math.round(v)}%`, xFormat: v => hhmm(v / 1000), height: 150 });
    clear(hourly, h("div", { class: "env-head" }, h("h2", {}, "Prakiraan 24 Jam"), freshness(om, "Open-Meteo")),
      h("div", { class: "wx-hours" }, hrs.slice(0, 25).map(x => h("div", { class: "wx-hour" },
        h("span", { class: "faint small" }, hhmm(x.time)), h("span", { class: "wx-hicon", title: x.condition }, icon(x.icon, x.is_day)),
        h("strong", {}, temp(x.temperature)), h("span", { class: "wx-rain small" }, `☔ ${pct(x.rain_prob)}`),
        h("span", { class: "faint small" }, `${num(x.wind_speed, 0)} km/j`)))),
      h("div", { class: "grid cols-2" }, tChart.el || tChart, rChart.el || rChart));
  }

  function drawWeekly() {
    const om = current()?.open_meteo, days = om?.data?.daily || [];
    clear(weekly, h("div", { class: "env-head" }, h("h2", {}, "Prakiraan 7 Hari"), freshness(om, "Open-Meteo")),
      days.length ? h("div", { class: "wx-days" }, days.map(d => h("div", { class: "wx-day" },
        h("span", { class: "wx-dname" }, dayName(d.date)), h("span", { class: "wx-dicon", title: d.condition }, icon(d.icon)),
        h("span", { class: "wx-dcond small" }, d.condition),
        h("span", { class: "wx-range" }, h("span", { class: "tmin" }, temp(d.tmin)), " / ", h("span", { class: "tmax" }, temp(d.tmax))),
        h("span", { class: "wx-rain small" }, `☔ ${pct(d.rain_prob)}`),
        h("span", { class: "faint small" }, `💨 ${num(d.wind_max, 0)} km/j ${d.wind_dir_text || ""}`))))
        : h("p", { class: "muted" }, "Belum ada data."));
  }

  function drawBmkg() {
    const b = current()?.bmkg;
    const attrib = h("p", { class: "bmkg-attr small" }, "Sumber: BMKG (Badan Meteorologi, Klimatologi, dan Geofisika) — ",
      h("a", { href: "https://www.bmkg.go.id/data/prakiraan-cuaca", target: "_blank", rel: "noopener noreferrer" }, "data terbuka prakiraan cuaca"),
      ". Ini prakiraan, bukan hasil pengamatan langsung.");
    if (!b) { clear(bmkgBox, h("h2", {}, "Prakiraan BMKG"), h("p", { class: "muted small" }, "Pilih wilayah BMKG (desa/kelurahan) di kartu lokasi untuk menampilkan prakiraan resmi BMKG."), attrib); return; }
    const d = b.data;
    if (!d) { clear(bmkgBox, h("h2", {}, "Prakiraan BMKG"), notice(`BMKG: ${b.error || "belum ada data"}`, "bad"), attrib); return; }
    const byDay = {};
    for (const e of d.entries) (byDay[(e.local || "").slice(0, 10)] ||= []).push(e);
    clear(bmkgBox, h("div", { class: "env-head" }, h("h2", {}, "Prakiraan BMKG"), freshness(b, "BMKG")),
      h("p", { class: "small muted" }, `${d.location.desa}, ${d.location.kecamatan}, ${d.location.kotkab}`,
        b.distance_km !== undefined ? ` · titik prakiraan ${num(b.distance_km, 1)} km dari lokasi` : "",
        d.analysis_date ? ` · analisis ${d.analysis_date.replace("T", " ")} UTC` : ""),
      h("div", { class: "bmkg-days" }, Object.entries(byDay).map(([day, list]) => h("div", {},
        h("h3", {}, dayName(day)),
        h("div", { class: "bmkg-row" }, list.map(e => h("div", { class: "bmkg-slot", title: `${e.condition} · kelembapan ${pct(e.humidity)} · angin ${e.wind_speed ?? "—"} km/j dari ${e.wind_dir || "—"}` },
          h("span", { class: "faint small" }, (e.local || "").slice(11, 16)), h("span", { class: "wx-hicon" }, icon(e.icon)),
          h("strong", {}, `${e.temperature ?? "—"}°`), h("span", { class: "small" }, e.condition))))))),
      attrib);
  }

  function drawAlerts() {
    const al = current()?.alerts || st.site?.alerts;
    const head = h("div", { class: "env-head" }, h("h2", {}, "Peringatan Dini Cuaca BMKG"),
      al ? freshness({ fetched_at: al.fetched_at, stale: al.stale, error: al.error }, "BMKG") : null);
    const attrib = h("p", { class: "bmkg-attr small" }, "Sumber: BMKG — peringatan dini cuaca (nowcast, CAP). Teks peringatan ditampilkan apa adanya.");
    if (!al) { clear(alertsBox, head, h("p", { class: "muted" }, "Memuat…"), attrib); return; }
    const items = al.items;
    const here = items.filter(a => a.here), near = items.filter(a => !a.here && a.same_province), other = items.filter(a => !a.here && !a.same_province);
    const card = a => h("article", { class: "wx-alert" + (a.here ? " here" : "") },
      h("div", { class: "news-meta" }, a.here ? h("span", { class: "news-flag" }, "DI LOKASI INI") : null,
        h("span", { class: "news-cat" }, `${a.event || "Peringatan"} · tingkat ${SEV[a.severity] || a.severity || "—"}`),
        h("span", { class: "faint" }, `${a.areas.join(", ")} · ${hhmm(a.effective)}–${hhmm(a.expires)}`)),
      h("strong", {}, a.headline), h("p", { class: "small muted" }, a.description),
      h("div", { class: "row-actions left" },
        safe(a.web) ? h("a", { class: "btn small", href: a.web, target: "_blank", rel: "noopener noreferrer" }, "Infografis BMKG ↗") : null,
        safe(a.link) ? h("a", { class: "btn small", href: a.link, target: "_blank", rel: "noopener noreferrer" }, "Dokumen CAP ↗") : null));
    clear(alertsBox, head,
      loc() ? (here.length ? notice(`⚠ ${here.length} peringatan dini BMKG berlaku di lokasi ini.`, "bad")
        : notice("Tidak ada peringatan dini BMKG yang wilayahnya mencakup lokasi ini saat ini.", "ok")) : null,
      here.map(card), near.map(card),
      other.length ? h("details", { class: "wx-more" }, h("summary", {}, `${other.length} peringatan aktif di wilayah lain Indonesia`), other.map(card)) : null,
      attrib);
  }

  function drawApi() {
    const ps = current()?.providers || st.site?.providers || [];
    clear(apiBox, h("h2", {}, "Status Koneksi API"), h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Layanan", "Status", "Berhasil terakhir", "Respon", "Error"].map(t => h("th", {}, t)))),
      h("tbody", {}, ps.map(p => h("tr", {}, h("td", {}, p.name),
        h("td", {}, h("span", { class: `badge s-${p.state === "online" ? "online" : p.state === "offline" ? "offline" : "unknown"}` },
          p.state === "online" ? "ONLINE" : p.state === "offline" ? "OFFLINE" : "belum dipakai")),
        h("td", {}, p.last_success ? h("span", { title: dt(p.last_success) }, ago(p.last_success)) : "—"),
        h("td", { class: "right" }, p.ms ? `${num(p.ms, 0)} ms` : "—"),
        h("td", { class: "err-text small" }, p.state === "offline" ? p.last_error : "")))))),
      h("p", { class: "faint small" }, "Semua permintaan ke layanan luar dilakukan oleh server NEXUS lewat HTTPS dengan timeout, cache dan batas permintaan; tidak ada API key di browser."));
  }

  // ------------------------------------------------------------------ map
  let map = null, marker = null, circle = null, L = null;
  async function drawMap() {
    const l = loc();
    try { L = L || await loadLeaflet(); } catch (e) { clear(mapEl, notice(`Peta gagal dimuat: ${e.message}`, "bad")); return; }
    if (!map) {
      map = L.map(mapEl, { zoomControl: true, attributionControl: true }).setView([-2.5, 118], 5);
      L.tileLayer("/api/weather/tile/{z}/{x}/{y}.png", { maxZoom: 19, attribution: "© OpenStreetMap contributors" }).addTo(map);
      map.on("click", ev => {
        if (st.busyLoc) return;
        const { lat, lng } = ev.latlng;
        confirmDialog(`Pakai titik ${lat.toFixed(5)}, ${lng.toFixed(5)} sebagai lokasi manual?`, { danger: false, okText: "Pakai lokasi ini" })
          .then(ok => ok && setMe(lat, lng, { source: "manual" }));
      });
    }
    if (marker) { marker.remove(); marker = null; }
    if (circle) { circle.remove(); circle = null; }
    if (l) {
      marker = L.marker([l.lat, l.lon]).addTo(map).bindPopup(`${l.name}`);
      if (l.accuracy && l.accuracy < 5000) circle = L.circle([l.lat, l.lon], { radius: l.accuracy, color: "#3fb9a8", weight: 1, fillOpacity: .08 }).addTo(map);
      map.setView([l.lat, l.lon], Math.max(map.getZoom(), 13));
    }
    setTimeout(() => map && map.invalidateSize(), 50);
  }

  function draw() { drawLocation(); drawCurrent(); drawHourly(); drawWeekly(); drawBmkg(); drawAlerts(); drawApi(); drawMap(); }

  drawTabs();
  await loadSite();
  if (!st.site?.site && st.me) { st.mode = "me"; drawTabs(); loadMe(); }
  const unsub = subscribe("weather.updated", () => { if (st.mode === "site") loadSite(); });
  const timer = setInterval(() => { st.mode === "site" ? loadSite() : (st.me && loadMe()); }, 10 * 60 * 1000);
  return () => { unsub(); clearInterval(timer); if (map) { map.remove(); map = null; } };
}
