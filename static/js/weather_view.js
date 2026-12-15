// Shared weather UI pieces: icons, formatting, STALE label and the NEXUS ENVIRONMENT STATUS card (Overview, Berita).
import { h, clear, api, ago, dt, num } from "./core.js";

const ICONS = { clear: ["☀️", "🌙"], partly: ["🌤️", "☁️"], cloudy: ["☁️", "☁️"], fog: ["🌫️", "🌫️"], drizzle: ["🌦️", "🌧️"],
  rain: ["🌧️", "🌧️"], "heavy-rain": ["🌧️", "🌧️"], storm: ["⛈️", "⛈️"], snow: ["❄️", "❄️"], unknown: ["❔", "❔"] };
export const icon = (key, isDay = true) => (ICONS[key] || ICONS.unknown)[isDay === false ? 1 : 0];
export const temp = v => v === null || v === undefined ? "—" : `${num(v, 1)}°C`;
export const pct = v => v === null || v === undefined ? "—" : `${Math.round(v)}%`;
export const hhmm = ts => ts ? new Date(ts * 1000).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", hour12: false }) : "—";
export const dayName = iso => iso ? new Date(`${iso}T12:00:00`).toLocaleDateString("id-ID", { weekday: "short", day: "numeric", month: "short" }) : "—";

/** "diperbarui 3 mnt lalu" + STALE DATA label when the data is not fresh (never presented as real-time). */
export function freshness(block, source) {
  if (!block || !block.fetched_at) return h("span", { class: "wx-fresh faint" }, block && block.error ? `gagal: ${block.error}` : "belum ada data");
  return h("span", { class: "wx-fresh" + (block.stale ? " stale" : "") },
    block.stale ? h("span", { class: "stale-tag", title: block.error ? `Pembaruan terakhir gagal: ${block.error}` : "Data lebih tua dari jadwal pembaruan" }, "STALE DATA") : null,
    h("span", { title: dt(block.fetched_at) }, `${source ? source + " · " : ""}diperbarui ${ago(block.fetched_at)}`));
}

/** NEXUS ENVIRONMENT STATUS (Current Location, Temperature, Condition, Rain Probability, Last Updated). */
export function envStatus(subscribe, { compact = false } = {}) {
  const box = h("section", { class: "panel env" + (compact ? " compact" : "") });
  async function load() {
    try { draw(await api("/api/weather/summary")); }
    catch (e) { if (e.status !== 401) clear(box, h("h2", {}, "NEXUS Environment Status"), h("p", { class: "muted small" }, e.message)); }
  }
  function draw(s) {
    const head = h("div", { class: "env-head" }, h("h2", {}, "NEXUS Environment Status"),
      h("a", { href: "#/weather", class: "small" }, "Lokasi & Cuaca →"));
    if (!s.configured) {
      clear(box, head, h("p", { class: "muted small" }, "Lokasi NEXUS belum diatur. Buka ",
        h("a", { href: "#/weather" }, "Lokasi & Cuaca"), ", deteksi atau cari lokasi, lalu tekan \"Jadikan lokasi NEXUS\" (admin)."));
      return;
    }
    const alertLine = s.alerts_here ? h("a", { class: "env-alert", href: "#/weather" }, "⚠ Peringatan dini BMKG aktif di lokasi ini: ",
      s.alerts_here_items.map(a => a.event || a.headline).join(", ")) : null;
    clear(box, head,
      h("div", { class: "env-row" },
        h("div", { class: "env-temp" }, h("span", { class: "env-icon", "aria-hidden": "true" }, icon(s.icon, s.is_day)), temp(s.temperature)),
        h("dl", { class: "env-kv" },
          h("dt", {}, "Lokasi"), h("dd", { title: s.wilayah || "" }, s.location),
          h("dt", {}, "Kondisi"), h("dd", {}, s.condition || "—"),
          h("dt", {}, "Peluang hujan"), h("dd", {}, `${pct(s.rain_prob)} sekarang · ${pct(s.rain_prob_today)} hari ini`),
          h("dt", {}, "Pembaruan"), h("dd", {}, freshness({ fetched_at: s.updated_at, stale: s.stale, error: s.error }, s.source)))),
      alertLine);
  }
  load();
  const unsub = subscribe ? subscribe("weather.updated", m => draw(m.payload)) : null;
  const timer = setInterval(load, 5 * 60 * 1000);         // also turns the label STALE when updates stop
  box.stop = () => { unsub && unsub(); clearInterval(timer); };
  return box;
}
