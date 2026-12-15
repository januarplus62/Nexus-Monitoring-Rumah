// Live news ticker under the top bar: headlines scroll right-to-left in an endless loop (CSS animation on a doubled
// track), the BREAKING NEWS label is red, each headline names its portal and opens the original article in a new tab.
// Data comes from /api/news/ticker (the NEXUS server fetches RSS; the browser never does). Refreshes on the live
// event news.updated and every 5 minutes. Hover/focus pauses it; the ✕ hides it (localStorage, per browser).
import { h, clear, api, timeOnly } from "./core.js";
import { icon } from "./weather_view.js";

const HIDE_KEY = "nexus.ticker";
const SPEED = 70;                 // px per second
const REFRESH_MS = 5 * 60 * 1000;
const safeHref = u => /^https?:\/\//i.test(u || "") ? u : null;

export const tickerHidden = () => localStorage.getItem(HIDE_KEY) === "off";
export function setTickerHidden(hidden) {
  if (hidden) localStorage.setItem(HIDE_KEY, "off"); else localStorage.removeItem(HIDE_KEY);
  window.dispatchEvent(new Event("nexus-ticker"));
}

export function newsTicker(subscribe) {
  const track = h("div", { class: "tk-track" });
  const viewport = h("div", { class: "tk-viewport" }, track);
  const stamp = h("span", { class: "tk-time hide-sm", title: "Pembaruan berita terakhir" }, "");
  const wx = h("a", { class: "tk-wx", href: "#/weather", hidden: true });
  const label = h("a", { class: "tk-label", href: "#/news", title: "Buka Berita Indonesia" },
    h("span", { class: "tk-dot", "aria-hidden": "true" }), "BREAKING NEWS");
  const el = h("div", { class: "ticker", role: "region", "aria-label": "Berita terkini" }, label, viewport, wx, stamp,
    h("button", { class: "ghost tk-close", title: "Sembunyikan ticker (tampilkan lagi dari halaman Berita)", "aria-label": "Sembunyikan ticker",
      onclick: () => setTickerHidden(true) }, "✕"));
  let items = [], timer = null, unsub = null, unsubWx = null, stopped = false, env = null;

  const apply = () => {
    const hide = tickerHidden();
    el.hidden = hide;
    el.closest(".shell")?.classList.toggle("has-ticker", !hide);
  };

  function draw() {
    if (!items.length && !(env && env.alerts_here)) {
      clear(track, h("span", { class: "tk-item faint" }, "Menunggu berita pertama dari portal berita Indonesia…"));
      track.classList.remove("run");
      return;
    }
    // BMKG early warnings that cover the NEXUS location lead the ticker (with BMKG attribution)
    const warn = () => (env && env.alerts_here_items || []).map(a => h("span", { class: "tk-item hot bmkg" },
      h("span", { class: "tk-src" }, "BMKG"), h("a", { href: "#/weather", title: "Peringatan dini cuaca BMKG" }, `Peringatan dini: ${a.headline || a.event}`),
      h("span", { class: "tk-sep", "aria-hidden": "true" }, "◆")));
    const one = () => warn().concat(items.map(it => {
      const href = safeHref(it.url);
      return h("span", { class: "tk-item" + (it.breaking ? " hot" : "") },
        h("span", { class: "tk-src" }, it.source_name),
        href ? h("a", { href, target: "_blank", rel: "noopener noreferrer", title: `${it.title} — ${it.source_name}` }, it.title)
             : h("span", {}, it.title),
        h("span", { class: "tk-sep", "aria-hidden": "true" }, "◆"));
    }));
    // two identical halves: translating by -50% lands exactly where it started (seamless infinite loop)
    clear(track, h("div", { class: "tk-half" }, one()), h("div", { class: "tk-half", "aria-hidden": "true" }, one()));
    track.querySelectorAll('[aria-hidden="true"] a').forEach(a => a.tabIndex = -1);
    requestAnimationFrame(() => {
      const w = track.firstChild ? track.firstChild.scrollWidth : 0;
      track.style.setProperty("--tk-dur", `${Math.max(20, Math.round(w / SPEED))}s`);
      track.classList.add("run");
    });
  }

  async function load() {
    if (stopped || tickerHidden()) return;
    try {
      const d = await api("/api/news/ticker", { query: { limit: 30 } });
      items = d.items || [];
      stamp.textContent = d.updated_at ? `diperbarui ${timeOnly(d.updated_at).slice(0, 5)}` : "";
      draw();
    } catch (e) { if (e.status !== 401 && !items.length) clear(track, h("span", { class: "tk-item faint" }, "Berita belum tersedia")); }
  }

  function drawWx() {
    const s = env;
    if (!s || !s.configured || s.temperature === null || s.temperature === undefined) { wx.hidden = true; return; }
    wx.hidden = false;
    wx.classList.toggle("stale", !!s.stale);
    wx.title = `${s.location}: ${s.condition || ""}, peluang hujan ${s.rain_prob ?? "—"}%` + (s.stale ? " (STALE DATA)" : "");
    clear(wx, icon(s.icon, s.is_day), ` ${Math.round(s.temperature)}°C`, s.stale ? h("span", { class: "stale-tag" }, "STALE") : null);
  }
  async function loadWx() {
    if (stopped || tickerHidden()) return;
    try { env = await api("/api/weather/summary"); drawWx(); draw(); } catch {}
  }

  const onToggle = () => { apply(); if (!tickerHidden()) { load(); loadWx(); } };
  window.addEventListener("nexus-ticker", onToggle);
  apply();
  requestAnimationFrame(apply);          // the shell exists once the ticker is mounted
  draw();
  load(); loadWx();
  timer = setInterval(() => { load(); loadWx(); }, REFRESH_MS);
  unsub = subscribe ? subscribe("news.updated", () => load()) : null;
  unsubWx = subscribe ? subscribe("weather.updated", m => { env = m.payload; drawWx(); draw(); }) : null;
  el.stop = () => { stopped = true; clearInterval(timer); unsub && unsub(); unsubWx && unsubWx(); window.removeEventListener("nexus-ticker", onToggle); };
  return el;
}
