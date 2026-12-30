// NEXUS Indonesia News Aggregator: latest headlines from Indonesian news portals (RSS, fetched by the NEXUS server)
// with category/source filters and source monitoring. Only title + short summary are shown, always with the portal's
// name and a link to the original article. Administrators (system.manage) can change feed URLs and test a feed.
import { h, clear, api, can, ago, dt, ms, num, pageHead, notice, stat, badge, busy, toast, modal, debounce, table } from "../core.js";
import { tickerHidden, setTickerHidden } from "../news_ticker.js";
import { envStatus } from "../weather_view.js";
import { updateBanner } from "../update_ux.js";

const PAGE = 30;
const STATUS = { online: "ONLINE", offline: "OFFLINE", pending: "menunggu", disabled: "nonaktif", no_url: "belum ada URL" };
const safeHref = u => /^https?:\/\//i.test(u || "") ? u : null;
const CAT_CLASS = c => "cat-" + c.toLowerCase().replace(/\s+/g, "-");

export async function render(root, { subscribe }) {
  const admin = can("system.manage");
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const st = { tab: params.get("tab") === "sources" ? "sources" : "news", category: "", source: "", q: "",
               items: [], more: false, next: null, status: null, sources: [] };

  const kpis = h("div", { class: "grid cards" });
  const tabBar = h("div", { class: "tabs", role: "tablist" });
  const body = h("div");
  const refreshBtn = admin ? h("button", { onclick: () => busy(refreshBtn, refreshAll) }, "Perbarui sekarang") : null;
  const tickerBtn = h("button", { onclick: () => { setTickerHidden(!tickerHidden()); paintTickerBtn(); } });
  const paintTickerBtn = () => { tickerBtn.textContent = tickerHidden() ? "Tampilkan ticker" : "Sembunyikan ticker"; };
  paintTickerBtn();
  window.addEventListener("nexus-ticker", paintTickerBtn);        // also hidden with the ticker's own ✕

  const env = envStatus(subscribe, { compact: true });
  // the update warning/progress sits directly above the news (see update_ux.js)
  clear(root, pageHead("Berita Indonesia", tickerBtn, refreshBtn), updateBanner(), env, kpis, tabBar, body,
    h("p", { class: "faint small news-foot" },
      "Sumber: RSS resmi portal berita, diambil otomatis oleh server NEXUS. NEXUS hanya menampilkan judul dan ringkasan singkat ",
      "apa adanya dari feed, beserta nama portal dan tautan ke artikel asli; hak cipta isi berita milik masing-masing portal."));

  function drawTabs() {
    clear(tabBar, [["news", "Berita"], ["sources", "Pemantauan Sumber"]].map(([k, t]) =>
      h("button", { role: "tab", class: st.tab === k ? "active" : null, "aria-selected": String(st.tab === k),
        onclick: () => { st.tab = k; history.replaceState(null, "", k === "sources" ? "#/news?tab=sources" : "#/news"); drawTabs(); draw(); } }, t)));
  }

  function drawKpis() {
    const s = st.status;
    if (!s) return;
    const cats = s.by_category || {};
    clear(kpis,
      stat("Berita tersimpan", num(s.total, 0), `${s.retention_days} hari terakhir`),
      stat("Breaking News", num(cats["Breaking News"] || 0, 0), `${s.breaking_minutes} menit terakhir`),
      stat("Sumber online", `${s.online} / ${s.sources}`, s.offline ? `${s.offline} offline` : "semua sumber aktif normal"),
      stat("Pembaruan terakhir", s.last_cycle ? ago(s.last_cycle) : "—",
        s.enabled ? `cek tiap ${Math.round(s.interval_s / 60)} menit` : "pengambilan otomatis dimatikan (config)"));
  }

  // ------------------------------------------------------------------ news list
  const catBar = h("div", { class: "chips news-cats", role: "group", "aria-label": "Kategori" });
  const srcSel = h("select", { "aria-label": "Sumber", onchange: () => { st.source = srcSel.value; loadItems(); } });
  const search = h("input", { type: "search", placeholder: "Cari judul atau ringkasan…", maxlength: 80,
    oninput: debounce(() => { st.q = search.value.trim(); loadItems(); }, 350) });
  const list = h("div", { class: "news-list" });
  const moreBtn = h("button", { class: "news-more", onclick: () => busy(moreBtn, () => loadItems(true)) }, "Muat lebih banyak");

  function drawCats() {
    const counts = (st.status && st.status.by_category) || {};
    const cats = ["", ...((st.status && st.categories) || [])];
    clear(catBar, cats.map(c => h("button", { class: "chip" + (st.category === c ? " active" : "") + (c === "Breaking News" ? " breaking" : ""),
      "aria-pressed": String(st.category === c), onclick: () => { st.category = c; drawCats(); loadItems(); } },
      c || "Semua", c && counts[c] ? h("span", { class: "n" }, counts[c]) : null)));
  }

  function drawSources() {
    const cur = st.source;
    clear(srcSel, h("option", { value: "" }, "Semua sumber"),
      st.sources.filter(s => s.enabled || s.stored).map(s => h("option", { value: s.key, selected: s.key === cur }, s.name)));
  }

  function card(it) {
    const href = safeHref(it.url);
    return h("article", { class: "news-card" + (it.breaking ? " hot" : "") },
      h("div", { class: "news-meta" },
        it.breaking ? h("span", { class: "news-flag" }, "BREAKING") : null,
        h("span", { class: `news-cat ${CAT_CLASS(it.category)}` }, it.category),
        h("span", { class: "news-src" }, it.source_name),
        h("time", { datetime: new Date(it.published_at * 1000).toISOString(), title: dt(it.published_at) }, ago(it.published_at))),
      h("h3", { class: "news-title" }, href ? h("a", { href, target: "_blank", rel: "noopener noreferrer" }, it.title) : it.title),
      it.summary ? h("p", { class: "news-sum" }, it.summary) : null,
      href ? h("a", { class: "btn small news-read", href, target: "_blank", rel: "noopener noreferrer",
        title: `Buka artikel asli di ${it.source_name}` }, `Baca selengkapnya di ${it.source_name} ↗`) : null);
  }

  function drawItems() {
    clear(list, st.items.length ? st.items.map(card)
      : notice(st.q || st.category || st.source ? "Tidak ada berita yang cocok dengan filter ini."
        : "Belum ada berita. Server NEXUS sedang mengambil RSS dari portal berita; halaman ini diperbarui otomatis.", ""));
    moreBtn.hidden = !st.more;
  }

  async function loadItems(append = false) {
    try {
      const d = await api("/api/news/items", { query: { category: st.category, source: st.source, q: st.q, limit: PAGE,
        before: append ? st.next : "" } });
      st.items = append ? st.items.concat(d.items) : d.items;
      st.more = d.more; st.next = d.next_before; st.appended = append;
      if (st.tab === "news") drawItems();
    } catch (e) { if (e.status !== 401) clear(list, notice(e.message, "bad")); }
  }

  // ------------------------------------------------------------------ source monitoring
  const srcBox = h("div");
  function drawSourceTable() {
    const cols = [
      { key: "name", label: "Portal berita", sort: true, render: s => h("div", {},
        h("strong", {}, s.name), h("div", { class: "faint small wrap" }, s.url || "— belum ada URL feed —")) },
      { key: "status", label: "Status RSS", sort: true, render: s => badge(s.status, STATUS[s.status] || s.status) },
      { key: "last_attempt", label: "Pengambilan terakhir", sort: true, render: s => s.last_attempt
        ? h("span", { title: dt(s.last_attempt) }, ago(s.last_attempt)) : "—" },
      { key: "last_success", label: "Berhasil terakhir", sort: true, render: s => s.last_success
        ? h("span", { title: dt(s.last_success) }, ago(s.last_success)) : "—" },
      { key: "items_last", label: "Berita diambil", sort: true, class: "right", render: s => h("span", {
        title: "di feed saat pengambilan terakhir / baru / tersimpan di NEXUS" },
        `${s.items_last} · +${s.items_new_last} baru · ${s.stored} tersimpan`) },
      { key: "response_ms", label: "Respon", sort: true, class: "right", render: s => ms(s.response_ms) },
      { key: "last_error", label: "Pesan error", render: s => s.last_error && s.status === "offline"
        ? h("span", { class: "err-text wrap" }, s.last_error,
            s.consecutive_failures > 1 ? h("span", { class: "faint" }, ` (gagal ${s.consecutive_failures}× berturut-turut)`) : null)
        : s.note && s.status !== "online" ? h("span", { class: "faint small wrap" }, s.note) : h("span", { class: "faint" }, "—") },
    ];
    if (admin) cols.push({ key: "act", label: "", render: s => {
      const test = h("button", { class: "small", disabled: !s.url, onclick: ev => { ev.stopPropagation(); busy(test, () => testSource(s)); } }, "Uji");
      return h("div", { class: "row-actions" }, test,
        h("button", { class: "small", onclick: ev => { ev.stopPropagation(); editSource(s); } }, "Ubah"));
    } });
    clear(srcBox, table(cols, st.sources, { sortState: { key: "name", dir: 1 } }),
      h("p", { class: "faint small" },
        `Setiap sumber dicek otomatis tiap ${Math.round(((st.status && st.status.interval_s) || 600) / 60)} menit (permintaan bersyarat: `,
        "feed yang tidak berubah hampir tanpa biaya). Sumber yang gagal dicoba lagi dengan jeda makin panjang (maks. 6× interval) ",
        "dan tidak menghentikan sumber lain.", admin ? " Ubah URL feed bila portal memindahkan RSS-nya." : ""));
  }

  async function testSource(s) {
    const r = await api(`/api/news/sources/${encodeURIComponent(s.key)}/test`, { method: "POST" });
    if (r.ok) toast(`${s.name}: ONLINE, ${r.items ?? "?"} berita di feed, ${r.new} baru`, "ok");
    else toast(`${s.name}: gagal — ${r.error}`, "bad", 8000);
    await loadMeta();
  }

  function editSource(s) {
    const url = h("input", { type: "url", value: s.url, maxlength: 2048, placeholder: "https://…/rss", spellcheck: "false", autocapitalize: "none" });
    const en = h("input", { type: "checkbox", checked: s.enabled });
    const err = h("p", { class: "err" });
    const save = h("button", { class: "primary", type: "submit" }, "Simpan");
    const m = modal(`Sumber berita: ${s.name}`, h("form", { class: "form", onsubmit: async ev => {
      ev.preventDefault(); err.textContent = "";
      const res = await busy(save, () => api(`/api/news/sources/${encodeURIComponent(s.key)}`, { method: "PUT",
        body: { url: url.value.trim(), enabled: en.checked } }));
      if (res) { toast(`${s.name} disimpan${res.status === "pending" ? ", diambil pada pengecekan berikutnya (atau tekan Uji)" : ""}`, "ok"); m.close(); loadMeta(); }
    } },
      s.note ? notice(s.note, "") : null,
      h("label", {}, "URL RSS / Atom feed", url),
      h("label", { class: "check" }, en, "Aktif (diambil otomatis)"),
      h("p", { class: "faint small" }, "Hanya alamat internet publik http(s) yang diterima. Situs utama: ",
        safeHref(s.homepage) ? h("a", { href: s.homepage, target: "_blank", rel: "noopener noreferrer" }, s.homepage) : "—"),
      err, h("div", { class: "row" }, save)));
  }

  // ------------------------------------------------------------------ data
  async function loadMeta() {
    try {
      const [status, src] = await Promise.all([api("/api/news/status"), api("/api/news/sources")]);
      st.status = status; st.sources = src.sources;
      if (!st.categories) st.categories = (await api("/api/news/items", { query: { limit: 1 } })).categories;
      drawKpis(); drawCats(); drawSources();
      if (st.tab === "sources") drawSourceTable();
    } catch (e) { if (e.status !== 401) clear(kpis, notice(e.message, "bad")); }
  }

  async function refreshAll() {
    const r = await api("/api/news/refresh", { method: "POST" });
    toast(`${r.fetched} sumber dicek, ${r.new} berita baru` + (r.failed.length ? `, gagal: ${r.failed.join(", ")}` : ""), r.failed.length ? "warn" : "ok");
    await Promise.all([loadMeta(), loadItems()]);
  }

  function draw() {
    if (st.tab === "news") {
      clear(body, catBar, h("div", { class: "toolbar" }, search, srcSel), list, moreBtn);
      drawItems();
    } else {
      clear(body, srcBox);
      drawSourceTable();
    }
  }

  drawTabs(); draw();
  await loadMeta();
  await loadItems();
  // new headlines: refresh the counters, and the list unless the user has paged further down
  const unsub = subscribe("news.updated", debounce(() => { loadMeta(); if (!st.appended) loadItems(); }, 1500));
  const timer = setInterval(loadMeta, 60000);           // "x menit lalu" and source states stay current
  return () => { unsub(); clearInterval(timer); env.stop(); window.removeEventListener("nexus-ticker", paintTickerBtn); };
}
