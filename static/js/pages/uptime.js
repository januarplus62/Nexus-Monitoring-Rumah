// Uptime history: one status strip per device / camera over 24 h, 7, 30 or 90 days, with an exact timeline per item.
import { h, clear, api, num, dt, duration, pageHead, modal, notice, kv, debounce, ipKey, stat, badge, downloadCsv } from "../core.js";
import { RANGE_LABEL, fmtPct, pctClass, strip, axis, legend, timeline } from "../uptime_view.js";

const SORTS = { worst: "Uptime terendah", incidents: "Paling sering offline", name: "Nama", ip: "IP" };

export async function render(root) {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const st = {
    kind: params.get("kind") === "camera" ? "cameras" : "devices",
    range: RANGE_LABEL[localStorage.getItem("nexus.uptime.range")] ? localStorage.getItem("nexus.uptime.range") : "24h",
    search: "", sort: "worst", issues: false,
  };
  let data = null;

  const rangeSel = h("select", { "aria-label": "Rentang waktu", onchange: () => { st.range = rangeSel.value; localStorage.setItem("nexus.uptime.range", st.range); load(); } },
    Object.entries(RANGE_LABEL).map(([v, t]) => h("option", { value: v, selected: v === st.range }, `${t} terakhir`)));
  const csvBtn = h("button", { onclick: () => exportCsv() }, "Export CSV");
  const tabBar = h("div", { class: "tabs", role: "tablist" },
    [["devices", "Perangkat"], ["cameras", "Kamera CCTV"]].map(([k, t]) => h("button", { role: "tab", dataset: { tab: k },
      class: k === st.kind ? "active" : null, onclick: () => { st.kind = k; tabBar.querySelectorAll("button").forEach(b => b.classList.toggle("active", b.dataset.tab === k)); load(); } }, t)));
  const search = h("input", { type: "search", placeholder: "Cari nama atau IP…", maxlength: 64,
    oninput: debounce(() => { st.search = search.value.trim().toLowerCase(); draw(); }, 250) });
  const sortSel = h("select", { "aria-label": "Urutkan", onchange: () => { st.sort = sortSel.value; draw(); } },
    Object.entries(SORTS).map(([v, t]) => h("option", { value: v }, t)));
  const issuesBox = h("input", { type: "checkbox", onchange: () => { st.issues = issuesBox.checked; draw(); } });
  const kpis = h("div", { class: "grid cards ukpis" }), body = h("div");

  clear(root, pageHead("Riwayat Uptime", rangeSel, csvBtn), tabBar,
    kpis, h("div", { class: "toolbar" }, search, sortSel, h("label", { class: "check" }, issuesBox, "Hanya yang pernah offline")),
    body, legend(),
    h("p", { class: "faint small" },
      "Perangkat: dari perubahan status online/offline hasil scan berkala. Kamera: dari pemeriksaan RTSP/ONVIF sekitar tiap menit. ",
      "Waktu ketika NEXUS tidak memantau (server mati, kamera dinonaktifkan) ditandai \"tidak diketahui\" dan tidak dihitung ",
      "dalam persentase uptime; persentase cakupan menunjukkan berapa bagian rentang yang benar-benar terukur."));

  async function load() {
    try {
      data = await api(`/api/uptime/${st.kind}`, { query: { range: st.range } });
      draw();
    } catch (e) { if (e.status !== 401) clear(body, notice(e.message, "bad")); }
  }

  function rows() {
    let items = data.items.slice();
    if (st.search) items = items.filter(x => `${x.name} ${x.ip || ""}`.toLowerCase().includes(st.search));
    if (st.issues) items = items.filter(x => x.incidents > 0 || x.offline_s > 0);
    const up = x => x.uptime === null ? 101 : x.uptime;
    const cmp = { worst: (a, b) => up(a) - up(b) || b.offline_s - a.offline_s, incidents: (a, b) => b.incidents - a.incidents || up(a) - up(b),
      name: (a, b) => a.name.localeCompare(b.name, "id"), ip: (a, b) => ipKey(a.ip).localeCompare(ipKey(b.ip)) || (a.channel || 0) - (b.channel || 0) }[st.sort];
    return items.sort(cmp);
  }

  function draw() {
    if (!data) return;
    const items = data.items, measured = items.filter(x => x.uptime !== null);
    const avg = measured.length ? measured.reduce((t, x) => t + x.uptime, 0) / measured.length : null;
    const cov = items.length ? items.reduce((t, x) => t + (x.coverage || 0), 0) / items.length : null;
    const label = st.kind === "devices" ? "perangkat" : "kamera";
    clear(kpis,
      stat("Rata-rata uptime", fmtPct(avg), `${measured.length} ${label} terukur · ${RANGE_LABEL[data.range]}`),
      stat("Pernah offline", String(items.filter(x => x.incidents > 0).length), `dari ${items.length} ${label}`),
      stat("Kejadian offline", String(items.reduce((t, x) => t + x.incidents, 0)), `total lama offline ${duration(items.reduce((t, x) => t + x.offline_s, 0))}`),
      stat("Cakupan data", cov === null ? "—" : `${num(cov, 0)}%`, "bagian rentang yang terukur"));
    const list = rows();
    clear(body, h("div", { class: "table-wrap" }, h("table", { class: "uptime-table" },
      h("thead", {}, h("tr", {}, h("th", {}, st.kind === "devices" ? "Perangkat" : "Kamera"), h("th", { class: "ucol" }, axis(data)),
        h("th", { class: "right" }, "Uptime"), h("th", { class: "right hide-sm" }, "Offline"), h("th", { class: "right hide-sm" }, "Lama offline"),
        h("th", { class: "right hide-sm" }, "Cakupan"))),
      h("tbody", {}, list.length ? list.map(x => h("tr", { class: "clickable", "data-id": x.id, onclick: () => detail(x.id) },
        h("td", {}, h("div", { class: "nowrap" }, x.name),
          h("div", { class: "faint small" }, st.kind === "devices" ? [x.ip, x.category].filter(Boolean).join(" · ")
            : `${x.ip}${x.channel ? ` ch${x.channel}` : ""}${x.enabled ? "" : " · nonaktif"}`)),
        h("td", { class: "ucol" }, strip(x.buckets, data)),
        h("td", { class: `right nowrap ${pctClass(x.uptime)}` }, fmtPct(x.uptime)),
        h("td", { class: "right hide-sm" }, x.incidents ? `${x.incidents}×` : "—"),
        h("td", { class: "right hide-sm nowrap" }, x.offline_s ? duration(x.offline_s) : "—"),
        h("td", { class: "right hide-sm faint" }, x.coverage === null ? "—" : `${num(x.coverage, 0)}%`)))
        : h("tr", {}, h("td", { colspan: 6, class: "empty" }, st.issues ? `Tidak ada ${label} yang offline dalam ${RANGE_LABEL[data.range]} terakhir` : `Tidak ada ${label}`))))));
  }

  async function detail(id) {
    const kind = st.kind;
    const content = h("div", {}, h("p", { class: "muted" }, "Memuat…"));
    const name = data?.items.find(x => x.id === id)?.name || "Riwayat";
    const m = modal(name, content, { wide: true });
    try {
      const d = await api(`/api/uptime/${kind}/${id}`, { query: { range: st.range } });
      const it = d.item, cam = kind === "cameras";
      const openLink = h("a", { href: cam ? "#/cctv" : `#/devices?id=${id}`, onclick: () => m.close() }, cam ? "Buka CCTV Monitoring →" : "Buka detail perangkat →");
      clear(content,
        h("div", { class: "grid cols-2" },
          kv([["Status sekarang", badge(it.status || "unknown")], ["IP", h("code", {}, `${it.ip || "—"}${it.channel ? ` · channel ${it.channel}` : ""}`)],
            ["Rentang", `${RANGE_LABEL[d.range]} terakhir (${dt(d.start)} – sekarang)`],
            ["Uptime", h("span", { class: pctClass(it.uptime) }, fmtPct(it.uptime))], ["Cakupan data", it.coverage === null ? "—" : `${num(it.coverage, 1)}%`]]),
          kv([["Kejadian offline", String(it.incidents)], ["Total offline", duration(it.offline_s)], ["Offline terlama", it.longest_outage_s ? duration(it.longest_outage_s) : "—"],
            cam ? ["Degraded", duration(it.degraded_s)] : null, ["Tidak terukur", duration(it.unknown_s)]])),
        h("h3", {}, "Garis waktu"), timeline(d), legend(),
        d.monitor_gaps && d.monitor_gaps.length ? h("p", { class: "faint small" }, `NEXUS tidak memantau selama ${d.monitor_gaps.length} periode dalam rentang ini (ditandai abu-abu).`) : null,
        h("h3", {}, `Kejadian offline (${d.outages.length})`),
        d.outages.length ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Mulai"), h("th", {}, "Pulih"), h("th", { class: "right" }, "Durasi"), cam ? h("th", {}, "Penyebab") : null)),
          h("tbody", {}, d.outages.map(o => h("tr", {}, h("td", { class: "nowrap" }, dt(o.start)),
            h("td", { class: "nowrap" }, o.end ? dt(o.end) : badge("offline", "masih offline")),
            h("td", { class: "right nowrap" }, duration(o.duration_s)), cam ? h("td", { class: "small wrap" }, o.cause || "—") : null)))))
          : h("p", { class: "empty" }, `Tidak pernah offline dalam ${RANGE_LABEL[d.range]} terakhir.`),
        h("div", { class: "row" }, openLink));
    } catch (e) { if (e.status !== 401) clear(content, notice(e.message, "bad")); }
  }

  function exportCsv() {
    if (!data) return;
    const cam = st.kind === "cameras";
    downloadCsv(`nexus-uptime-${st.kind}-${st.range}-${new Date().toISOString().slice(0, 10)}.csv`, [
      { key: "name", label: cam ? "Kamera" : "Perangkat" }, { key: "ip", label: "IP" },
      cam ? { key: "channel", label: "Channel" } : { key: "category", label: "Kategori" },
      { label: "Uptime (%)", value: r => r.uptime === null ? "" : r.uptime.toFixed(3) }, { key: "incidents", label: "Kejadian offline" },
      { label: "Lama offline (detik)", value: r => r.offline_s }, { label: "Tidak terukur (detik)", value: r => r.unknown_s },
      { label: "Cakupan (%)", value: r => r.coverage ?? "" }, { label: "Rentang", value: () => `${dt(data.start)} - ${dt(data.now)}` }], rows());
  }

  await load();
  if (params.get("id")) detail(Number(params.get("id")));
  const timer = setInterval(() => { if (!document.hidden && !document.querySelector(".modal-back")) load(); }, 60000);
  return () => clearInterval(timer);
}
