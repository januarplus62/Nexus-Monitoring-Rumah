// Shared uptime widgets: bucket strip, exact timeline, legend and the small 24-hour block used in detail dialogs.
import { h, s, clear, api, num, dt, duration } from "./core.js";

export const RANGE_LABEL = { "24h": "24 jam", "7d": "7 hari", "30d": "30 hari", "90d": "90 hari" };
const STATE_LABEL = { online: "online", degraded: "degraded", offline: "offline", unknown: "tidak diketahui" };

export function fmtPct(v) {
  if (v === null || v === undefined) return "—";
  return v >= 99.995 ? "100%" : v >= 99 ? `${num(v, 2)}%` : `${num(v, 1)}%`;
}
export function pctClass(v) {
  return v === null || v === undefined ? "faint" : v >= 99.9 ? "up-ok" : v >= 99 ? "up-warn" : "up-bad";
}

function when(ts, range) {
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", hour12: false });
  if (range === "24h") return time;
  const day = d.toLocaleDateString("id-ID", { day: "2-digit", month: "2-digit" });
  return range === "90d" ? day : `${day} ${time}`;
}

/** Bucket class: worst evidence wins, unknown only when nothing was measured. */
function bucketClass([on, dg, off, unk]) {
  const known = on + dg + off;
  if (known + unk < 1e-9) return "future";
  if (known < 0.001) return "unknown";
  if (off >= 0.5 * known) return "offline";
  if (off > 0) return "partial";
  if (unk >= 0.5) return "unknown";                 // mostly not measured: do not paint it green
  if (dg > 0) return "degraded";
  return "online";
}

function bucketTitle(b, i, w) {
  const a = w.start + i * w.bucket, e = Math.min(a + w.bucket, w.now);
  const [on, dg, off, unk] = b;
  const parts = [];
  if (on) parts.push(`online ${Math.round(on * 100)}%`);
  if (dg) parts.push(`degraded ${Math.round(dg * 100)}%`);
  if (off) parts.push(`offline ${Math.round(off * 100)}%`);
  if (unk > 0.005) parts.push(`tidak diketahui ${Math.round(unk * 100)}%`);
  return `${when(a, w.range === "24h" ? "24h" : "7d")} – ${when(e, w.range === "24h" ? "24h" : "7d")}: ${parts.join(", ") || "—"}`;
}

/** One strip of buckets for an overview row (w = the API response window fields). */
export function strip(buckets, w) {
  return h("div", { class: "ustrip", role: "img", "aria-label": "Riwayat status" },
    buckets.map((b, i) => h("span", { class: `ub ${bucketClass(b)}`, title: bucketTitle(b, i, w) })));
}

/** Axis labels under strips: start, middle and now. */
export function axis(w) {
  const mid = w.start + (w.end - w.start) / 2;
  return h("div", { class: "uaxis" }, h("span", {}, when(w.start, w.range)), h("span", {}, when(mid, w.range)), h("span", {}, "sekarang"));
}

export function legend() {
  return h("div", { class: "ulegend small muted" },
    [["online", "online"], ["degraded", "degraded"], ["partial", "sebagian offline"], ["offline", "offline"], ["unknown", "tidak diketahui"]]
      .map(([c, t]) => h("span", {}, h("i", { class: `ub ${c}` }), t)));
}

/** Exact timeline from segments [[start, end, state], ...] as an SVG bar. */
export function timeline(d) {
  const span = Math.max(1, Math.min(d.end, d.now) - d.start);
  const svg = s("svg", { class: "utimeline", viewBox: "0 0 1000 24", preserveAspectRatio: "none", role: "img",
    "aria-label": "Garis waktu status" });
  for (const [a, b, st] of d.segments) {
    const x = (a - d.start) / span * 1000, wd = Math.max((b - a) / span * 1000, 0.6);
    svg.append(s("rect", { x: x.toFixed(2), y: 0, width: wd.toFixed(2), height: 24, class: `seg ${st}` },
      s("title", {}, `${dt(a)} – ${dt(b)} · ${STATE_LABEL[st]} · ${duration(b - a)}`)));
  }
  return h("div", { class: "utl-wrap" }, svg, axis(d));
}

/** Small "uptime last 24 h" block for the device / camera detail dialogs. */
export function miniUptime(kind, id) {
  const box = h("div", { class: "umini" }, h("span", { class: "muted small" }, "Memuat riwayat uptime…"));
  api(`/api/uptime/${kind === "camera" ? "cameras" : "devices"}/${id}`, { query: { range: "24h" } }).then(d => {
    const it = d.item;
    clear(box,
      h("div", { class: "umini-head" }, h("strong", {}, "Uptime 24 jam: "), h("span", { class: pctClass(it.uptime) }, fmtPct(it.uptime)),
        h("span", { class: "muted small" }, ` · ${it.incidents} kali offline · total offline ${duration(it.offline_s)}`),
        it.coverage !== null && it.coverage < 99 ? h("span", { class: "faint small" }, ` · data ${num(it.coverage, 0)}%`) : null,
        h("a", { class: "small", href: `#/uptime?kind=${kind}&id=${id}`,
          onclick: e => e.target.closest(".modal-back")?.querySelector("header button")?.click() }, "Riwayat lengkap →")),
      strip(d.buckets, d), axis(d));
  }).catch(e => { if (e.status !== 401) clear(box, h("span", { class: "faint small" }, `Riwayat uptime tidak tersedia: ${e.message}`)); });
  return box;
}
