// Minimal SVG line chart (no dependencies). Values come straight from the API — no smoothing or invented points;
// gaps (null) break the line instead of being interpolated.
import { h, s, clear } from "./core.js";

/**
 * lineChart({ series: [{name, cls: "s1", points: [[x, y|null], ...]}], yFormat, xFormat, height, yMin })
 * returns { el, update(series) }
 */
export function lineChart({ series = [], yFormat = v => v, xFormat = v => v, height = 220, yMin = 0, yMax = null } = {}) {
  const W = 720, H = height, P = { l: 58, r: 12, t: 10, b: 24 };
  const wrap = h("div", { class: "chart" });
  const legend = h("div", { class: "legend" });
  const tip = h("div", { class: "tip hidden" });
  let svg, current = series;

  function draw() {
    const all = current.flatMap(sr => sr.points.filter(p => p[1] !== null && p[1] !== undefined));
    clear(legend, current.map(sr => { const sp = h("span", {}, sr.name); sp.style.setProperty("--c", `var(--series${sr.cls.slice(1)})`); return sp; }));
    svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": current.map(x => x.name).join(", ") });
    if (!all.length) {
      svg.append(s("text", { x: W / 2, y: H / 2, "text-anchor": "middle", fill: "var(--faint)", "font-size": 13 }, "Belum ada data"));
      clear(wrap, legend, svg); return;
    }
    const xs = all.map(p => p[0]), ys = all.map(p => p[1]);
    let x0 = Math.min(...xs), x1 = Math.max(...xs); if (x0 === x1) { x0 -= 1; x1 += 1; }
    let y0 = yMin === null ? Math.min(...ys) : Math.min(yMin, ...ys);
    let y1 = yMax === null ? Math.max(...ys) : yMax; if (y1 <= y0) y1 = y0 + 1;
    y1 = niceMax(y1 - y0) + y0;
    const X = x => P.l + (x - x0) / (x1 - x0) * (W - P.l - P.r);
    const Y = y => H - P.b - (y - y0) / (y1 - y0) * (H - P.t - P.b);
    const grid = s("g", { class: "grid" }), axis = s("g", { class: "axis" });
    for (let i = 0; i <= 4; i++) {
      const v = y0 + (y1 - y0) * i / 4, y = Y(v);
      grid.append(s("line", { x1: P.l, x2: W - P.r, y1: y, y2: y }));
      axis.append(s("text", { x: P.l - 6, y: y + 3, "text-anchor": "end" }, yFormat(v)));
    }
    const ticks = Math.min(6, new Set(xs).size);
    for (let i = 0; i < ticks; i++) {
      const v = x0 + (x1 - x0) * i / Math.max(1, ticks - 1);
      axis.append(s("text", { x: X(v), y: H - 6, "text-anchor": i === 0 ? "start" : i === ticks - 1 ? "end" : "middle" }, xFormat(v)));
    }
    svg.append(grid, axis);
    for (const sr of current) {
      let d = "", pen = false, area = "", seg = [];
      const flush = () => { if (seg.length > 1) area += `M${seg[0][0]},${Y(Math.max(y0, 0))}` + seg.map(p => `L${p[0]},${p[1]}`).join("") + `L${seg[seg.length - 1][0]},${Y(Math.max(y0, 0))}Z`; seg = []; };
      for (const [x, y] of sr.points) {
        if (y === null || y === undefined) { pen = false; flush(); continue; }
        d += `${pen ? "L" : "M"}${X(x).toFixed(1)},${Y(y).toFixed(1)}`; pen = true; seg.push([X(x).toFixed(1), Y(y).toFixed(1)]);
      }
      flush();
      if (area) svg.append(s("path", { d: area, class: `area ${sr.cls}`, stroke: "none" }));
      svg.append(s("path", { d, class: `line ${sr.cls}` }));
      if (sr.points.filter(p => p[1] !== null).length === 1) {
        const p = sr.points.find(p => p[1] !== null); svg.append(s("circle", { cx: X(p[0]), cy: Y(p[1]), r: 3, class: sr.cls }));
      }
    }
    const cursor = s("line", { class: "cursor hidden", y1: P.t, y2: H - P.b });
    svg.append(cursor);
    const move = ev => {
      const rect = svg.getBoundingClientRect();
      const cx = ((ev.touches ? ev.touches[0].clientX : ev.clientX) - rect.left) / rect.width * W;
      const xv = x0 + (cx - P.l) / (W - P.l - P.r) * (x1 - x0);
      let best = null;
      for (const x of xs) if (best === null || Math.abs(x - xv) < Math.abs(best - xv)) best = x;
      if (best === null) return;
      cursor.setAttribute("x1", X(best)); cursor.setAttribute("x2", X(best)); cursor.classList.remove("hidden");
      clear(tip, h("div", { class: "faint" }, xFormat(best, true)),
        current.map(sr => { const p = sr.points.find(q => q[0] === best); return h("div", {}, `${sr.name}: ${p && p[1] !== null ? yFormat(p[1]) : "—"}`); }));
      tip.style.left = `${X(best) / W * 100}%`; tip.style.top = `${P.t / H * 100}%`; tip.classList.remove("hidden");
    };
    const leave = () => { tip.classList.add("hidden"); cursor.classList.add("hidden"); };
    svg.addEventListener("mousemove", move); svg.addEventListener("touchstart", move, { passive: true });
    svg.addEventListener("touchmove", move, { passive: true }); svg.addEventListener("mouseleave", leave);
    clear(wrap, legend, svg, tip);
  }
  draw();
  return { el: wrap, update(next) { current = next; draw(); } };
}

function niceMax(range) {
  const p = Math.pow(10, Math.floor(Math.log10(range)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= range) return m * p;
  return 10 * p;
}
