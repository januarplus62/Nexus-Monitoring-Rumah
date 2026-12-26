// Drag & return with Pointer Events (mouse, touch, stylus). A press without movement is a click; a drag moves the icon
// temporarily inside `bounds` and springs back on release, cancel, focus loss or a lost capture. Never both.
const THRESHOLD = { mouse: 5, pen: 8, touch: 10 };

export function createDrag(svg, { nodeOf, home, bounds, onMove, onStart, onEnd, onTap, reduced }) {
  let a = null;                        // the single active gesture: {id, el, pid, sx, sy, ox, oy, x, y, moved, phase}
  let raf = 0;

  const finish = () => { const g = a; a = null; cancelAnimationFrame(raf); raf = 0; if (g && g.moved) { g.el.classList.remove("drag"); onEnd(g.id); } };
  function spring() {
    const g = a; g.phase = "back";
    g.el.classList.remove("drag");
    const h = home(g.id);
    if (!h || reduced()) { if (h) onMove(g.id, h.x, h.y); return finish(); }
    let dx = g.x - h.x, dy = g.y - h.y, vx = 0, vy = 0, last = performance.now();
    cancelAnimationFrame(raf);
    const step = now => {
      let t = Math.min(0.05, (now - last) / 1000); last = now;
      for (; t > 0; t -= 0.004) { const k = Math.min(t, 0.004); vx += (-210 * dx - 19 * vx) * k; vy += (-210 * dy - 19 * vy) * k; dx += vx * k; dy += vy * k; }
      if (Math.abs(dx) + Math.abs(dy) < 0.4 && Math.abs(vx) + Math.abs(vy) < 8) { onMove(g.id, h.x, h.y); return finish(); }
      onMove(g.id, h.x + dx, h.y + dy);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
  }
  function release() {                 // pointer gone (up / cancel / lost): return home if it moved
    if (!a || a.phase !== "down") return;
    const g = a;
    try { if (g.el.hasPointerCapture(g.pid)) g.el.releasePointerCapture(g.pid); } catch {}
    if (a !== g || g.phase !== "down") return;
    if (g.moved) spring(); else finish();
  }
  const down = e => {
    const el = e.target.closest?.("[data-id],[data-hub]");
    if (!el || e.button !== 0 || !e.isPrimary || (a && a.phase === "down")) return;   // second finger is ignored
    if (a) { const h = home(a.id); if (h) onMove(a.id, h.x, h.y); finish(); }          // a new press ends a running return
    const id = nodeOf(el), h = home(id);
    a = { id, el, pid: e.pointerId, type: e.pointerType, sx: e.clientX, sy: e.clientY, sTop: svg.getBoundingClientRect().top, h, moved: false, phase: "down" };
    try { el.setPointerCapture(e.pointerId); } catch {}
  };
  const move = e => {
    if (!a || a.phase !== "down" || e.pointerId !== a.pid) return;
    const dx = e.clientX - a.sx, dy = e.clientY - a.sy;
    if (!a.moved) {
      if (Math.hypot(dx, dy) < (THRESHOLD[a.type] || 8)) return;
      a.moved = true;                  // from here on this gesture can never become a click
      if (!a.h) return;                // router / internet do not move
      a.el.classList.add("drag"); onStart(a.id);
    }
    if (!a.h) return;
    const b = bounds(a.h);
    const nx = Math.min(b.x1, Math.max(b.x0, a.h.x + dx));
    const ny = Math.min(b.y1, Math.max(b.y0, a.h.y + dy + a.sTop - svg.getBoundingClientRect().top));
    a.x = nx; a.y = ny;
    if (!raf) raf = requestAnimationFrame(() => { raf = 0; if (a && a.phase === "down" && a.moved) onMove(a.id, a.x, a.y); });
  };
  const up = e => {
    if (!a || a.phase !== "down" || e.pointerId !== a.pid) return;
    const tap = !a.moved, id = a.id, el = a.el;
    if (a.moved && a.x === undefined) a.moved = false;      // a drag attempt on a fixed icon: nothing to return
    release();
    if (tap) onTap(id, el);
  };
  const gone = e => { if (a && a.phase === "down" && e.pointerId === a.pid) { if (a.x === undefined) a.moved = false; release(); } };
  const blur = () => { if (a && a.phase === "down") { if (a.x === undefined) a.moved = false; release(); } };
  const hide = () => { if (document.hidden) blur(); };
  const touch = e => { if (e.target.closest?.("[data-id]") && e.cancelable) e.preventDefault(); };   // no page scroll from an icon
  const key = e => { const el = e.target.closest?.("[data-id],[data-hub]"); if (el && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onTap(nodeOf(el), el); } };
  const menu = e => { if (e.target.closest?.("[data-id],[data-hub]") && a && a.type !== "mouse") e.preventDefault(); };   // long press
  const aria = e => { const el = e.target.closest?.("[data-id],[data-hub]"); if (el && e.detail === 0 && !a) onTap(nodeOf(el), el); };   // screen readers
  const on = [[svg, "pointerdown", down], [svg, "pointermove", move], [svg, "pointerup", up], [svg, "pointercancel", gone],
    [svg, "lostpointercapture", gone], [svg, "keydown", key], [svg, "contextmenu", menu], [svg, "click", aria],
    [window, "blur", blur], [document, "visibilitychange", hide]];
  on.forEach(([t, n, f]) => t.addEventListener(n, f));
  svg.addEventListener("touchstart", touch, { passive: false });

  return { get active() { return a && a.moved ? a.id : null; }, get busy() { return !!a; },
    cancel() { if (a) { const h = home(a.id); if (h && a.moved) onMove(a.id, h.x, h.y); finish(); } },
    stop() { cancelAnimationFrame(raf); a = null; on.forEach(([t, n, f]) => t.removeEventListener(n, f)); svg.removeEventListener("touchstart", touch); } };
}
