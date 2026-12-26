// Topology geometry in CSS pixels: INTERNET -> ROUTER -> device grid. Every device has its own path that runs through
// the gap beside its column, so no path crosses another device icon.
export const ICON_R = 22;

export function computeLayout(width, n) {
  const W = Math.max(240, Math.floor(width)), compact = W < 640;
  const pad = compact ? 6 : 16;
  const cols = Math.max(2, Math.floor((W - 2 * pad) / (compact ? 80 : 104)));
  const cellW = (W - 2 * pad) / cols, cellH = compact ? 92 : 98, rows = Math.ceil(n / cols);
  const internet = compact ? { x: W / 2, y: 56 } : { x: Math.max(96, W * 0.17), y: 100 };
  const router = compact ? { x: W / 2, y: 178 } : { x: W / 2, y: 104 };
  const top = compact ? 268 : 206;
  const step = Math.min(2.5, Math.max(0.3, (cellW / 2 - ICON_R - 8) / Math.max(1, rows - 1)));
  const slots = [];
  for (let i = 0; i < n; i++) {
    const row = Math.floor(i / cols), inRow = Math.min(cols, n - row * cols);
    const col = (i % cols) + Math.floor((cols - inRow) / 2);              // whole columns: lanes stay free
    const x = pad + (col + 0.5) * cellW, y = top + row * cellH + 34;
    const side = x >= router.x ? -1 : 1;
    slots.push({ x, y, row, side, lane: x + side * (cellW / 2 - 3 - (row % 24) * step) });
  }
  return { W, H: Math.max(compact ? 300 : 230, top + Math.max(1, rows) * cellH + 8), compact, cols, cellW, internet, router, top, slots };
}

const f1 = v => Math.round(v * 10) / 10;
function cubic(pts, a, b, c, d, n) {
  for (let i = 1; i <= n; i++) {
    const t = i / n, u = 1 - t, k0 = u * u * u, k1 = 3 * u * u * t, k2 = 3 * u * t * t, k3 = t * t * t;
    pts.push(k0 * a[0] + k1 * b[0] + k2 * c[0] + k3 * d[0], k0 * a[1] + k1 * b[1] + k2 * c[1] + k3 * d[1]);
  }
}

/** Path from the router to a device at (x, y); used at rest and while the device is dragged. {d, pts:[x0,y0,x1,y1,...]} */
export function devicePath(L, slot, x = slot.x, y = slot.y) {
  const a = [L.router.x, L.router.y + 30], pts = [...a];
  if (slot.row === 0) {
    const e = [x, y - ICON_R - 2], m = (a[1] + e[1]) / 2;
    cubic(pts, a, [a[0], m], [e[0], m], e, 14);
    return { d: `M${f1(a[0])} ${f1(a[1])}C${f1(a[0])} ${f1(m)} ${f1(e[0])} ${f1(m)} ${f1(e[0])} ${f1(e[1])}`, pts };
  }
  const t = [slot.lane, L.top], m = (a[1] + t[1]) / 2, yl = Math.max(L.top, y - 14);
  const e = [x + slot.side * (ICON_R + 2), y], q = [slot.lane, Math.max(yl, y)];
  cubic(pts, a, [a[0], m], [t[0], m], t, 12);
  pts.push(slot.lane, yl);
  for (let i = 1; i <= 5; i++) {
    const k = i / 5, u = 1 - k;
    pts.push(u * u * slot.lane + 2 * u * k * q[0] + k * k * e[0], u * u * yl + 2 * u * k * q[1] + k * k * e[1]);
  }
  return { d: `M${f1(a[0])} ${f1(a[1])}C${f1(a[0])} ${f1(m)} ${f1(t[0])} ${f1(m)} ${f1(t[0])} ${f1(t[1])}V${f1(yl)}`
    + `Q${f1(q[0])} ${f1(q[1])} ${f1(e[0])} ${f1(e[1])}`, pts };
}

export function internetPath(L) {
  const a = L.compact ? [L.internet.x, L.internet.y + 36] : [L.internet.x + 40, L.internet.y];
  const e = L.compact ? [L.router.x, L.router.y - 36] : [L.router.x - 44, L.router.y];
  return { d: `M${f1(a[0])} ${f1(a[1])}L${f1(e[0])} ${f1(e[1])}`, pts: [...a, ...e] };
}
