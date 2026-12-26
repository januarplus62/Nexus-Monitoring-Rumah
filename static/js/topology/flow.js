// Cyber Flow engine: one 2D canvas for everything that moves (energy particles, bolts, globe, router rings, pulses).
// One canvas instead of per-line SVG animation / CSS filters: measured 60 fps vs 4 fps with 60 glowing SVG lines.
const COLOR = { new: "#2f8bff", mid: "#22e6f2", old: "#39ff88", unknown: "#8fa3bf" };
const CY = "#22d3ee", GREY = "#5b6b80", RED = "#ff5a5f";
const MODES = { full: { gap: 31, per: 150, max: 3, cap: 180, dust: 26, bolts: true }, light: { gap: 62, per: 1e9, max: 1, cap: 80, dust: 0, bolts: false } };
const TAU = Math.PI * 2;

function measure(pts) {
  const n = pts.length / 2, cum = new Float32Array(n);
  for (let i = 1; i < n; i++) cum[i] = cum[i - 1] + Math.hypot(pts[2 * i] - pts[2 * i - 2], pts[2 * i + 1] - pts[2 * i - 1]);
  return cum;
}
function at(link, dist, out) {
  const { pts, cum } = link, last = cum.length - 1;
  let i = 1;
  while (i < last && cum[i] < dist) i++;
  const seg = cum[i] - cum[i - 1] || 1, k = Math.max(0, Math.min(1, (dist - cum[i - 1]) / seg));
  out[0] = pts[2 * i - 2] + (pts[2 * i] - pts[2 * i - 2]) * k;
  out[1] = pts[2 * i - 1] + (pts[2 * i + 1] - pts[2 * i - 1]) * k;
}

export function createFlow(canvas) {
  const g = canvas.getContext("2d");
  let W = 0, H = 0, dpr = 1, mode = "full", speed = 1, raf = 0, last = 0, clock = 0, running = false, visible = true;
  let hubs = null, wan = null, drag = null, slow = 0, onSlow = null, frames = 0, boltAt = 1200;
  const links = new Map(), pulses = [], bolts = [], dust = [], p = [0, 0];

  function resize(w, h) {
    // capped backing store: a tall phone page must not allocate a huge bitmap
    const r = Math.min(window.devicePixelRatio || 1, 2, Math.sqrt(3.5e6 / (w * h)));
    if (w === W && h === H && r === dpr) return;
    W = w; H = h; dpr = r;
    canvas.width = Math.round(w * r); canvas.height = Math.round(h * r);
    canvas.style.width = `${w}px`; canvas.style.height = `${h}px`;
    dust.length = 0;
    for (let i = 0; i < 26; i++) dust.push({ x: Math.random() * w, y: Math.random() * h, v: 4 + Math.random() * 9, r: 0.6 + Math.random() * 1.1 });
  }
  function setLink(id, pts, active, age) {
    const old = links.get(id);
    const l = { pts, cum: measure(pts), active, age, phase: old ? old.phase : Math.random() };
    l.len = l.cum[l.cum.length - 1];
    links.set(id, l);
  }

  function globe(x, y, state, still) {
    const live = state === "connected", c = live ? CY : state === "disconnected" ? RED : GREY, R = 26;
    const rot = live && !still ? clock / 2600 : 0.4;
    g.strokeStyle = c; g.fillStyle = c;
    g.globalAlpha = 0.1; g.beginPath(); g.arc(x, y, R + 7, 0, TAU); g.fill();
    g.globalAlpha = 0.85; g.lineWidth = 1.2; g.beginPath(); g.arc(x, y, R, 0, TAU); g.stroke();
    g.globalAlpha = 0.5; g.lineWidth = 0.9; g.beginPath();
    for (let i = 0; i < 5; i++) { const rx = Math.abs(Math.cos(rot + i * Math.PI / 5)) * R; g.moveTo(x + rx, y); g.ellipse(x, y, rx, R, 0, 0, TAU); }
    for (const k of [-0.55, 0, 0.55]) { const rx = R * Math.sqrt(1 - k * k); g.moveTo(x + rx, y + k * R); g.ellipse(x, y + k * R, rx, rx * 0.22, 0, 0, TAU); }
    g.stroke();
    g.globalAlpha = 0.4; g.beginPath(); g.ellipse(x, y, R + 11, 9, -0.35, 0, TAU); g.stroke();
    if (live && !still) {
      g.globalAlpha = 1; g.fillStyle = "#d9fbff";
      for (let i = 0; i < 3; i++) {
        const a = clock / 900 + i * TAU / 3, ex = Math.cos(a) * (R + 11), ey = Math.sin(a) * 9, co = Math.cos(-0.35), si = Math.sin(-0.35);
        g.beginPath(); g.arc(x + ex * co - ey * si, y + ex * si + ey * co, 1.8, 0, TAU); g.fill();
      }
    }
    if (state === "disconnected") { g.globalAlpha = 1; g.lineWidth = 3; g.beginPath(); g.moveTo(x - 10, y - 10); g.lineTo(x + 10, y + 10); g.moveTo(x + 10, y - 10); g.lineTo(x - 10, y + 10); g.stroke(); }
  }
  function base(x, y, state, still) {            // hologram projector under the router
    const on = state === "online", c = on ? CY : state === "offline" ? RED : GREY, rot = on && !still ? clock / 1400 : 0;
    const lg = g.createLinearGradient(0, y + 24, 0, y - 34);
    lg.addColorStop(0, c); lg.addColorStop(1, "transparent");
    g.globalAlpha = on ? 0.28 : 0.12; g.fillStyle = lg; g.beginPath();
    g.moveTo(x - 24, y + 24); g.lineTo(x + 24, y + 24); g.lineTo(x + 40, y - 34); g.lineTo(x - 40, y - 34); g.fill();
    g.strokeStyle = c;
    [[44, 0.35, 1], [36, 0.8, -1.5], [27, 0.5, 2.1]].forEach(([r, a, v], i) => {
      g.globalAlpha = a; g.lineWidth = i === 1 ? 2 : 1; g.beginPath();
      if (i === 1) for (let k = 0; k < 3; k++) { const s0 = rot * v + k * TAU / 3; g.moveTo(x + Math.cos(s0) * r, y + 24 + Math.sin(s0) * r * 0.3); g.ellipse(x, y + 24, r, r * 0.3, 0, s0, s0 + 1.35); }
      else g.ellipse(x, y + 24, r, r * 0.3, 0, 0, TAU);
      g.stroke();
    });
  }
  function streams(cfg) {
    const byAge = {}; let left = cfg.cap;
    for (const l of links.values()) if (l.active) (byAge[l.age] ||= []).push(l);
    if (wan) (byAge.mid ||= []).push(wan);
    g.lineCap = "round"; g.lineJoin = "round";
    for (const age in byAge) {
      const heads = []; g.beginPath();
      for (const l of byAge[age]) {
        const n = Math.max(1, Math.min(cfg.max, Math.round(l.len / cfg.per), left || 1));
        left = Math.max(0, left - n);
        const tail = Math.min(26, l.len * 0.35), move = clock * 0.085 / l.len;
        for (let i = 0; i < n; i++) {
          const d = ((l.phase + move + i / n) % 1) * l.len;
          at(l, Math.max(0, d - tail), p); g.moveTo(p[0], p[1]);
          at(l, Math.max(0, d - tail / 2), p); g.lineTo(p[0], p[1]);
          at(l, d, p); g.lineTo(p[0], p[1]); heads.push(p[0], p[1]);
        }
      }
      g.strokeStyle = COLOR[age]; g.globalAlpha = 0.2; g.lineWidth = 7; g.stroke();
      g.globalAlpha = 0.95; g.lineWidth = 2.2; g.stroke();
      g.fillStyle = "#f2feff"; g.beginPath();
      for (let i = 0; i < heads.length; i += 2) { g.moveTo(heads[i] + 1.7, heads[i + 1]); g.arc(heads[i], heads[i + 1], 1.7, 0, TAU); }
      g.fill();
    }
  }
  function lightning(dt) {
    boltAt -= dt;
    if (boltAt <= 0) {
      boltAt = 900 + Math.random() * 1500;
      const on = [...links.values()].filter(l => l.active);
      if (on.length) {
        const l = on[Math.floor(Math.random() * on.length)], n = Math.max(4, Math.round(l.len / 13)), pts = [];
        for (let i = 0; i <= n; i++) { at(l, i / n * l.len, p); const j = i && i < n ? 5 : 0; pts.push(p[0] + (Math.random() - 0.5) * 2 * j, p[1] + (Math.random() - 0.5) * 2 * j); }
        bolts.push({ pts, link: l, life: 320 });
      }
    }
    for (let i = bolts.length - 1; i >= 0; i--) {
      const b = bolts[i]; b.life -= dt;
      if (b.life <= 0 || !b.link.active) { bolts.splice(i, 1); continue; }
      g.globalAlpha = 0.65 * b.life / 320; g.strokeStyle = COLOR[b.link.age]; g.lineWidth = 1.3;
      g.beginPath(); g.moveTo(b.pts[0], b.pts[1]);
      for (let k = 2; k < b.pts.length; k += 2) g.lineTo(b.pts[k], b.pts[k + 1]);
      g.stroke();
    }
  }
  function draw(dt) {
    frames++;
    const still = mode === "off";
    g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, H);
    if (hubs) { globe(hubs.internet.x, hubs.internet.y, hubs.net, still); base(hubs.router.x, hubs.router.y, hubs.rt, still); }
    if (!still) {
      const cfg = MODES[mode];
      if (cfg.dust) {
        g.globalAlpha = 0.35; g.fillStyle = "#7dd3fc"; g.beginPath();
        for (const q of dust) { q.y -= q.v * dt / 1000; if (q.y < 0) { q.y = H; q.x = Math.random() * W; } g.moveTo(q.x + q.r, q.y); g.arc(q.x, q.y, q.r, 0, TAU); }
        g.fill();
      }
      streams(cfg);
      if (cfg.bolts) lightning(dt);
      for (let i = pulses.length - 1; i >= 0; i--) {
        const q = pulses[i]; q.t += dt;
        const k = q.t / 1500; if (k >= 1) { pulses.splice(i, 1); continue; }
        g.strokeStyle = COLOR[q.age]; g.lineWidth = 2; g.globalAlpha = (1 - k) * 0.8;
        g.beginPath(); g.arc(q.x, q.y, 22 + k * 30, 0, TAU); g.stroke();
      }
    }
    if (drag) {                                    // hologram around the device that is being moved
      g.strokeStyle = COLOR[drag.age]; g.globalAlpha = 0.7; g.lineWidth = 1.5; const a = clock / 260;
      for (let i = 0; i < 3; i++) { g.beginPath(); g.arc(drag.x, drag.y, 32, a + i * TAU / 3, a + i * TAU / 3 + 1.2); g.stroke(); }
      g.globalAlpha = 0.35; g.beginPath(); g.ellipse(drag.x, drag.y + 28, 30, 8, 0, 0, TAU); g.stroke();
      g.beginPath(); for (let y = -20 + (clock / 40) % 8; y < 22; y += 8) { const w = Math.sqrt(Math.max(0, 484 - y * y)); g.moveTo(drag.x - w, drag.y + y); g.lineTo(drag.x + w, drag.y + y); } g.stroke();
    }
    g.globalAlpha = 1;
  }
  function tick(now) {
    raf = 0;
    if (!running || !visible || document.hidden) return;
    if (mode === "off" && !drag) { draw(0); return; }     // still picture: redrawn only when something changes
    raf = requestAnimationFrame(tick);
    const gap = mode === "off" ? 31 : MODES[mode].gap, dt = now - last;
    if (dt < gap) return;
    last = now;
    const step = Math.min(dt, 100);
    clock += step * speed;
    draw(step);
    // a device that cannot keep up for about 4 s switches to the light mode by itself
    if (mode === "full" && dt < 1000) { slow = Math.max(0, slow + (dt > 75 ? 1 : -1)); if (slow > 45) { slow = 0; onSlow && onSlow(); } }
  }
  function wake() { if (running && !raf) raf = requestAnimationFrame(tick); }
  const vis = () => wake();
  document.addEventListener("visibilitychange", vis);
  const io = typeof IntersectionObserver === "function"
    ? new IntersectionObserver(e => { visible = e[e.length - 1].isIntersecting; wake(); }) : null;
  io && io.observe(canvas);

  return { resize, setLink, wake,
    keepLinks(ids) { for (const id of links.keys()) if (!ids.has(id)) links.delete(id); },
    setHubs(h, wanPts) {
      hubs = h; wan = null;
      if (h.net === "connected" && h.rt === "online") { wan = { pts: wanPts, cum: measure(wanPts), phase: 0, active: true }; wan.len = wan.cum[wan.cum.length - 1]; }
    },
    setDrag(d) { drag = d; wake(); },
    pulse(x, y, age) { if (mode !== "off" && pulses.length < 12) pulses.push({ x, y, age, t: 0 }); },
    setMode(m) { mode = m; slow = 0; bolts.length = pulses.length = 0; wake(); }, setSpeed(v) { speed = v; },
    set onSlow(fn) { onSlow = fn; },
    start() { running = true; wake(); },
    stop() { running = false; cancelAnimationFrame(raf); raf = 0; io && io.disconnect(); document.removeEventListener("visibilitychange", vis); links.clear(); canvas.width = canvas.height = 0; },
    stats: () => ({ mode, frames, active: [...links.values()].filter(l => l.active).length, links: links.size, bolts: bolts.length, pulses: pulses.length, running: !!raf, wan: !!wan }) };
}
