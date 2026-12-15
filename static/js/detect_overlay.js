// Person detection overlay for camera pictures (video wall tiles and live view).
// Colour picture: green boxes. Infrared (night) picture without colour: magenta boxes, so the sensor stays visible
// on a grey image. A person who moved since the previous picture gets a thicker, pulsing box ("bergerak").
import { h, api } from "./core.js";

const PREF = "nexus.detect";
export const detectPref = () => { try { return localStorage.getItem(PREF) !== "0"; } catch { return true; } };
export const setDetectPref = on => { try { localStorage.setItem(PREF, on ? "1" : "0"); } catch {} };

// the rectangle the picture really occupies inside its element, for object-fit cover/contain
function shownRect(img, fit) {
  const ew = img.clientWidth, eh = img.clientHeight, nw = img.naturalWidth, nh = img.naturalHeight;
  if (!ew || !eh || !nw || !nh) return null;
  const scale = fit === "cover" ? Math.max(ew / nw, eh / nh) : Math.min(ew / nw, eh / nh);
  const w = nw * scale, hh = nh * scale;
  return { x: img.offsetLeft + (ew - w) / 2, y: img.offsetTop + (eh - hh) / 2, w, h: hh, ew, eh };
}

export function makeLayer() { return h("div", { class: "pdet", "aria-hidden": "true" }); }

// det: { persons: [{x,y,w,h (0-1), score, moving}], infrared } or null to clear
export function drawBoxes(layer, img, det, fit = "contain", { labels = true, short = false } = {}) {
  layer.replaceChildren();
  layer.classList.toggle("ir", !!det?.infrared);
  if (!det || !det.persons || !det.persons.length) return 0;
  const r = shownRect(img, fit);
  if (!r) return 0;
  const labelTops = [];
  for (const p of [...det.persons].sort((a, b) => b.score - a.score)) {
    // clip to the visible part of the element (cover crops the picture)
    const x0 = Math.max(r.x + p.x * r.w, img.offsetLeft), y0 = Math.max(r.y + p.y * r.h, img.offsetTop);
    const x1 = Math.min(r.x + (p.x + p.w) * r.w, img.offsetLeft + r.ew), y1 = Math.min(r.y + (p.y + p.h) * r.h, img.offsetTop + r.eh);
    if (x1 - x0 < 2 || y1 - y0 < 2) continue;
    // label above the box; inside it when there is no room above or another label already sits there
    const clash = labelTops.some(([lx, ly]) => Math.abs(ly - y0) < 18 && Math.abs(lx - x0) < 90);
    labelTops.push([x0, y0]);
    const pct = Math.round(p.score * 100);
    const text = short ? `${pct}%${p.moving ? " ●" : ""}` : `Orang ${pct}%${p.moving ? " · bergerak" : ""}`;
    const box = h("div", { class: "pbox" + (p.moving ? " moving" : "") + (y0 - img.offsetTop < 18 || clash ? " top" : "") },
      labels ? h("span", { class: "plabel" }, text) : null);
    box.style.left = `${x0}px`; box.style.top = `${y0}px`;
    box.style.width = `${x1 - x0}px`; box.style.height = `${y1 - y0}px`;
    layer.append(box);
  }
  return det.persons.length;
}

// text for a small badge: "2 orang · IR"
export function summary(det) {
  if (!det || det.error) return "";
  const n = det.persons?.length || 0, moving = (det.persons || []).filter(p => p.moving).length;
  return [n ? `${n} orang${moving ? ` (${moving} bergerak)` : ""}` : "", det.infrared ? "IR" : ""].filter(Boolean).join(" · ");
}

// live view: poll the detection of the running stream while the picture is shown
export function liveDetector(cameraId, img, layer, statusEl, { fit = "contain" } = {}) {
  let stopped = false, timer = null, last = null, failures = 0;
  const redraw = () => { if (last) drawBoxes(layer, img, last, fit); };
  const ro = typeof ResizeObserver === "function" ? new ResizeObserver(redraw) : null;
  ro?.observe(img);
  async function tick() {
    if (stopped) return;
    if (!detectPref()) { drawBoxes(layer, img, null); statusEl.textContent = ""; return schedule(1500); }
    if (document.hidden || !img.naturalWidth) return schedule(800);
    try {
      last = await api(`/api/cameras/${cameraId}/detect`, { query: { quality: "sub" } });
      failures = 0;
      drawBoxes(layer, img, last, fit);
      const n = last.persons.length, moving = last.persons.filter(p => p.moving).length;
      statusEl.textContent = `Deteksi orang: ${n ? `${n} orang${moving ? ` (${moving} bergerak)` : ""}` : "tidak ada orang terlihat"}` +
        (last.infrared ? " · kamera mode infrared (kotak magenta)" : "");
      statusEl.classList.toggle("ir", !!last.infrared);
    } catch (e) {
      failures++;
      if (e.status === 503) { statusEl.textContent = `Deteksi orang tidak tersedia: ${e.message}`; return; }
      if (e.status === 409 && failures < 20) return schedule(700);      // stream still starting
      statusEl.textContent = `Deteksi orang berhenti: ${e.message}`;
      if (failures < 5) return schedule(3000);
      return;
    }
    schedule(600);
  }
  function schedule(ms) { if (!stopped) { clearTimeout(timer); timer = setTimeout(tick, ms); } }
  schedule(500);
  return () => { stopped = true; clearTimeout(timer); ro?.disconnect(); layer.replaceChildren(); };
}
