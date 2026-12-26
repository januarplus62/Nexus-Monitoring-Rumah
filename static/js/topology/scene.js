// Static part of the topology (SVG): connection lines, router, globe label and device icons. Elements are reused between
// updates (keyed by device id). Everything that moves continuously is drawn by flow.js on one canvas.
import { s } from "../core.js";
import { STATE_LABEL, AGE_LABEL } from "./model.js";
import { devicePath, internetPath } from "./layout.js";

const ICON = {
  laptop: "M5 5h14v10H5zM2 19h20l-2-3H4z", desktop: "M3 4h18v12H3zM9 20h6M12 16v4", phone: "M8 2h8v20H8zM11 19h2",
  tablet: "M5 3h14v18H5zM11 18h2", camera: "M3 8l13-4 2 6-13 4zM9 13v5H3M18 7l3 1", printer: "M7 8V3h10v5M7 17H4V8h16v9h-3M7 14h10v7H7z",
  server: "M4 4h16v6H4zM4 14h16v6H4zM7 7h1M7 17h1", switch: "M2 8h20v8H2zM6 12h1M10 12h1M14 12h1M18 12h1",
  router: "M3 13h18v6H3zM7 13V6M17 13V6M7 16h1M11 16h1", unknown: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM9.5 9.7a2.5 2.5 0 1 1 3.6 2.2c-.8.4-1.1.9-1.1 1.8M12 17v.6" };
export const deviceIcon = kind => s("svg", { viewBox: "0 0 24 24", class: "tp-ico", "aria-hidden": "true" }, s("path", { d: ICON[kind] || ICON.unknown }));

const cut = (t, n) => t.length > n ? t.slice(0, Math.max(1, n - 1)) + "…" : t;
const set = (el, k, v) => { if (el.getAttribute(k) !== v) el.setAttribute(k, v); };
const text = (el, v) => { if (el.textContent !== v) el.textContent = v; };

export function createScene() {
  const links = s("g"), nodesG = s("g");
  const under = s("svg", { class: "tp-svg tp-links", "aria-hidden": "true" }, links);
  const over = s("svg", { class: "tp-svg tp-nodes", role: "group", "aria-label": "Perangkat jaringan" });
  const wan = s("path", { class: "tp-link wan" });
  under.append(wan);
  const nodes = new Map();             // device id -> {g, link, slot, ...}
  let L = null;

  const net = s("g", { class: "tp-hub tp-net", tabindex: 0, role: "button", "data-hub": "internet" },
    s("circle", { r: 36, class: "hit" }), s("text", { y: 50, class: "tp-ip" }, "INTERNET"), s("text", { y: 64, class: "tp-sub" }));
  const router = s("g", { class: "tp-hub tp-router", tabindex: 0, role: "button", "data-hub": "router" },
    s("circle", { r: 34, class: "hit" }),
    s("path", { class: "tp-ant", d: "M-20 -2L-26 -28M0 -6V-32M20 -2L26 -28" }),
    s("path", { class: "tp-box top", d: "M-30 2L-20 -8H20L30 2Z" }), s("path", { class: "tp-box", d: "M-30 2H30V16H-30Z" }),
    s("path", { class: "tp-led", d: "M-22 9h3M-14 9h3M-6 9h3M14 9h8" }),
    s("text", { class: "tp-ip" }), s("text", { class: "tp-sub" }));
  over.append(net, router, nodesG);

  function makeNode(id) {
    const g = s("g", { tabindex: 0, role: "button", "data-id": id },
      s("circle", { r: 31, class: "halo" }), s("circle", { r: 22, class: "plate" }), s("circle", { r: 26, class: "ring" }),
      s("svg", { x: -12, y: -12, width: 24, height: 24, viewBox: "0 0 24 24", class: "tp-ico" }, s("path")),
      s("circle", { cx: 16, cy: -16, r: 4.5, class: "dot" }),
      s("text", { y: 38, class: "tp-ip" }), s("text", { y: 50, class: "tp-sub" }),
      s("g", { class: "tp-new", transform: "translate(-17 -21)" }, s("rect", { x: -15, y: -7, width: 30, height: 14, rx: 4 }), s("text", { y: 3.5 }, "NEW")),
      s("circle", { r: 24, class: "hit" }));
    const link = s("path", { class: "tp-link" });
    links.append(link); nodesG.append(g);
    const [ip, sub] = g.querySelectorAll(":scope > text");
    return { id, g, link, ip, sub, icon: g.querySelector("svg path"), path: null, item: null, slot: null };
  }

  function place(n, x, y) {
    set(n.g, "transform", `translate(${Math.round(x * 10) / 10} ${Math.round(y * 10) / 10})`);
    n.path = devicePath(L, n.slot, x, y);
    set(n.link, "d", n.path.d);
  }

  /** Draw a device above the others. The other icons move in the DOM, not this one: re-inserting the pressed element
   *  would make the browser drop its pointer capture and end the drag at once. */
  function raise(id) {
    const g = nodes.get(id)?.g;
    while (g && g.nextSibling) g.parentNode.insertBefore(g.nextSibling, g);
  }

  return { under, over, nodes, place, raise, layout: () => L,
    update(layout, items, model) {
      L = layout;
      for (const svg of [under, over]) { set(svg, "viewBox", `0 0 ${L.W} ${L.H}`); set(svg, "width", `${L.W}`); set(svg, "height", `${L.H}`); }
      const keep = new Set(items.map(i => i.id)), chars = Math.floor((L.cellW - 6) / 6.1);
      for (const [id, n] of nodes) if (!keep.has(id)) { n.g.remove(); n.link.remove(); nodes.delete(id); }
      items.forEach((it, i) => {
        let n = nodes.get(it.id);
        if (!n) nodes.set(it.id, n = makeNode(it.id));
        n.item = it; n.slot = L.slots[i];
        const cls = `st-${it.state} age-${it.age}${it.isNew ? " is-new" : ""}${it.d.is_self ? " is-self" : ""}`;
        const extra = n.g.classList.contains("sel") ? " sel" : "";
        set(n.g, "class", `tp-node ${cls}${extra}`); set(n.link, "class", `tp-link ${cls}`);
        set(n.icon, "d", ICON[it.kind]);
        const ip = it.d.ip || "IP tidak ada", name = it.d.is_self ? "server ini" : it.d.display_name || "";
        text(n.ip, cut(ip, Math.max(13, chars))); text(n.sub, name && name !== ip ? cut(name, chars) : it.d.category || "");
        set(n.g, "aria-label", `${name || ip}, ${ip}, ${STATE_LABEL[it.state]}, ${AGE_LABEL[it.age]}`);
        place(n, n.slot.x, n.slot.y);
      });
      const I = model.internet.state, R = model.router;
      set(wan, "class", `tp-link wan net-${I}`); set(wan, "d", internetPath(L).d);
      const label = { connected: "CONNECTED", disconnected: "DISCONNECTED", unknown: "UNKNOWN", na: "NOT AVAILABLE" }[I];
      set(net, "class", `tp-hub tp-net net-${I}`); set(net, "transform", `translate(${L.internet.x} ${L.internet.y})`);
      text(net.lastChild, label); set(net, "aria-label", `Internet: ${label}`);
      // in the narrow layout the line to the devices leaves downwards, so the labels stand beside the hologram
      net.querySelectorAll("text").forEach((t, i) => { set(t, "x", L.compact ? "48" : "0"); set(t, "y", L.compact ? `${-2 + i * 14}` : `${50 + i * 14}`); });
      router.querySelectorAll("text").forEach((t, i) => { set(t, "x", "46"); set(t, "y", `${-2 + i * 14}`); });
      set(router, "class", `tp-hub tp-router st-${R.state}`); set(router, "transform", `translate(${L.router.x} ${L.router.y})`);
      over.classList.toggle("compact", L.compact);
      const [rip, rsub] = router.querySelectorAll("text");
      text(rip, R.ip || "ROUTER"); text(rsub, `ROUTER · ${STATE_LABEL[R.state]}`);
      set(router, "aria-label", `Router ${R.ip || ""}: ${STATE_LABEL[R.state]}`);
    },
    select(id) { for (const n of nodes.values()) n.g.classList.toggle("sel", n.id === id); },
  };
}
