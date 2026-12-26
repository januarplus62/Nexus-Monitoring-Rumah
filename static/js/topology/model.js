// Topology model: pure functions that turn monitoring data (/api/devices, /api/network/scan, /api/network/ping)
// into display states. Nothing is invented: missing or outdated data becomes "unknown".
import { ipKey } from "../core.js";

const DAY = 86400;
export const AGE_NEW = 3 * DAY, AGE_MID = 7 * DAY;
export const NEW_BADGE = 600;                       // the NEW marker stays this long after first_seen (seconds)
export const AGE_LABEL = { new: "0–3 hari", mid: "lebih dari 3–7 hari", old: "lebih dari 7 hari", unknown: "usia tidak diketahui" };
export const STATE_LABEL = { online: "ONLINE", offline: "OFFLINE", unknown: "UNKNOWN" };

/** Age category from first_seen only (never last_seen). now = server time in seconds. */
export function ageOf(firstSeen, now) {
  if (typeof firstSeen !== "number" || !(firstSeen > 0) || firstSeen > now + 120) return "unknown";
  const age = now - firstSeen;
  return age <= AGE_NEW ? "new" : age <= AGE_MID ? "mid" : "old";
}

/** A stored "online" only counts while the scanner still confirms it: devices that are not monitored keep their last
 *  status in the database for ever, and without a recent scan no status is current. */
export function stateOf(d, stale) {
  if (stale || !d.is_monitored) return "unknown";
  return d.status === "online" || d.status === "offline" ? d.status : "unknown";
}

/** Is the latest scan too old (or missing) to trust the stored statuses? */
export function scanStale(scan, now) {
  const started = scan && scan.last_scan && scan.last_scan.started;
  if (typeof started !== "number") return true;
  return now - started > Math.max(300, 4 * (scan.interval_s || 60));
}

/** Container / VM networks of this server are not behind the router (br-<12 hex> is a Docker bridge; br0 is not). */
export const isVirtual = d => /^(docker\d|br-[0-9a-f]{12}$|veth|virbr|lxc|lxd|cni|podman)/.test(d.interface || "");

const KINDS = { "CCTV": "camera", "IP Camera": "camera", "Smartphone": "phone", "Tablet": "tablet", "Laptop": "laptop",
  "Desktop": "desktop", "Router": "router", "Switch": "switch", "Printer": "printer", "Server": "server" };
export const kindOf = d => KINDS[d.category] || "unknown";

export function gatewayIp(ping, scan) {
  const hit = Object.entries(ping || {}).find(([, v]) => v.role === "gateway");
  return hit ? hit[0] : (scan && scan.last_scan && scan.last_scan.gateway) || null;
}

/** Internet = the extra ping targets outside the gateway. No target configured -> "na" (not measured). */
export function internetOf(ping) {
  const targets = Object.entries(ping || {}).filter(([, v]) => v.role === "target");
  if (!targets.length) return { state: "na", targets };
  if (targets.some(([, v]) => v.state === "up")) return { state: "connected", targets };
  return { state: targets.every(([, v]) => v.state === "down") ? "disconnected" : "unknown", targets };
}

export function buildModel({ devices, scan, ping, now, failed }) {
  const stale = failed || scanStale(scan, now);
  const gw = gatewayIp(ping, scan);
  const items = [];
  let gateway = null, hidden = 0;
  for (const d of devices) {
    if (isVirtual(d)) { hidden++; continue; }
    const it = { id: d.id, d, state: stateOf(d, stale), age: ageOf(d.first_seen, now), kind: kindOf(d),
      isNew: typeof d.first_seen === "number" && now - d.first_seen < NEW_BADGE && now >= d.first_seen - 120 };
    if (gw && d.ip === gw && (!gateway || (gateway.state !== "online" && it.state === "online"))) {
      if (gateway) items.push(gateway);
      gateway = it;
    } else items.push(it);
  }
  items.sort((a, b) => ipKey(a.d.ip).localeCompare(ipKey(b.d.ip)) || a.id - b.id);
  const gwPing = failed ? null : (ping || {})[gw];
  const router = { ip: gw, item: gateway, ping: gwPing || null,
    state: gwPing && gwPing.state === "up" ? "online" : gwPing && gwPing.state === "down" ? "offline" : gateway ? gateway.state : "unknown" };
  const all = gateway ? [...items, gateway] : items;
  const count = f => all.filter(f).length;
  return { items, router, stale, hidden, internet: failed ? { state: "unknown", targets: [] } : internetOf(ping),
    counts: { total: all.length, online: count(i => i.state === "online"), offline: count(i => i.state === "offline"),
      unknown: count(i => i.state === "unknown"), fresh: count(i => i.age === "new"),
      normal: count(i => i.state === "online" && i.age === "old") } };
}
