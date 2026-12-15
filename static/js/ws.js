// Live updates over /ws with automatic reconnect (exponential backoff + jitter).
// Reconnects immediately when the device comes back online or the page becomes visible again
// (Android: switching between Wi-Fi and 4G/5G, screen off/on, Tailscale reconnecting).
const listeners = new Map();   // topic prefix -> Set(fn)
let ws = null, retry = 0, timer = null, pingTimer = null, stopped = true, lastMessage = 0;
let unauthorizedCb = () => {}, current = "down";
const statusFns = new Set();
function statusCb(st) { current = st; for (const fn of statusFns) { try { fn(st); } catch (e) { console.error(e); } } }

/** Connection status listener ("connecting" | "live" | "retry" | "down"); called now with the current status. Returns unsubscribe. */
export function onStatus(fn) { statusFns.add(fn); fn(current); return () => statusFns.delete(fn); }
export function onUnauthorized(fn) { unauthorizedCb = fn; }

/** subscribe("device.") receives every topic starting with "device."; "*" receives all. Returns unsubscribe. */
export function subscribe(prefix, fn) {
  if (!listeners.has(prefix)) listeners.set(prefix, new Set());
  listeners.get(prefix).add(fn);
  return () => listeners.get(prefix)?.delete(fn);
}

function dispatch(msg) {
  for (const [prefix, fns] of listeners) {
    if (prefix === "*" || (msg.topic || "").startsWith(prefix)) for (const fn of fns) { try { fn(msg); } catch (e) { console.error(e); } }
  }
}

function connect() {
  if (stopped) return;
  clearTimeout(timer);
  statusCb(retry ? "retry" : "connecting");
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const sock = new WebSocket(`${proto}//${location.host}/ws`);
  ws = sock;
  sock.onopen = () => { retry = 0; lastMessage = Date.now(); statusCb("live"); };
  sock.onmessage = ev => {
    lastMessage = Date.now();
    let msg; try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === "event") dispatch(msg);
    else if (msg.type === "hello") dispatch({ topic: "ws.hello", payload: msg });
  };
  sock.onclose = ev => {
    if (ws !== sock) return;
    ws = null;
    if (ev.code === 1008) { statusCb("down"); stopped = true; unauthorizedCb(); return; }   // session invalid / revoked
    if (stopped) return;
    statusCb("retry");
    const delay = Math.min(30000, 1000 * 2 ** Math.min(retry++, 5)) * (0.7 + Math.random() * 0.6);
    timer = setTimeout(connect, delay);
  };
  sock.onerror = () => { /* onclose follows */ };
}

function kick() {   // network changed or page visible again: reconnect now instead of waiting for backoff
  if (stopped) return;
  if (!ws || ws.readyState > 1) { retry = 0; connect(); }
}

export function start() {
  if (!stopped) return;
  stopped = false; retry = 0; connect();
  clearInterval(pingTimer);
  pingTimer = setInterval(() => {
    if (!ws || ws.readyState !== 1) return;
    // a silent half-open connection (common after mobile network switches) is detected and replaced
    if (Date.now() - lastMessage > 75000) { try { ws.close(); } catch {} return; }
    try { ws.send(JSON.stringify({ type: "ping" })); } catch {}
  }, 25000);
}
export function stop() {
  stopped = true; clearTimeout(timer); clearInterval(pingTimer);
  if (ws) { const w = ws; ws = null; try { w.close(); } catch {} }
  statusCb("down");
}

window.addEventListener("online", kick);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") kick(); });
