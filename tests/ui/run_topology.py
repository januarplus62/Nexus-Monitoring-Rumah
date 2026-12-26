"""Browser tests of the Overview topology.  Usage: .venv/bin/python tests/ui/run_topology.py interact|live|responsive|perf [--shots DIR]
Suites are independent (own server, port and browser profile) and may run at the same time; run `perf` alone."""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import DAY, Browser, Server  # noqa: E402

TOPO = "document.querySelector('.topo').topology.stats()"
HELP = """window.N=id=>document.querySelector(`.tp-node[data-id="${id}"]`);
window.P=id=>{const m=/translate\\(([-\\d.]+) ([-\\d.]+)\\)/.exec(N(id).getAttribute('transform'));return [Number(m[1]),Number(m[2])]};
window.C=id=>{const r=N(id).querySelector('.plate').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]};
window.S=()=>document.querySelector('.topo').topology.stats();window.PN=()=>document.querySelector('.tp-panel');"""


class Suite:
    def __init__(self, name, shots):
        self.fail = self.ok = 0
        self.name, self.shots = name, shots

    def check(self, cond, label, info=""):
        self.ok += bool(cond)
        self.fail += not cond
        print(f"{'PASS' if cond else 'FAIL'} [{self.name}] {label}" + (f"  -> {info}" if not cond else ""), flush=True)

    async def overview(self, b):
        await b.open(f"{b.base}?{time.monotonic()}#/overview")
        await b.js(HELP)
        await b.until("!!document.querySelector('.tp-node') && !!S().model")

    async def shot(self, b, name):
        if self.shots:
            await b.shot(self.shots / f"{name}.png")


def seed(srv, online=30, offline=12):
    ids = {"gw": srv.add(1, category="Router")}
    ids["new"] = srv.add(10, age=1 * DAY, category="Smartphone")
    ids["mid"] = srv.add(11, age=5 * DAY)
    ids["old"] = srv.add(12, age=8 * DAY, category="Desktop", os_guess="Windows (TTL≤128)", vendor="Vendor Uji", last_response_ms=2.5)
    ids["bare"] = srv.add(13, hostname=None, vendor=None, os_guess=None, category="Unknown Device")
    ids["xss"] = srv.add(14, hostname="<img src=x onerror=window.pwn=1>")
    ids["unmon"] = srv.add(15, is_monitored=0)
    ids["docker"] = srv.add(16, interface="br-fbe009e0ac8c")
    ids["self"] = srv.add(17, is_self=1, category="Server")
    ids["fresh"] = srv.add(18, age=60, category="Smartphone")
    cats = ["IP Camera", "Laptop", "Smartphone", "Printer", "Switch", "Desktop"]
    for i in range(online):
        srv.add(30 + i, category=cats[i % 6], age=(i % 10 + 0.5) * DAY)
    ids["off"] = srv.add(100, status="offline")
    for i in range(offline):
        srv.add(101 + i, status="offline")
    return ids


async def interact(t, srv, b):
    ids = seed(srv)
    await b.viewport(1366, 900)
    await t.overview(b)
    c = await b.js("return S().model.counts")
    t.check(c == {"total": 52, "online": 38, "offline": 13, "unknown": 1, "fresh": c["fresh"], "normal": c["normal"]}, "counts match the database", c)
    cls = await b.js(f"return Object.fromEntries(Object.entries({ids}).map(([k,i])=>[k,N(i)&&N(i).getAttribute('class')]))".replace("'gw'", "gw"))
    t.check(cls["gw"] is None and await b.js("return document.querySelector('.tp-router .tp-ip').textContent") == "192.0.2.1", "gateway is the router, not a device icon")
    t.check(cls["docker"] is None, "container network is not shown")
    t.check("st-unknown" in cls["unmon"], "not monitored = UNKNOWN although the database says online", cls["unmon"])
    t.check("age-new" in cls["new"] and "age-mid" in cls["mid"] and "age-old" in cls["old"], "colour class by first_seen", cls)
    t.check("is-new" in cls["fresh"] and "is-new" not in cls["new"], "NEW marker only right after detection")
    t.check(cls["off"] is None and await b.js("return document.querySelector('.tp-offbtn').textContent") == "Tampilkan 13 perangkat offline", "offline devices are grouped")
    t.check(await b.js("return !window.pwn && !document.querySelector('.topo img')"), "hostname markup is not executed (XSS)")
    t.check(await b.js("return !PN()"), "no panel before an interaction")
    st = await b.js("return S()")
    t.check(st["active"] == 37 and st["wan"], "energy flows only to online devices + Internet link", st["active"])
    f0 = st["frames"]
    await asyncio.sleep(1)
    f1 = await b.js("return S().frames")
    t.check(f1 - f0 > 5, "animation runs (speed is measured by the perf suite)", f1 - f0)
    await t.shot(b, "desktop")

    async def centre(i):
        await b.js(f"N({i}).scrollIntoView({{block:'center'}});await new Promise(r=>setTimeout(r,60))")
        return await b.js(f"return C({i})")

    # click = information
    x, y = await centre(ids["old"])
    await b.pointer([("move", x, y), ("down",), ("up",)])
    await b.until("PN()&&!PN().innerText.includes('memuat')")
    txt = await b.js("return PN().innerText")
    t.check(all(v in txt for v in ("192.0.2.12", "02:00:00:00:00:0c", "uji-12", "Desktop", "Windows", "Vendor Uji", "ONLINE", "enp2s0", "192.0.2.1", "2,5 ms", "online tanpa putus")), "click shows the real data", txt)
    r = await b.js("const r=PN().getBoundingClientRect();return [r.left,r.top,r.right,r.bottom,innerWidth,innerHeight]")
    t.check(r[0] >= 0 and r[1] >= 80 and r[2] <= r[4] and r[3] <= r[5], "panel inside the viewport and below the top bar", r)
    await t.shot(b, "desktop-panel")
    await b.key("\ue00c")
    t.check(await b.js("return !PN()"), "Escape closes")
    x, y = await centre(ids["bare"])
    await b.pointer([("move", x, y), ("down",), ("up",), ("down",), ("up",)])
    t.check(await b.js("return document.querySelectorAll('.tp-panel').length") == 1, "double click opens one panel")
    txt = await b.js("return PN().innerText")
    t.check(txt.count("Not Available") >= 4 and "Unknown" in txt, "missing data is Not Available / Unknown", txt)
    await b.js("PN().querySelector('.tp-x').click()")
    t.check(await b.js("return !PN()"), "close button")
    await b.pointer([("move", x, y), ("down",), ("pause", 900), ("up",)])
    t.check(await b.js("return !!PN()"), "long press without movement still opens the information")
    await b.js("document.body.dispatchEvent(new PointerEvent('pointerdown',{bubbles:true}))")
    t.check(await b.js("return !PN()"), "press outside closes")
    await b.js(f"N({ids['mid']}).focus()")
    await b.key("\ue007")
    t.check(await b.js("return PN()&&PN().innerText.includes('192.0.2.11')"), "keyboard Enter opens")
    await b.key("\ue00c")

    # drag & return
    for kind in ("mouse", "touch", "pen"):
        i = ids["old"]
        x, y = await centre(i)
        home, d0, sy = await b.js(f"return [P({i}),document.querySelectorAll('.tp-link.age-old').length,scrollY]")
        path0 = await b.js("return [...document.querySelectorAll('.tp-link')].map(l=>l.getAttribute('d')).join('|')")
        if kind == "pen":          # Firefox BiDi has no pen input yet: same gesture as synthetic PointerEvents
            pen = "window.pen=(n,x,y)=>N(%d).dispatchEvent(new PointerEvent(n,{bubbles:true,cancelable:true,isPrimary:true,pointerId:77,pointerType:'pen',button:0,clientX:x,clientY:y}));" % i
            await b.js(f"{pen}pen('pointerdown',{x},{y});pen('pointermove',{x + 60},{y - 30});pen('pointermove',{x + 120},{y - 50})")
        else:
            await b.pointer([("move", x, y), ("down",), ("move", x + 60, y - 30, 80), ("move", x + 120, y - 50, 80)], kind)
        await asyncio.sleep(0.1)
        pos, drag, path1 = await b.js(f"return [P({i}),N({i}).classList.contains('drag'),[...document.querySelectorAll('.tp-link')].map(l=>l.getAttribute('d')).join('|')]")
        t.check(abs(pos[0] - home[0] - 120) < 3 and abs(pos[1] - home[1] + 50) < 3 and drag, f"{kind}: icon follows the pointer", (home, pos))
        t.check(path0 != path1, f"{kind}: its line follows")
        if kind == "mouse":
            await t.shot(b, "desktop-drag")
        if kind == "pen":
            await b.js(f"pen('pointerup',{x + 120},{y - 50})")
        else:
            await b.pointer([("up",)], kind)
        await asyncio.sleep(0.12)
        mid = await b.js(f"return P({i})")
        back = await b.until(f"(()=>{{const p=P({i});return !S().model||p[0]==={home[0]}&&p[1]==={home[1]}&&!N({i}).classList.contains('drag')}})()", 3)
        t.check(back and mid != home, f"{kind}: springs back to the exact position", (mid, home))
        t.check(await b.until(f"[...document.querySelectorAll('.tp-link')].map(l=>l.getAttribute('d')).sort().join()==={path0!r}.split('|').sort().join()", 2), f"{kind}: line restored")
        t.check(await b.js(f"return !PN()&&scrollY==={sy}"), f"{kind}: a drag opens no panel and does not scroll")
    x, y = await centre(ids["old"])
    await b.pointer([("move", x, y), ("down",), ("move", x + 3, y + 2), ("up",)], "touch")
    t.check(await b.js("return !!PN()"), "touch tap with a small tremble = click")
    await b.key("\ue00c")

    x, y = await centre(ids["old"])
    await b.pointer([("move", x, y), ("down",), ("move", 2, 2, 60)])
    await asyncio.sleep(0.1)
    q = await b.js(f"const r=N({ids['old']}).querySelector('.plate').getBoundingClientRect(),s=document.querySelector('.tp-stage').getBoundingClientRect(),n=document.querySelector('.ticker').getBoundingClientRect();return [r.left-s.left,r.top-Math.max(s.top,n.bottom)]")
    t.check(min(q) >= 0, "drag is limited to the visible topology area", q)
    await b.pointer([("move", 1364, 898, 60)])
    await asyncio.sleep(0.1)
    q = await b.js(f"const r=N({ids['old']}).querySelector('.plate').getBoundingClientRect(),s=document.querySelector('.tp-stage').getBoundingClientRect();return [s.right-r.right,Math.min(s.bottom,innerHeight)-r.bottom]")
    t.check(min(q) >= 0, "… also bottom right", q)
    await b.pointer([("up",)])
    home = await b.js(f"const n=N({ids['mid']});await new Promise(r=>setTimeout(r,1300));return P({ids['mid']})")

    for label, code in (("pointercancel", "N(%d).dispatchEvent(new PointerEvent('pointercancel',{bubbles:true,pointerId:window.pid}))"), ("window blur", "window.dispatchEvent(new Event('blur'))"),
                        ("lost capture", "N(%d).releasePointerCapture(window.pid)")):
        x, y = await centre(ids["mid"])
        await b.js("document.querySelector('.tp-nodes').addEventListener('pointerdown',e=>{window.pid=e.pointerId},{once:true})")
        await b.pointer([("move", x, y), ("down",), ("move", x + 70, y + 10, 50)])
        await b.js(code % ids["mid"] if "%d" in code else code)
        if label == "lost capture":          # takes effect with the next pointer event
            await b.pointer([("move", x + 72, y + 10, 20)])
        ok = await b.until(f"P({ids['mid']}).join()==='{home[0]},{home[1]}'".replace(".0,", ",").replace(".0'", "'"), 3)
        await b.pointer([("up",)])
        t.check(ok and await b.js("return !PN()"), f"{label} returns the device, no panel")
    # two fingers: the second one is ignored
    x, y = await centre(ids["mid"])
    x2, y2 = await b.js(f"return C({ids['old']})")
    h2 = await b.js(f"return P({ids['old']})")
    await b.pointer([("move", x, y), ("down",), ("pause", 30), ("move", x + 50, y + 10, 60)], "touch", [("move", x2, y2), ("pause", 20), ("down",), ("move", x2 + 60, y2, 60)])
    await asyncio.sleep(0.1)
    p1, p2 = await b.js(f"return [P({ids['mid']}),P({ids['old']})]")
    t.check(p1 != home and p2 == h2, "multi-touch: only the first finger moves a device", (p1, p2))
    await b.pointer([("up",)], "touch", [("up",)])
    t.check(await b.until(f"Math.abs(P({ids['mid']})[0]-{home[0]})<.1", 3) and await b.js("return !PN()"), "… and it returns")

    # router and internet
    x, y = await b.js("document.querySelector('.topo').scrollIntoView();scrollBy(0,-110);await new Promise(r=>setTimeout(r,60));const r=document.querySelector('.tp-router .hit').getBoundingClientRect();return [r.x+34,r.y+34]")
    await b.pointer([("move", x, y), ("down",), ("up",)])
    t.check(await b.js("return PN()&&PN().innerText.includes('192.0.2.1')&&PN().innerText.includes('Router')"), "router information")
    x, y = await b.js("const r=document.querySelector('.tp-net .hit').getBoundingClientRect();return [r.x+36,r.y+36]")
    await b.pointer([("move", x, y), ("down",), ("up",)])
    t.check(await b.js("return PN()&&PN().innerText.includes('1.1.1.1')"), "internet information")
    await b.key("\ue00c")
    await b.js("document.querySelector('.tp-offbtn').click()")
    o = await b.js(f"return [N({ids['off']})?.getAttribute('class'),S().active,S().links]")
    t.check("st-offline" in (o[0] or "") and o[1] == 37 and o[2] == 51, "offline devices can be shown, without energy", o)
    await t.shot(b, "desktop-offline")
    t.check(not b.logs, "no console errors", b.logs)


async def live(t, srv, b):
    ids = seed(srv, 8, 2)
    await b.viewport(1366, 900)
    await t.overview(b)
    m = await b.js("""const m=await import('/static/js/topology/model.js'),D=86400,n=2e9;return [m.ageOf(n-3*D,n),m.ageOf(n-3*D-1,n),m.ageOf(n-7*D,n),m.ageOf(n-7*D-1,n),m.ageOf(null,n),m.ageOf(n+9999,n),
      m.internetOf({a:{role:'gateway',state:'up'}}).state,m.scanStale({last_scan:null},n),m.scanStale({interval_s:60,last_scan:{started:n-90}},n),m.isVirtual({interface:'br0'}),m.isVirtual({interface:'docker0'})]""")
    t.check(m == ["new", "mid", "mid", "old", "unknown", "unknown", "na", True, False, False, True], "age limits, missing first_seen, Internet, stale scan", m)

    i = ids["mid"]

    async def setdb(sql, *p):
        srv.db.execute(sql, p)
    await setdb("UPDATE devices SET status='offline' WHERE id=?", i)
    await srv.event("device.offline", id=i, ip="192.0.2.11", name="uji-11")
    t.check(await b.until(f"N({i})&&N({i}).classList.contains('st-offline')", 5), "offline event: icon turns offline and stays visible")
    a = await b.js("return S().active")
    await setdb("UPDATE devices SET status='online' WHERE id=?", i)
    await srv.event("device.online", id=i, ip="192.0.2.11")
    t.check(await b.until(f"N({i}).classList.contains('st-online')&&S().pulses>0", 5) and await b.js("return S().active") == a + 1, "online again: energy and activation pulse return")
    await setdb("UPDATE devices SET first_seen=? WHERE id=?", time.time() - 7 * DAY + 0.5, i)
    await asyncio.sleep(0.6)
    await b.js("await document.querySelector('.topo').topology.reload()")
    t.check(await b.js(f"return N({i}).classList.contains('age-old')"), "turns green by itself after 7 days")
    n = srv.add(60, age=1, category="Smartphone")
    await srv.event("device.new", id=n, ip="192.0.2.60")
    t.check(await b.until(f"N({n})&&N({n}).classList.contains('is-new')&&N({n}).classList.contains('age-new')", 5), "new device appears blue with NEW")

    # data arrives while a device is being dragged
    x, y = await b.js(f"N({i}).scrollIntoView({{block:'center'}});await new Promise(r=>setTimeout(r,60));return C({i})")
    await b.pointer([("move", x, y), ("down",), ("move", x + 80, y + 5, 50)])
    await asyncio.sleep(0.15)
    held = await b.js(f"return P({i})")
    n2 = srv.add(5, age=1)
    await srv.event("device.new", id=n2, ip="192.0.2.5")
    await asyncio.sleep(1.9)
    t.check(await b.js(f"return P({i}).join()") == ",".join(f"{v:g}" for v in held) and await b.js(f"return !N({n2})"), "update during a drag waits")
    await b.pointer([("up",)])
    t.check(await b.until(f"!!N({n2})", 3), "… and is applied after the return")
    x, y = await b.js(f"await new Promise(r=>setTimeout(r,300));return C({i})")
    await b.pointer([("move", x, y), ("down",), ("move", x + 80, y + 5, 50)])
    await setdb("DELETE FROM devices WHERE id=?", i)
    await srv.event("device.deleted", id=i)
    await asyncio.sleep(1.5)
    await b.pointer([("up",)])
    t.check(await b.until(f"!N({i})", 4), "device deleted during a drag disappears cleanly")

    srv.internet = "down"
    await srv.event("network.target_down", ip="1.1.1.1")
    t.check(await b.until("S().model.internet.state==='disconnected'&&!S().wan", 5), "Internet DISCONNECTED")
    srv.internet = None
    await srv.event("network.target_down", ip="1.1.1.1")
    t.check(await b.until("document.querySelector('.tp-net .tp-sub').textContent==='NOT AVAILABLE'", 5), "no ping target = NOT AVAILABLE")
    srv.internet, srv.gateway = "up", "down"
    await srv.event("network.gateway_down", ip="192.0.2.1")
    t.check(await b.until("document.querySelector('.tp-router').classList.contains('st-offline')&&!S().wan", 5), "router offline")
    srv.gateway = "up"
    srv.scan_age = 3600
    await srv.app.state.scanner.scan()
    await b.js("await document.querySelector('.topo').topology.reload()")
    t.check(await b.js("return S().active===0&&S().model.stale&&!document.querySelector('.tp-msg').hidden"), "old scan: nothing is claimed to be online")
    srv.scan_age = 0
    await srv.app.state.scanner.scan()
    await b.js("window.of=fetch;window.fetch=(...a)=>String(a[0]).includes('/api/devices')?Promise.reject(new TypeError('x')):of(...a);await document.querySelector('.topo').topology.reload()")
    t.check(await b.js("return S().active===0&&document.querySelector('.tp-msg').textContent.includes('tidak dapat dihubungi')"), "server unreachable: statuses unknown, flow stops")
    await b.js("window.fetch=of;await document.querySelector('.topo').topology.reload()")
    t.check(await b.js("return S().active>5&&document.querySelector('.tp-msg').hidden"), "… recovers")

    # activity feed: order and reconnect (defects found in the audit)
    await srv.event("device.updated", id=1, name="TERAKHIR")
    await asyncio.sleep(0.3)
    await b.js("const w=await import('/static/js/ws.js');w.stop();await new Promise(r=>setTimeout(r,200));return 1")
    await srv.event("device.updated", id=1, name="SAAT-PUTUS")
    await b.js("const w=await import('/static/js/ws.js');w.start()")
    await asyncio.sleep(2)
    f = await b.js("return [...document.querySelectorAll('.events li')].map(x=>x.innerText)")
    t.check(not any("ws.hello" in x for x in f), "no raw ws.hello in the activity feed")
    t.check("SAAT-PUTUS" in f[0] and any("TERAKHIR" in x for x in f[1:3]), "events missed during the outage are shown, newest first", f[:3])
    t.check(await b.js("return document.querySelector('.tp-live').textContent") == "LIVE", "live label")

    # life cycle: 12 page changes leave nothing behind
    await b.js("""window.reg=0;for(const T of [window,document]){const a=T.addEventListener,r=T.removeEventListener,s=new Set();const k=(n,f,o)=>n+'|'+(f.__i??=Math.random())+'|'+(typeof o==='boolean'?o:!!o?.capture);
      T.addEventListener=function(n,f,o){if(f&&!o?.once&&!s.has(k(n,f,o))){s.add(k(n,f,o));reg++}return a.call(T,n,f,o)};T.removeEventListener=function(n,f,o){if(f&&s.delete(k(n,f,o)))reg--;return r.call(T,n,f,o)}}
      window.raf=0;const q=requestAnimationFrame;window.requestAnimationFrame=f=>{raf++;return q(f)}""")
    counts = []
    for _ in range(12):
        counts.append(await b.js("location.hash='#/network';await new Promise(r=>setTimeout(r,260));const g=reg;location.hash='#/overview';await new Promise(r=>setTimeout(r,420));return g"))
    t.check(len(set(counts[1:])) == 1, "no listener leak after 12 page changes", counts)
    n = await b.js("location.hash='#/network';await new Promise(r=>setTimeout(r,500));raf=0;await new Promise(r=>setTimeout(r,600));return [raf,document.querySelectorAll('canvas.tp-canvas').length]")
    t.check(n == [0, 0], "no animation frame or canvas left on another page", n)

    # reduced motion
    await b.cmd("script.addPreloadScript", functionDeclaration="()=>{const m=window.matchMedia.bind(window);window.matchMedia=q=>q.includes('reduced-motion')?{matches:true,addEventListener(){},removeEventListener(){}}:m(q)}")
    await t.overview(b)
    f = await b.js("const s=S();await new Promise(r=>setTimeout(r,800));return [s.mode,S().frames-s.frames,s.active>5]")
    t.check(f[0] == "off" and f[1] <= 1 and f[2], "prefers-reduced-motion: still picture, status kept", f)
    t.check(not b.logs, "no console errors", b.logs)


async def responsive(t, srv, b):
    ids = seed(srv, 34, 28)
    GEO = """const W=innerWidth,e=document.documentElement,s=document.querySelector('.tp-stage').getBoundingClientRect(),R=x=>x.getBoundingClientRect();
      const n=[...document.querySelectorAll('.tp-node')].map(x=>R(x.querySelector('.hit'))),l=[...document.querySelectorAll('.tp-link')].map(R),tx=[...document.querySelectorAll('.tp-svg text')].filter(x=>R(x).width).map(R);
      const inS=r=>r.left>=s.left-1&&r.right<=s.right+1&&r.top>=s.top-1&&r.bottom<=s.bottom+1;let ov=0;for(let i=0;i<n.length;i++)for(let j=i+1;j<n.length;j++)if(Math.hypot(n[i].x-n[j].x,n[i].y-n[j].y)<n[i].width)ov++;
      return {over:e.scrollWidth-W,main:document.querySelector('.main').scrollWidth-document.querySelector('.main').clientWidth,nodes:n.length,out:n.filter(r=>!inS(r)).length,lout:l.filter(r=>!inS(r)).length,tout:tx.filter(r=>!inS(r)).length,ov,size:n[0].width,stage:[s.width,s.height]}"""

    async def geo(label):
        g = await b.js(GEO)
        t.check(g["over"] <= 0 and g["main"] <= 0, f"{label}: no horizontal overflow", g)
        t.check(g["out"] == g["lout"] == g["tout"] == g["ov"] == 0 and g["nodes"] >= 40, f"{label}: icons, lines and texts inside, no overlap", g)
        t.check(g["size"] >= 44, f"{label}: touch size", g["size"])
    sizes = (("android-360", 360, 800, 3), ("android-412", 412, 915, 2.6), ("small-320", 320, 568, 2), ("android-landscape", 800, 360, 3), ("tablet", 768, 1024, 2),
             ("tablet-landscape", 1024, 768, 2), ("laptop", 1366, 768, 1), ("desktop", 1920, 1080, 1), ("zoom-200", 683, 384, 2), ("zoom-400", 342, 192, 4))
    for label, w, h, d in sizes:
        await b.viewport(w, h, d)
        await t.overview(b)
        await geo(label)
        kind = "touch" if w <= 1024 else "mouse"
        for key in ("new", "old"):
            x, y = await b.js(f"N({ids[key]}).scrollIntoView({{block:'center'}});scrollBy(0,C({ids[key]})[1]-(88+innerHeight)/2);await new Promise(r=>setTimeout(r,60));return C({ids[key]})")
            await b.pointer([("move", x, y), ("down",), ("up",)], kind)
            await asyncio.sleep(0.35)
            r = await b.js("if(!PN())return null;const r=PN().getBoundingClientRect();return [r.left,r.top,innerWidth-r.right,innerHeight-r.bottom,PN().classList.contains('sheet')?1:0,PN().scrollHeight>PN().clientHeight?1:0,getComputedStyle(PN()).overflowY==='auto'?1:0]")
            t.check(r and min(r[:4]) >= -0.6 and r[4] == (w <= 700) and r[6], f"{label}: panel inside the screen ({key})", r)
            if key == "new":
                await t.shot(b, f"{label}-panel")
            await b.key("\ue00c")
        if label in ("android-360", "laptop", "android-landscape", "tablet"):
            await b.js("scrollTo(0,0);await new Promise(r=>setTimeout(r,100))")
            await t.shot(b, label)
    # live resize and rotation without a reload
    await b.viewport(1366, 768)
    await t.overview(b)
    for label, w, h in (("resize to phone", 390, 844), ("rotate", 844, 390), ("resize to desktop", 1600, 900)):
        await b.viewport(w, h)
        await b.until(f"S().layout.W===Math.floor(document.querySelector('.tp-stage').clientWidth)", 4)
        await asyncio.sleep(0.2)
        await geo(label)
    t.check(not b.logs, "no console errors", b.logs)


def cpu(profile):
    total, tick = 0, os.sysconf("SC_CLK_TCK")
    procs = {}
    for p in Path("/proc").glob("[0-9]*"):
        try:
            st = (p / "stat").read_text().rsplit(")", 1)[1].split()
            procs[int(p.name)] = (int(st[1]), int(st[11]) + int(st[12]), (p / "cmdline").read_bytes())
        except OSError:
            pass
    keep = {i for i, v in procs.items() if str(profile).encode() in v[2]}
    for _ in range(5):
        keep |= {i for i, v in procs.items() if v[0] in keep}
    for i in keep:
        total += procs[i][1]
    return total / tick


async def perf(t, srv, b):
    seed(srv, 50, 0)
    for w, h, d, label in ((1366, 768, 1, "laptop"), (412, 915, 2.6, "phone size")):
        await b.viewport(w, h, d)
        for mode in ("full", "light", "off"):
            await b.open(b.base)
            await b.js(f"localStorage.setItem('nexus.topology',JSON.stringify({{mode:'{mode}'}}))")
            await t.overview(b)
            await asyncio.sleep(1)
            c0, t0 = cpu(b.profile), time.monotonic()
            r = await b.js("const s=S();let n=0,go=1,worst=0,l=performance.now();const f=x=>{n++;worst=Math.max(worst,x-l);l=x;go&&requestAnimationFrame(f)};requestAnimationFrame(f);const t=performance.now();await new Promise(r=>setTimeout(r,3500));go=0;const e=S();const d=(performance.now()-t)/1000;return [n/d,(e.frames-s.frames)/d,worst,e.mode,e.active]")
            use = (cpu(b.profile) - c0) / (time.monotonic() - t0) * 100
            print(f"PERF {label} {mode}: page {r[0]:.0f} fps, canvas {r[1]:.0f} fps, longest frame {r[2]:.0f} ms, browser CPU {use:.0f}% of one core, {r[4]} active lines, end mode {r[3]}", flush=True)
            t.check(r[0] >= 50 and r[3] == mode, f"{label} {mode}: page stays at 50+ fps", r)
    # memory: continuous running must not grow the pools
    s = await b.js("localStorage.removeItem('nexus.topology');location.hash='#/network';await new Promise(r=>setTimeout(r,300));location.hash='#/overview';await new Promise(r=>setTimeout(r,9000));const s=document.querySelector('.topo').topology.stats();return [s.bolts,s.pulses,s.links,document.querySelectorAll('.tp-node').length,s.mode]")
    t.check(s[0] <= 2 and s[1] <= 12 and s[2] == s[3], "bounded pools after 9 s", s)
    t.check(not b.logs, "no console errors", b.logs)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("suite", choices=("interact", "live", "responsive", "perf"))
    ap.add_argument("--shots", type=Path)
    a = ap.parse_args()
    if a.shots:
        a.shots.mkdir(parents=True, exist_ok=True)
    k = ("interact", "live", "responsive", "perf").index(a.suite)
    t, srv, b = Suite(a.suite, a.shots), Server(8101 + k), Browser(9341 + k)
    t0 = time.monotonic()
    try:
        await srv.start()
        await b.start()
        await b.login(srv.port)
        await {"interact": interact, "live": live, "responsive": responsive, "perf": perf}[a.suite](t, srv, b)
    except Exception as exc:
        t.check(False, f"suite aborted: {type(exc).__name__}: {exc}")
        import traceback
        traceback.print_exc()
        print(b.logs)
    finally:
        await b.stop()
        await srv.stop()
    print(f"[{a.suite}] {t.ok} passed, {t.fail} failed in {time.monotonic() - t0:.0f} s")
    return 1 if t.fail else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
