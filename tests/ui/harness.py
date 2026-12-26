"""Isolated NEXUS server + headless Firefox (WebDriver BiDi) for browser tests. No extra packages: `websockets` comes with
uvicorn[standard]. Uses a temporary database, documentation IPs (192.0.2.0/24) and no scanner, ping, camera or VPN traffic."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
PASSWORD = "Correct-Horse-Battery-9"
DAY = 86400


class Server:
    def __init__(self, port: int) -> None:
        self.port, self.tmp = port, Path(tempfile.mkdtemp(prefix="nexus-ui-"))
        os.environ["NEXUS_DATA_DIR"], os.environ["NEXUS_LOG_DIR"] = str(self.tmp / "d0"), str(self.tmp / "l0")
        self.internet, self.gateway, self.scan_age = "up", "up", 0.0

    async def start(self) -> None:
        import uvicorn
        from app import create_app
        from config import Settings
        t = self.tmp
        s = Settings(host="127.0.0.1", port=self.port, data_dir=t / "data", log_dir=t / "logs", db_path=t / "data/nexus.db",
                     backup_dir=t / "data/backups", log_level="WARNING",
                     extra={"security": {"argon2_time_cost": 1, "argon2_memory_mib": 8, "api_rate_limit_per_minute": 100000},
                            "remote": {"check_interval": 0}, "news": {"enabled": 0}, "weather": {"enabled": 0},
                            "server_security": {"enabled": 0, "socket": str(t / "x.sock"), "status_json": str(t / "s.json")}})
        s.ensure_dirs()
        self.app = app = create_app(s)

        async def scan():
            return {"started": time.time() - self.scan_age, "observed": 0, "gateway": "192.0.2.1"}

        async def nothing():
            return {}
        app.state.scanner._scan = scan
        app.state.camera_manager.check_all = nothing
        app.state.ping_monitor.check = nothing
        app.state.ping_monitor.status = self.ping
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.task = asyncio.create_task(self.server.serve())
        while not self.server.started:
            await asyncio.sleep(0.05)
        self.db = app.state.device_manager.db
        app.state.auth.create_user("uitest", PASSWORD, "admin")
        await app.state.scanner.scan()

    def ping(self) -> dict:
        def row(role, state):
            return {"role": role, "state": state, "last": None, "loss_percent": 0.0, "avg_rtt_ms": 1.5, "samples": 9}
        out = {"192.0.2.1": row("gateway", self.gateway)}
        if self.internet:
            out["1.1.1.1"] = row("target", self.internet)
        return out

    def add(self, n: int, *, status="online", age=20 * DAY, category="Laptop", **kw) -> int:
        now = time.time()
        row = {"mac": f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}", "ip": f"192.0.2.{n}" if n < 255 else f"198.51.100.{n - 254}", "hostname": f"uji-{n}",
               "status": status, "first_seen": now - age, "last_seen": now, "updated_at": now, "interface": "enp2s0",
               "online_since": now - 3600 if status == "online" else None,
               "category_id": self.app.state.device_manager.category_id(category), **kw}
        return self.db.execute(f"INSERT INTO devices({','.join(row)}) VALUES ({','.join('?' * len(row))})", tuple(row.values()))

    async def event(self, topic: str, **payload) -> None:
        await self.app.state.engine.events.publish(topic, payload)

    async def stop(self) -> None:
        self.server.should_exit = True
        try:
            await asyncio.wait_for(self.task, 15)
        except asyncio.TimeoutError:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)


class Browser:
    def __init__(self, port: int) -> None:
        self.port, self.logs, self._n, self._pend = port, [], 0, {}
        base = Path.home() / "snap/firefox/common"            # a snap Firefox can only use a profile below this directory
        self.profile = Path(tempfile.mkdtemp(prefix="nexus-ui-", dir=base if base.is_dir() else None))

    async def start(self) -> None:
        import websockets
        self.proc = subprocess.Popen(["firefox", "--headless", "--no-remote", "--profile", str(self.profile), "--remote-debugging-port",
                                      str(self.port), "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     env={**os.environ, "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"})
        for _ in range(120):
            try:
                self.ws = await websockets.connect(f"ws://127.0.0.1:{self.port}/session", max_size=None)
                break
            except OSError:
                await asyncio.sleep(0.25)
        self._rd = asyncio.create_task(self._read())
        await self.cmd("session.new", capabilities={})
        await self.cmd("session.subscribe", events=["log.entryAdded"])
        self.ctx = (await self.cmd("browsingContext.create", type="tab"))["context"]

    async def _read(self) -> None:
        async for raw in self.ws:
            m = json.loads(raw)
            if m.get("type") == "event":
                if m["params"].get("level") == "error":
                    self.logs.append(str(m["params"].get("text"))[:300])
            elif m.get("id") in self._pend:
                self._pend.pop(m["id"]).set_result(m)

    async def cmd(self, method: str, **params):
        self._n += 1
        fut = self._pend[self._n] = asyncio.get_running_loop().create_future()
        await self.ws.send(json.dumps({"id": self._n, "method": method, "params": params}))
        r = await asyncio.wait_for(fut, 30)
        if r["type"] == "error":
            raise RuntimeError(f"{method}: {r['error']}: {r['message']}")
        return r["result"]

    async def js(self, body: str):
        """Run an async function body in the page; returns its JSON value."""
        r = await self.cmd("script.evaluate", expression=f"(async()=>JSON.stringify((await(async()=>{{{body}}})())??null))()",
                           target={"context": self.ctx}, awaitPromise=True)
        if r["type"] != "success":
            raise RuntimeError(r["exceptionDetails"]["text"])
        return json.loads(r["result"]["value"])

    async def until(self, expr: str, timeout: float = 8.0):
        end = time.monotonic() + timeout
        while True:
            v = await self.js(f"return {expr}")
            if v or time.monotonic() > end:
                return v
            await asyncio.sleep(0.05)

    async def viewport(self, w: int, h: int, dpr: float = 1) -> None:
        await self.cmd("browsingContext.setViewport", context=self.ctx, viewport={"width": w, "height": h}, devicePixelRatio=dpr)

    async def open(self, url: str) -> None:
        await self.cmd("browsingContext.navigate", context=self.ctx, url=url, wait="complete")

    async def login(self, port: int) -> None:
        self.base = f"http://127.0.0.1:{port}/"
        await self.open(self.base)
        assert await self.js("return (await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},"
                             f"body:JSON.stringify({{username:'uitest',password:'{PASSWORD}'}})}})).status") == 200

    async def shot(self, path: Path) -> None:
        r = await self.cmd("browsingContext.captureScreenshot", context=self.ctx)
        path.write_bytes(base64.b64decode(r["data"]))

    async def pointer(self, actions: list, kind: str = "mouse", more: list | None = None) -> None:
        """actions: ("move", x, y[, ms]) | ("down",) | ("up",) | ("pause", ms)."""
        def conv(acts):
            out = []
            for a in acts:
                if a[0] == "move":
                    out.append({"type": "pointerMove", "x": round(a[1]), "y": round(a[2]), "duration": a[3] if len(a) > 3 else 0})
                elif a[0] == "pause":
                    out.append({"type": "pause", "duration": a[1]})
                else:
                    out.append({"type": "pointerDown" if a[0] == "down" else "pointerUp", "button": 0})
            return out
        src = [{"type": "pointer", "id": f"{kind}1", "parameters": {"pointerType": kind}, "actions": conv(actions)}]
        if more:
            src.append({"type": "pointer", "id": f"{kind}2", "parameters": {"pointerType": kind}, "actions": conv(more)})
        await self.cmd("input.performActions", context=self.ctx, actions=src)

    async def key(self, value: str) -> None:
        await self.cmd("input.performActions", context=self.ctx, actions=[{"type": "key", "id": "k", "actions": [
            {"type": "keyDown", "value": value}, {"type": "keyUp", "value": value}]}])

    async def stop(self) -> None:
        try:
            await self.cmd("browser.close")
        except Exception:
            pass
        try:
            await asyncio.to_thread(self.proc.wait, 15)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
        shutil.rmtree(self.profile, ignore_errors=True)
