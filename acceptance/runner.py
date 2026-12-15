"""Acceptance test runner (NEXUS-NETWORK.md section 23, sections A-D).

Every result comes from an action executed now against the real host and the real network:

* An isolated NEXUS instance is started from this source tree (own temporary data directory, own port on
  127.0.0.1, no proxy listeners) and exercised through its HTTP API and WebSocket exactly like the dashboard
  does: real LAN discovery, real Wi-Fi/traffic/ping readings, real RTSP/ONVIF probes, real remote-access
  adapters, real logins. Its throw-away accounts use random passwords that are never written anywhere.
* The installed service (nexus.service) is probed from outside without credentials: health, its listeners,
  that protected endpoints refuse anonymous callers, and its systemd restart/watchdog configuration.

Scenarios that need a person and a second device (Android on 4G, pulling the server's internet cable, ...)
can not be automated from the server. They are reported as WARNING "manual test required" unless the operator
records the outcome of the manual test in a results file (--manual), which the report labels as manual.

Nothing on the production instance is changed. Results can be stored in a NEXUS database (connection_tests)
with --record.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
PASS, FAIL, WARNING, NOT_CONFIGURED = "PASS", "FAIL", "WARNING", "NOT CONFIGURED"
STATUSES = (PASS, FAIL, WARNING, NOT_CONFIGURED)
SECTIONS = {"A": "Local Monitoring", "B": "Multi Remote Access", "C": "Remote Monitoring", "D": "Security Testing"}
METHOD_TITLES = {"tailscale": "Tailscale Connection", "zerotier": "ZeroTier Connection",
                 "wireguard": "WireGuard Connection", "cloudflare": "Cloudflare Tunnel", "https": "Direct HTTPS"}


@dataclass
class Result:
    id: str
    section: str
    name: str
    status: str
    description: str = ""
    expected: str = ""
    actual: str = ""
    error: str = ""
    evidence: str = ""
    recommendation: str = ""
    duration_ms: float | None = None
    manual: bool = False
    ts: float = field(default_factory=time.time)


class Check:
    """Collects results; an exception inside a check becomes FAIL with the error, never a silent skip."""

    def __init__(self) -> None:
        self.results: list[Result] = []

    def add(self, r: Result) -> Result:
        if r.status not in STATUSES:
            raise ValueError(r.status)
        r.evidence = _clip(r.evidence, 4000)
        r.actual = _clip(r.actual, 1000)
        r.error = _clip(r.error, 1000)
        self.results.append(r)
        mark = {"PASS": "PASS ", "FAIL": "FAIL ", "WARNING": "WARN ", "NOT CONFIGURED": "N/C  "}[r.status]
        print(f"{mark} {r.id:4} {r.name} — {r.actual}", flush=True)
        return r

    async def run(self, rid: str, name: str, fn: Callable[[], Any], description: str = "",
                  expected: str = "") -> Result:
        t0 = time.monotonic()
        try:
            out = await fn()
        except Exception as exc:  # the check itself crashed: a real failure of the tested function
            out = dict(status=FAIL, actual="check raised an exception", error=f"{type(exc).__name__}: {exc}")
        dur = round((time.monotonic() - t0) * 1000, 1)
        out.setdefault("description", description)
        out.setdefault("expected", expected)
        return self.add(Result(id=rid, section=rid[0], name=name, duration_ms=dur, **out))


def _clip(s: Any, n: int) -> str:
    s = s if isinstance(s, str) else json.dumps(s, default=str, ensure_ascii=False)
    return s if len(s) <= n else s[: n - 15] + " …(truncated)"


def _ev(**kw: Any) -> str:
    return json.dumps(kw, default=str, ensure_ascii=False)


# ====================================================================== isolated instance
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Instance:
    """A NEXUS process from this source tree with its own data; stopped and removed afterwards."""

    def __init__(self, base_config: Path, keep: bool = False) -> None:
        self.base_config, self.keep = base_config, keep
        self.dir = Path(tempfile.mkdtemp(prefix="nexus-acceptance-"))
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None
        self.passwords: dict[str, str] = {}

    def env(self) -> dict[str, str]:
        return {**os.environ, "NEXUS_CONFIG": str(self.dir / "nexus.yaml"), "NEXUS_DATA_DIR": str(self.dir / "data"),
                "NEXUS_LOG_DIR": str(self.dir / "logs"), "NEXUS_PORT": str(self.port), "NEXUS_HOST": "127.0.0.1",
                "PYTHONUNBUFFERED": "1"}

    def prepare(self) -> None:
        cfg = yaml.safe_load(self.base_config.read_text()) or {}
        cfg.update(host="127.0.0.1", port=self.port, data_dir=str(self.dir / "data"), log_dir=str(self.dir / "logs"))
        # no proxy listeners: the production service owns 127.77.0.x; remote checks are triggered explicitly
        cfg["proxy"] = {"unix_socket": "off", "tcp_listen": "off", "cloudflare_listen": "off", "vpn_listen": []}
        cfg.setdefault("remote", {})["check_interval"] = 0
        (self.dir / "nexus.yaml").write_text(yaml.safe_dump(cfg))
        os.chmod(self.dir, 0o700)

    def manage(self, module: str, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", module, *args], cwd=ROOT, env=self.env(), input=stdin,
                              capture_output=True, text=True, timeout=120)

    def create_admin(self, username: str) -> str:
        pw = secrets.token_urlsafe(18)
        r = self.manage("security.manage", "create-admin", "--username", username, "--password-stdin", stdin=pw + "\n")
        if r.returncode != 0:
            raise RuntimeError(f"create-admin failed: {r.stderr.strip()}")
        self.passwords[username] = pw
        return pw

    def start(self, timeout: float = 90) -> float:
        t0 = time.monotonic()
        log = open(self.dir / "stdout.log", "ab")
        self.proc = subprocess.Popen([sys.executable, "app.py"], cwd=ROOT, env=self.env(), stdout=log,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        while time.monotonic() - t0 < timeout:
            if self.proc.poll() is not None:
                raise RuntimeError(f"instance exited with code {self.proc.returncode}: {self.tail(15)}")
            try:
                r = httpx.get(self.url + "/api/health", timeout=2)
                if r.status_code == 200 and r.headers.get("x-nexus-instance"):
                    return time.monotonic() - t0
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"instance not healthy after {timeout}s: {self.tail(15)}")

    def stop(self, timeout: float = 30) -> float | None:
        if not self.proc or self.proc.poll() is not None:
            return None
        t0 = time.monotonic()
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait(10)
            return None
        return time.monotonic() - t0

    def tail(self, n: int = 40) -> str:
        p = self.dir / "stdout.log"
        return "\n".join(p.read_text(errors="replace").splitlines()[-n:]) if p.exists() else ""

    def log_lines(self, pattern: str) -> list[str]:
        p = self.dir / "logs" / "nexus.log"
        if not p.exists():
            return []
        rx = re.compile(pattern)
        return [l for l in p.read_text(errors="replace").splitlines() if rx.search(l)]

    def cleanup(self) -> None:
        self.stop()
        if not self.keep:
            shutil.rmtree(self.dir, ignore_errors=True)


class Api:
    def __init__(self, base: str) -> None:
        self.base = base
        self.c = httpx.AsyncClient(base_url=base, timeout=httpx.Timeout(180, connect=5))
        self.csrf = ""

    async def login(self, username: str, password: str) -> httpx.Response:
        r = await self.c.post("/api/auth/login", json={"username": username, "password": password})
        if r.status_code == 200:
            self.csrf = r.json()["csrf_token"]
        return r

    def _h(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf} if self.csrf else {}

    async def get(self, path: str, **kw) -> httpx.Response:
        return await self.c.get(path, **kw)

    async def post(self, path: str, body: Any = None, **kw) -> httpx.Response:
        return await self.c.post(path, json=body, headers={**self._h(), **kw.pop("headers", {})}, **kw)

    async def put(self, path: str, body: Any = None) -> httpx.Response:
        return await self.c.put(path, json=body, headers=self._h())

    async def patch(self, path: str, body: Any = None) -> httpx.Response:
        return await self.c.patch(path, json=body, headers=self._h())

    async def ok(self, method: str, path: str, body: Any = None) -> Any:
        r = await getattr(self, method)(path, body) if method != "get" else await self.get(path)
        if r.status_code >= 400:
            raise RuntimeError(f"{method.upper()} {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    async def close(self) -> None:
        await self.c.aclose()


def _systemctl_show(unit: str, *props: str) -> dict[str, str]:
    if not shutil.which("systemctl"):
        return {}
    r = subprocess.run(["systemctl", "show", unit, *[f"-p{p}" for p in props]], capture_output=True, text=True)
    return dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)


async def _ws_attempt(url: str, cookie: str | None, origin: str | None) -> tuple[bool, str]:
    import websockets
    headers = {}
    if cookie:
        headers["Cookie"] = f"nexus_session={cookie}"
    try:
        async with websockets.connect(url, additional_headers=headers, origin=origin, open_timeout=10) as ws:
            msg = json.loads(await asyncio.wait_for(ws.recv(), 10))
            return True, f"connected; first message type={msg.get('type')}"
    except websockets.exceptions.ConnectionClosed as exc:
        return False, f"closed by server: code={exc.rcvd.code if exc.rcvd else None}"
    except websockets.exceptions.InvalidStatus as exc:
        return False, f"handshake refused: HTTP {exc.response.status_code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


# ====================================================================== the suite
class Suite:
    def __init__(self, inst: Instance, prod_urls: dict[str, str], manual: dict[str, dict[str, str]],
                 sections: set[str]) -> None:
        self.inst, self.prod, self.manual, self.sections = inst, prod_urls, manual, sections
        self.chk = Check()
        self.api = Api(inst.url)
        self.ctx: dict[str, Any] = {}
        self.ts_socket: Path | None = None
        self.camera_credentials: tuple[str, str] | None = None

    # ---------------------------------------------------------------- helpers
    def manual_or(self, rid: str, name: str, description: str, expected: str, procedure: str,
                  evidence: str = "") -> Result:
        m = self.manual.get(rid)
        if m:
            return self.chk.add(Result(id=rid, section=rid[0], name=name, status=m["status"], description=description,
                                       expected=expected, actual=m.get("actual", ""), error=m.get("error", ""),
                                       evidence=f"manual test by operator {m.get('tested_at', '')}: "
                                                f"{m.get('evidence', '')}".strip(),
                                       recommendation=m.get("recommendation", ""), manual=True))
        return self.chk.add(Result(id=rid, section=rid[0], name=name, status=WARNING, description=description,
                                   expected=expected, actual="manual test required — not executed by the runner",
                                   evidence=evidence, recommendation=procedure))

    # ---------------------------------------------------------------- setup
    async def setup(self) -> None:
        self.inst.prepare()
        self.inst.create_admin("acc_admin")
        self.ctx["startup_s"] = round(self.inst.start(), 2)
        r = await self.api.login("acc_admin", self.inst.passwords["acc_admin"])
        if r.status_code != 200:
            raise RuntimeError(f"admin login failed: HTTP {r.status_code} {r.text[:200]}")
        # one viewer account for the authorization tests
        self.inst.passwords["acc_viewer"] = secrets.token_urlsafe(18)
        await self.api.ok("post", "/api/users", {"username": "acc_viewer", "password": self.inst.passwords["acc_viewer"],
                                                 "role": "viewer", "must_change_password": False})
        # the installed service's own tailscaled (userspace, nexus-tailscaled.service), if this user may use it
        sock = self.ts_socket
        if sock and os.access(sock, os.R_OK | os.W_OK):
            await self.api.ok("patch", "/api/remote/tailscale", {"enabled": True, "config": {"socket": str(sock)}})
            self.ctx["ts_socket"] = str(sock)

    # ================================================================ A. Local monitoring
    async def section_a(self) -> None:
        c, api = self.chk, self.api

        async def discovery():
            scan = await api.ok("post", "/api/network/scan")
            summ = await api.ok("get", "/api/devices/summary")
            devs = await api.ok("get", "/api/devices?limit=500")
            devs = devs.get("items", devs) if isinstance(devs, dict) else devs
            self.ctx["devices"] = devs
            gw = [d for d in devs if str(d.get("category", "")).lower() == "router"]
            ok = (scan.get("alive") or 0) > 1 and not scan.get("errors")
            return dict(status=PASS if ok else (WARNING if (scan.get("alive") or 0) > 1 else FAIL),
                        actual=f"{scan.get('alive')} devices alive of {scan.get('observed')} observed in "
                               f"{scan.get('duration_s')} s; {len(devs)} stored; gateway found: {bool(gw)}",
                        error="; ".join(map(str, scan.get("errors") or [])),
                        evidence=_ev(scan={k: scan.get(k) for k in ("observed", "alive", "new", "duration_s", "methods",
                                                                    "errors")}, summary=summ,
                                     sample=[{k: d.get(k) for k in ("ip", "mac", "vendor", "category", "status")}
                                             for d in devs[:8]]))
        await c.run("A1", "Network Discovery", discovery, "ARP/ND/ICMP/TCP sweep of the server's LAN segments",
                    "more than one live device found with IP + MAC, scan finishes without errors")

        async def classification():
            devs = self.ctx.get("devices") or []
            cats: dict[str, int] = {}
            for d in devs:
                cats[d.get("category") or "unknown"] = cats.get(d.get("category") or "unknown", 0) + 1
            vendor = sum(1 for d in devs if d.get("vendor"))
            known = sum(n for k, n in cats.items() if k not in ("unknown", "other", None))
            if not devs:
                return dict(status=FAIL, actual="no devices to classify (discovery found none)")
            return dict(status=PASS if known else WARNING,
                        actual=f"{known}/{len(devs)} classified into a category; {vendor} with vendor from OUI",
                        evidence=_ev(categories=cats),
                        recommendation="" if known == len(devs) else
                        "unclassified devices can be set manually on the Devices page (classification is "
                        "evidence-based: OUI, open ports, hostname — unknown stays unknown)")
        await c.run("A2", "Device Classification", classification, "category from OUI vendor, open ports, hostname",
                    "devices receive a category based on real evidence")

        async def wifi():
            st = await api.ok("get", "/api/wifi/status")
            if st.get("status") != "AVAILABLE":
                return dict(status=NOT_CONFIGURED, actual=f"Wi-Fi {st.get('status')}: {st.get('reason')}",
                            evidence=_ev(status=st))
            for _ in range(20):                       # first sample is taken right after start
                ifaces = [i for i in st["interfaces"] if i.get("status") != "pending"]
                if ifaces:
                    break
                await asyncio.sleep(3)
                st = await api.ok("get", "/api/wifi/status")
            if not ifaces:
                return dict(status=FAIL, actual="wireless adapter present but no sample after 60 s", evidence=_ev(status=st))
            i = ifaces[0]
            connected = i.get("connected") or i.get("ssid")
            nets = await api.ok("get", "/api/wifi/networks")
            n = len(nets.get("networks") or [])
            return dict(status=PASS if connected else WARNING,
                        actual=f"{i.get('interface')}: ssid={i.get('ssid')!r} signal={i.get('signal_dbm')} dBm "
                               f"quality={i.get('quality')} rx_bitrate={i.get('rx_bitrate')}; {n} nearby networks",
                        evidence=_ev(interface=i, nearby=n),
                        recommendation="" if connected else "the adapter is not associated to an access point")
        await c.run("A3", "Wi-Fi Monitoring", wifi, "live reading of the server's wireless adapter (iw/proc/nmcli)",
                    "SSID, signal and link data of the real adapter, or NOT AVAILABLE without adapter")

        async def traffic():
            a = await api.ok("get", "/api/traffic/current")
            await asyncio.sleep(12)
            b = await api.ok("get", "/api/traffic/current")
            dev = await api.ok("get", "/api/traffic/devices")
            ifs = b.get("interfaces") or {}
            moving = {k: v for k, v in ifs.items() if isinstance(v, dict) and
                      ((v.get("rx_bps") or 0) > 0 or (v.get("tx_bps") or 0) > 0)}
            status = PASS if moving else WARNING
            return dict(status=status,
                        actual=f"{len(ifs)} interfaces sampled; {len(moving)} with traffic: " +
                               ", ".join(f"{k} rx {v.get('rx_bps')} bps / tx {v.get('tx_bps')} bps"
                                         for k, v in list(moving.items())[:3]) +
                               f"; per-device traffic available: {dev.get('available')}",
                        evidence=_ev(first=a, second=b, per_device=dev),
                        recommendation="" if dev.get("available") else
                        f"per-device traffic: {dev.get('reason')}")
        await c.run("A4", "Traffic Monitoring", traffic, "interface counters (/proc/net/dev) sampled over time",
                    "real rx/tx rates of the server interfaces; per-device traffic only with a real source")

        async def ping():
            st = {}
            for _ in range(10):
                st = await api.ok("get", "/api/network/ping")
                if any(v.get("samples") for v in st.values()):
                    break
                await asyncio.sleep(3)
            if not st:
                return dict(status=FAIL, actual="no ping targets (gateway not detected)")
            up = {ip: v for ip, v in st.items() if v.get("state") == "up"}
            return dict(status=PASS if up else FAIL,
                        actual="; ".join(f"{ip}: {v.get('state')} avg {v.get('avg_rtt_ms')} ms loss "
                                         f"{v.get('loss_percent')}%" for ip, v in st.items()),
                        evidence=_ev(ping=st))
        await c.run("A5", "Ping Monitoring", ping, "ICMP (unprivileged socket) to the gateway and configured targets",
                    "gateway reachable with measured RTT and loss")

        await self._cameras()
        c.add(Result(id="A9", section="A", name="Firewall Management", status=NOT_CONFIGURED,
                     description="device blocking via nftables (spec section 7)",
                     expected="block/unblock with approval, rollback, never blocking the server itself or SSH",
                     actual="firewall management module is not built: it is not part of the 15 build stages and "
                            "changing nftables requires an administrator decision",
                     evidence=_ev(module=str(ROOT / "firewall"), files=sorted(p.name for p in (ROOT / "firewall").iterdir()
                                                                             if p.suffix == ".py")),
                     recommendation="decide whether NEXUS may manage nftables; until then use the router's own "
                                    "client blocking"))

    async def _cameras(self) -> None:
        c, api = self.chk, self.api
        state: dict[str, Any] = {}

        async def connectivity():
            disc = await api.ok("post", "/api/cameras/discover?timeout=6")
            devs = self.ctx.get("devices") or []
            rtsp_hosts = [d for d in devs if 554 in (d.get("open_ports") or []) or d.get("category") == "camera"]
            imp = await api.ok("post", "/api/cameras/import", {"ips": None})
            if self.camera_credentials:        # stored encrypted in the throw-away instance, never in the report
                u, pw = self.camera_credentials
                cred = await api.ok("post", "/api/cameras/credentials", {"username": u, "password": pw, "onvif": True})
                state["cred"] = {k: cred[k] for k in ("updated", "auth_ok", "auth_failed")}
            cams = await api.ok("get", "/api/cameras")
            state["cams"] = cams
            if not cams:
                return dict(status=NOT_CONFIGURED,
                            actual=f"no camera found (ONVIF discovery: {disc.get('found')}, RTSP hosts: {len(rtsp_hosts)})",
                            evidence=_ev(discover=disc), recommendation="add cameras manually on the CCTV page")
            checks = []
            for cam in cams:
                checks.append(await api.ok("post", f"/api/cameras/{cam['id']}/check"))
            state["checks"] = checks
            self.ctx["camera_checks"] = checks
            reach = [x for x in checks if x["status"] in ("online", "degraded") or (x.get("rtsp") or {}).get("reachable")]
            return dict(status=PASS if len(reach) == len(checks) else (WARNING if reach else FAIL),
                        actual=f"{len(cams)} cameras ({imp.get('created')} imported now; ONVIF discovery found "
                               f"{disc.get('found')}); reachable {len(reach)}/{len(checks)}",
                        evidence=_ev(cameras=[{k: x.get(k) for k in ("ip", "status", "response_ms", "error")}
                                              for x in checks]))
        await c.run("A6", "CCTV Connectivity", connectivity, "discover (ONVIF WS-Discovery + scan) and probe cameras",
                    "each camera reachable over the network")

        async def rtsp():
            checks = state.get("checks")
            if not checks:
                return dict(status=NOT_CONFIGURED, actual="no camera to test")
            rows = [(x["ip"], x.get("rtsp") or {}) for x in checks]
            opt = [ip for ip, r in rows if r.get("options_ok")]
            auth = [ip for ip, r in rows if r.get("auth_ok")]
            need = [ip for ip, r in rows if r.get("auth_required") and not r.get("auth_ok")]
            ev = _ev(rtsp=[{"ip": ip, **{k: r.get(k) for k in ("reachable", "options_ok", "describe_status",
                                                               "auth_required", "auth_ok", "server", "video_codec",
                                                               "error")}} for ip, r in rows])
            if not opt:
                return dict(status=FAIL, actual="no camera answered RTSP OPTIONS", evidence=ev)
            if auth:
                live = await self._live_sample([x for x in checks if (x.get("rtsp") or {}).get("auth_ok")][0])
                rejected = [ip for ip, r in rows if r.get("auth_ok") is False]
                silent = [ip for ip, r in rows if r.get("reachable") and not r.get("options_ok")]
                ok_all = len(auth) == len(opt) and not rejected and live["ok"]
                return dict(status=PASS if ok_all else WARNING,
                            actual=f"authenticated RTSP DESCRIBE on {len(auth)}/{len(rows)} cameras; credentials "
                                   f"rejected on {len(rejected)}; RTSP server not answering on {silent}; "
                                   f"live view: {live['summary']}",
                            evidence=_ev(rtsp=json.loads(ev)["rtsp"], live=live, credentials=state.get("cred")),
                            recommendation="" if ok_all else "cameras whose RTSP port accepts TCP but never answers "
                                                             "usually need a reboot (camera-side hang)")
            return dict(status=WARNING, evidence=ev,
                        actual=f"RTSP server answers on {len(opt)}/{len(rows)} cameras; stream access needs "
                               f"credentials on {len(need)} (none stored)",
                        recommendation="store the camera user/password on the CCTV page (encrypted) to test stream "
                                       "access and live view")
        await c.run("A7", "RTSP", rtsp, "RTSP OPTIONS + DESCRIBE (with stored credentials, if any)",
                    "RTSP service answers; authenticated DESCRIBE succeeds when credentials are stored")

        async def onvif():
            checks = state.get("checks")
            if not checks:
                return dict(status=NOT_CONFIGURED, actual="no camera to test")
            with_x = [x for x in await api.ok("get", "/api/cameras") if x.get("onvif_xaddr")]
            if not with_x:
                return dict(status=NOT_CONFIGURED, actual="no camera announced an ONVIF service (WS-Discovery)",
                            recommendation="enable ONVIF on the cameras if their web UI offers it")
            ok, nocred, ev = 0, 0, []
            for cam in with_x:
                r = await api.post(f"/api/cameras/{cam['id']}/onvif")
                body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                good = r.status_code == 200 and bool(body.get("camera") or body.get("profiles"))
                ok += good
                nocred += r.status_code == 400 and "credentials" in str(body.get("detail", ""))
                ev.append({"ip": cam["ip"], "xaddr": cam["onvif_xaddr"], "http": r.status_code, "result": _clip(body, 200)})
            n = len(with_x)
            if ok == n:
                status, actual = PASS, f"ONVIF GetDeviceInformation answered on {ok}/{n} cameras"
            elif ok + nocred == n:
                status = WARNING
                actual = (f"{n} cameras answered ONVIF WS-Discovery with a service address; authenticated queries "
                          f"answered on {ok}, not possible on {nocred} (no credentials stored)")
            else:
                status = FAIL if not ok else WARNING
                actual = f"ONVIF answered on {ok}/{n} cameras; {n - ok - nocred} failed with credentials stored"
            return dict(status=status, evidence=_ev(onvif=ev), actual=actual,
                        recommendation="" if ok == n else "store the camera credentials on the CCTV page (ONVIF "
                                                          "device queries require authentication on these cameras)")
        await c.run("A8", "ONVIF", onvif, "ONVIF GetDeviceInformation/GetProfiles on discovered cameras",
                    "ONVIF service answers")

    # ================================================================ B. Multi remote access
    async def _live_sample(self, cam: dict[str, Any]) -> dict[str, Any]:
        snap = await self.api.get(f"/api/cameras/{cam['id']}/snapshot")
        frames, size, t0 = 0, 0, time.monotonic()
        try:
            async with self.api.c.stream("GET", f"/api/cameras/{cam['id']}/live?quality=sub") as r:
                code = r.status_code
                async for chunk in r.aiter_bytes():
                    frames += chunk.count(b"\xff\xd8"); size += len(chunk)
                    if time.monotonic() - t0 > 6:
                        break
        except httpx.HTTPError as exc:
            code = f"{type(exc).__name__}"
        ok = snap.status_code == 200 and snap.content[:2] == b"\xff\xd8" and frames >= 5
        return {"ok": ok, "camera": cam["ip"], "snapshot_http": snap.status_code, "snapshot_bytes": len(snap.content),
                "live_http": code, "live_frames_6s": frames, "live_bytes": size,
                "summary": f"{cam['ip']} snapshot {snap.status_code} ({len(snap.content)} B), live {frames} frames/6 s"}

    async def section_b(self) -> None:
        c, api = self.chk, self.api
        conns = await api.ok("get", "/api/remote")
        conns = conns.get("connections", conns) if isinstance(conns, dict) else conns
        self.ctx["remote"] = {}
        for i, method in enumerate(("tailscale", "zerotier", "wireguard", "cloudflare", "https"), start=1):
            async def one(method=method):
                st = await api.ok("post", f"/api/remote/{method}/check")
                live = st.get("live", st)
                self.ctx["remote"][method] = live
                state = live.get("state")
                tests = live.get("tests") or []
                fails = [t for t in tests if t.get("status") == FAIL]
                status = {"CONNECTED": PASS, "DEGRADED": WARNING, "NOT CONFIGURED": NOT_CONFIGURED}.get(state, FAIL)
                return dict(status=status,
                            actual=f"{state}" + (f": {live.get('error')}" if live.get("error") else "") +
                                   f"; {sum(t.get('status') == PASS for t in tests)}/{len(tests)} sub-tests PASS",
                            error="; ".join(f"{t['name']}: {t.get('error') or t.get('actual')}" for t in fails)[:900],
                            evidence=_ev(addresses=live.get("addresses"), latency_ms=live.get("latency_ms"),
                                         tests=[{k: t.get(k) for k in ("name", "status", "actual")} for t in tests]),
                            recommendation="; ".join(t.get("recommendation") for t in tests
                                                     if t.get("recommendation") and t.get("status") != PASS)[:900])
            fn = (lambda one=one: self._tailscale(one)) if method == "tailscale" else one
            await c.run(f"B{i}", METHOD_TITLES[method], fn, f"live check of the {method} adapter (real CLI/API/HTTP)",
                        "CONNECTED, proven by an actual communication test")

        async def selection():
            rows = await api.ok("get", "/api/remote")
            rows = rows.get("connections", rows) if isinstance(rows, dict) else rows
            act = await api.ok("get", "/api/remote/active")
            usable = sorted((r for r in rows if r["enabled"] and r["status"] in ("CONNECTED", "DEGRADED")),
                            key=lambda r: (r["status"] != "CONNECTED", r["priority"]))
            exp = usable[0]["method"] if usable else None
            ok = act.get("method") == exp
            if not any(r["enabled"] for r in rows):
                return dict(status=NOT_CONFIGURED, actual="no remote access method is enabled in this run",
                            evidence=_ev(active=act))
            return dict(status=PASS if ok else FAIL,
                        actual=f"active={act.get('method')} expected={exp}; urls={act.get('urls')}",
                        evidence=_ev(methods=[{k: r[k] for k in ("method", "enabled", "priority", "status")} for r in rows],
                                     active=act))
        await c.run("B6", "Connection Selection", selection, "highest-priority enabled method that is CONNECTED "
                    "(then DEGRADED) is selected", "selected method equals the expected one")

        async def recovery():
            before = await api.ok("get", "/api/recovery")
            r = await api.post("/api/recovery/modules/ping_monitor/restart")
            await asyncio.sleep(2)
            after = await api.ok("get", "/api/recovery")
            mods = after.get("modules") or {}
            pm = mods.get("ping_monitor") if isinstance(mods, dict) else None
            unit = _systemctl_show("nexus.service", "Restart", "WatchdogUSec", "NRestarts", "ActiveState",
                                   "UnitFileState", "StartLimitBurst")
            ok = r.status_code == 200 and (pm is None or pm.get("state", pm.get("status")) in ("running", "ok"))
            unit_ok = unit.get("Restart") == "on-failure" and unit.get("WatchdogUSec") not in (None, "0", "infinity")
            status = PASS if ok and unit_ok else (WARNING if ok else FAIL)
            return dict(status=status,
                        actual=f"module restart via recovery: HTTP {r.status_code}, ping_monitor "
                               f"{(pm or {}).get('state', (pm or {}).get('status', '?'))}; nexus.service Restart="
                               f"{unit.get('Restart')} WatchdogUSec={unit.get('WatchdogUSec')} "
                               f"NRestarts={unit.get('NRestarts')}",
                        evidence=_ev(recovery_before=before.get("watchdog") or before, restart=r.text[:300],
                                     systemd=unit),
                        recommendation="" if unit_ok else "install the service: sudo scripts/install.sh")
        await c.run("B7", "Auto Recovery", recovery, "module restart by the recovery manager + systemd restart/watchdog "
                    "policy of the installed service", "module comes back; service restarts on crash/hang")

    async def _tailscale(self, one: Callable[[], Any]) -> dict[str, Any]:
        if not self.ctx.get("ts_socket"):
            return dict(status=WARNING, actual="the NEXUS tailscaled socket is not accessible to the runner user "
                                               "(owned by the service account); only the system tailscaled is visible",
                        recommendation="run the acceptance test as the service user: sudo -u nexus .venv/bin/python "
                                       "-m acceptance.runner")
        out = await one()
        live = self.ctx["remote"]["tailscale"]
        tests = live.get("tests") or []
        # the isolated instance has no proxy listener of its own; the path that matters is tailscale serve ->
        # the installed service, verified here directly
        serve = await asyncio.to_thread(subprocess.run, ["tailscale", f"--socket={self.ctx['ts_socket']}", "serve",
                                                         "status", "--json"], capture_output=True, text=True, timeout=15)
        targets = sorted(set(re.findall(r'"Proxy":\s*"(http://[^"]+)"', serve.stdout)))
        answers = {}
        for t in targets:
            try:
                r = await asyncio.to_thread(httpx.get, t.rstrip("/") + "/api/health", timeout=5)
                answers[t] = bool(r.status_code == 200 and r.headers.get("x-nexus-instance"))
            except httpx.HTTPError as exc:
                answers[t] = False
        # sub-tests about the instance's own proxy listener / its own traffic only describe the isolated test
        # instance (which has no listener); the real path (serve -> installed service) is checked right here
        isolation = {"nexus_api", "serve_config", "nexus_proxy", "remote_request_seen"}
        others = [t for t in tests if t.get("name") not in isolation]
        serve_ok = bool(answers) and all(answers.values())
        hosts = sorted(set(re.findall(r'"([a-z0-9-]+\.[a-z0-9-]+\.ts\.net)(?::\d+)?"', serve.stdout)))
        fails = [t for t in others if t.get("status") == FAIL]
        warns = [t for t in others if t.get("status") == WARNING]
        status = FAIL if fails or not serve_ok or live.get("state") in ("DISCONNECTED", "ERROR", "NOT CONFIGURED") \
            else (WARNING if warns else PASS)
        out.update(status=status,
                   actual=f"{live.get('state')} ({sum(t.get('status') == PASS for t in others)}/{len(others)} tailnet "
                          f"sub-tests PASS{', warnings: ' + ', '.join(t['name'] for t in warns) if warns else ''}); "
                          f"tailscale serve {hosts} -> {targets}: NEXUS answers {serve_ok}",
                   error="; ".join(f"{t['name']}: {t.get('actual')}" for t in fails) or
                         ("" if serve_ok else f"serve targets not answering as NEXUS: {answers}"),
                   evidence=_ev(sub_tests=[{k: t.get(k) for k in ("name", "status", "actual")} for t in others],
                                serve_targets=answers, serve_hosts=hosts, latency_ms=live.get("latency_ms")),
                   recommendation="; ".join(t.get("recommendation") for t in warns + fails if t.get("recommendation")))
        return out

    # ================================================================ C. Remote monitoring
    async def section_c(self) -> None:
        c = self.chk
        ts = self.ctx.get("remote", {}).get("tailscale") or {}
        ts_d = ts.get("details") or {}
        peers = ts_d.get("peers") or []
        android = [p for p in peers if "android" in (p.get("os") or "").lower()]
        peer_ev = _ev(tailscale_state=ts.get("state"), android_peers=[{k: p.get(k) for k in ("name", "online",
                      "last_seen", "relay", "addresses")} for p in android])
        proc = ("from the Android phone (Tailscale app logged in to the same tailnet) open the HTTPS address from "
                "the Remote page, log in, open Devices and CCTV; record the result with --manual")
        self.manual_or("C1", "Ubuntu dan Android pada Wi-Fi yang sama", "Android on the same Wi-Fi reaches NEXUS",
                       "dashboard, API and live updates work", proc, peer_ev)
        self.manual_or("C2", "Ubuntu LAN, Android 4G/5G", "Android on mobile data (Wi-Fi off) reaches NEXUS through "
                       "the tailnet", "dashboard works via DERP relay or direct path", proc, peer_ev)
        self.manual_or("C3", "Ubuntu kantor, Android Wi-Fi rumah", "Android on a different Wi-Fi network",
                       "dashboard works across networks", proc, peer_ev)
        self.manual_or("C4", "Android berpindah jaringan", "Android switches Wi-Fi <-> mobile data while the dashboard "
                       "is open", "WebSocket reconnects, dashboard resumes without a new login", proc)
        self.manual_or("C5", "Tailscale dimatikan", "sudo systemctl stop nexus-tailscaled for > 2 check intervals",
                       "remote status DISCONNECTED, critical notification 'Tailscale terputus', local monitoring "
                       "continues", "sudo systemctl stop nexus-tailscaled; wait 3 minutes; check Notifikasi")
        self.manual_or("C6", "Tailscale diaktifkan kembali", "sudo systemctl start nexus-tailscaled",
                       "reconnect detected by the recovery rechecks, notification 'tersambung kembali'",
                       "sudo systemctl start nexus-tailscaled; wait 2 minutes; check Notifikasi")
        for rid, method, name in (("C7", "zerotier", "ZeroTier terputus"), ("C8", "cloudflare", "Cloudflare Tunnel terputus")):
            st = (self.ctx.get("remote", {}).get(method) or {}).get("state")
            if st in (None, "NOT CONFIGURED"):
                c.add(Result(id=rid, section="C", name=name, status=NOT_CONFIGURED,
                             description=f"{method} outage handling", expected="DISCONNECTED detected, notification",
                             actual=f"{method} is not configured on this server", evidence=_ev(state=st)))
            else:
                self.manual_or(rid, name, f"{method} outage handling", "DISCONNECTED detected, notification, failover "
                               "to the next method", f"stop the {method} connector, wait 3 minutes, check Remote page")

        async def restart():
            t_stop = self.inst.stop()
            t_start = self.inst.start()
            api2 = Api(self.inst.url)
            try:
                r = await api2.login("acc_admin", self.inst.passwords["acc_admin"])
                devs = await api2.ok("get", "/api/devices/summary") if r.status_code == 200 else {}
            finally:
                await api2.close()
            await self.api.close()                      # old session cookie stays valid: sessions are in the database
            self.api = Api(self.inst.url)
            await self.api.login("acc_admin", self.inst.passwords["acc_admin"])
            unit = _systemctl_show("nexus.service", "UnitFileState", "ActiveState", "Restart", "ActiveEnterTimestamp")
            ok = r.status_code == 200 and (devs.get("total") or 0) > 0 and t_stop is not None
            svc = unit.get("UnitFileState") == "enabled" and unit.get("ActiveState") == "active"
            return dict(status=PASS if ok and svc else (WARNING if ok else FAIL),
                        actual=f"graceful stop {t_stop and round(t_stop, 2)} s, healthy again after {round(t_start, 1)} s, "
                               f"data kept ({devs.get('total')} devices); nexus.service {unit.get('UnitFileState')}/"
                               f"{unit.get('ActiveState')} since {unit.get('ActiveEnterTimestamp')}",
                        evidence=_ev(systemd=unit, summary_after_restart=devs),
                        recommendation="" if svc else "nexus.service is not enabled/active: sudo scripts/install.sh")
        await c.run("C9", "Server restart", restart, "stop + start the NEXUS process; installed service starts at boot",
                    "clean stop, healthy restart, data preserved, service enabled at boot")

        self.manual_or("C10", "Internet server terputus", "unplug the uplink / disable the router WAN for 5 minutes",
                       "local monitoring (discovery, ping, CCTV, dashboard on LAN) keeps working; remote methods "
                       "become DISCONNECTED and recover afterwards",
                       "disconnect the router's internet (not the server's LAN cable), open http://<server-LAN-IP> "
                       "via SSH tunnel or locally, verify devices/CCTV still update")
        routes = ts_d.get("advertised_routes") or []
        primary = ts_d.get("primary_routes") or []
        if not ts:
            c.add(Result(id="C11", section="C", name="Subnet routing", status=FAIL, actual="tailscale state unknown"))
        elif not routes:
            c.add(Result(id="C11", section="C", name="Subnet routing", status=NOT_CONFIGURED,
                         description="tailnet devices reach LAN devices (CCTV) through this server",
                         expected="LAN subnet advertised and approved, IP forwarding enabled",
                         actual="no subnet route advertised (needs IP forwarding = administrator decision)",
                         evidence=_ev(advertised=routes, primary=primary),
                         recommendation="docs/TAILSCALE.md 'Subnet router' — only with administrator approval"))
        else:
            c.add(Result(id="C11", section="C", name="Subnet routing", status=PASS if primary else WARNING,
                         actual=f"advertised {routes}; approved/primary {primary}", evidence=_ev(routes=routes, primary=primary)))
        cams_ok = any((x.get("rtsp") or {}).get("auth_ok") for x in self.ctx.get("camera_checks", []))
        c.add(Result(id="C12", section="C", name="Remote CCTV",
                     status=WARNING if cams_ok else NOT_CONFIGURED,
                     description="live camera view from a remote device",
                     expected="live view through the NEXUS stream proxy over the tailnet (no subnet route needed) "
                              "or direct RTSP with subnet routing",
                     actual="camera credentials not stored: live view through NEXUS cannot be opened yet"
                     if not cams_ok else "live view works on the server (A7); opening it from the phone: manual",
                     recommendation="store camera credentials, then open CCTV > Live from the Android phone"))

        async def remote_path(kind: str):
            base = self.prod.get("tailscale_proxy")
            if not base:
                return dict(status=NOT_CONFIGURED, actual="no tailscale serve target configured")
            async with httpx.AsyncClient(base_url=base, timeout=10) as cl:
                if kind == "dashboard":
                    r = await cl.get("/")
                    ok = r.status_code == 200 and "<html" in r.text.lower() and "content-security-policy" in r.headers
                    return dict(status=WARNING if ok else FAIL,
                                actual=f"server side of the tailnet path ({base}): HTTP {r.status_code}, CSP "
                                       f"{'set' if 'content-security-policy' in r.headers else 'missing'}; "
                                       "phone side: manual",
                                evidence=_ev(url=base + "/", status=r.status_code,
                                             headers={k: r.headers.get(k) for k in ("content-security-policy",
                                                                                     "x-frame-options")}),
                                recommendation=proc)
                if kind == "api":
                    h = await cl.get("/api/health")
                    d = await cl.get("/api/devices")
                    ok = h.status_code == 200 and h.headers.get("x-nexus-instance") and d.status_code == 401
                    return dict(status=WARNING if ok else FAIL,
                                actual=f"/api/health {h.status_code}, /api/devices without session {d.status_code} "
                                       "(server side of the path); authenticated call from the phone: manual",
                                evidence=_ev(health=h.json() if h.status_code == 200 else h.text[:200]),
                                recommendation=proc)
            ws_url = base.replace("http://", "ws://") + "/ws"
            ok_anon, why = await _ws_attempt(ws_url, None, base)
            return dict(status=WARNING if not ok_anon else FAIL,
                        actual=f"anonymous WebSocket on the tailnet path refused ({why}); authenticated stream "
                               "from the phone: manual", evidence=_ev(url=ws_url, result=why), recommendation=proc)
        if self.manual.get("C13"):
            self.manual_or("C13", "Remote Dashboard", "", "", "")
        else:
            await c.run("C13", "Remote Dashboard", lambda: remote_path("dashboard"), "dashboard through tailscale serve",
                        "page served over the tailnet with security headers")
        if self.manual.get("C14"):
            self.manual_or("C14", "Remote API", "", "", "")
        else:
            await c.run("C14", "Remote API", lambda: remote_path("api"), "REST API through tailscale serve",
                        "health answers, protected endpoints require a session")
        if self.manual.get("C15"):
            self.manual_or("C15", "Remote WebSocket", "", "", "")
        else:
            await c.run("C15", "Remote WebSocket", lambda: remote_path("ws"), "WebSocket through tailscale serve",
                        "live updates for authenticated users only")

        async def unauthorized():
            rows = []
            for label, base in self.prod.items():
                async with httpx.AsyncClient(base_url=base, timeout=10) as cl:
                    for path in ("/api/devices", "/api/cameras", "/api/remote", "/api/users", "/api/security/audit"):
                        try:
                            r = await cl.get(path)
                            rows.append((label, path, r.status_code))
                        except httpx.HTTPError as exc:
                            rows.append((label, path, f"unreachable: {type(exc).__name__}"))
            expected_code = {"cloudflare_origin": 403}
            bad = [x for x in rows if x[2] != expected_code.get(x[0], 401)]
            unreachable = [x for x in rows if isinstance(x[2], str)]
            return dict(status=FAIL if bad and len(bad) != len(unreachable) else (WARNING if unreachable else PASS),
                        actual=f"{len(rows) - len(bad)}/{len(rows)} anonymous requests to the installed service "
                               f"refused (401; 403 on the Cloudflare origin without Access)",
                        error=_clip(bad, 600) if bad else "", evidence=_ev(requests=rows))
        await c.run("C16", "Akses tanpa izin ditolak", unauthorized, "anonymous requests on every listener of the "
                    "installed service", "401 (403 on the Cloudflare origin without a valid Access token)")

    # ================================================================ D. Security
    async def section_d(self) -> None:
        c, api = self.chk, self.api
        base = self.inst.url

        async def login():
            async with httpx.AsyncClient(base_url=base, timeout=30) as cl:
                bad = await cl.post("/api/auth/login", json={"username": "acc_admin", "password": "wrong-password-123"})
                nouser = await cl.post("/api/auth/login", json={"username": "no_such_user", "password": "wrong-password-123"})
                good = await cl.post("/api/auth/login", json={"username": "acc_admin",
                                                              "password": self.inst.passwords["acc_admin"]})
            cookie = good.headers.get("set-cookie", "")
            flags = {f: f.lower() in cookie.lower() for f in ("HttpOnly", "SameSite=strict", "Path=/")}
            leaks = self.inst.passwords["acc_admin"] in good.text
            same_msg = bad.status_code == nouser.status_code == 401 and bad.json() == nouser.json()
            ok = good.status_code == 200 and same_msg and all(flags.values()) and not leaks
            return dict(status=PASS if ok else FAIL,
                        actual=f"wrong password {bad.status_code}, unknown user {nouser.status_code} (same message: "
                               f"{same_msg}); correct password {good.status_code}; cookie flags {flags}",
                        evidence=_ev(bad=bad.json(), unknown=nouser.json(), cookie_flags=flags))
        await c.run("D1", "Login Authentication", login, "Argon2id password login, generic failure message, "
                    "HttpOnly/SameSite=Strict session cookie", "only the correct password logs in; no user enumeration")

        async def authorization():
            v = Api(base)
            try:
                await v.login("acc_viewer", self.inst.passwords["acc_viewer"])
                probes = {"GET /api/devices": await v.get("/api/devices"),
                          "GET /api/users": await v.get("/api/users"),
                          "GET /api/security/audit": await v.get("/api/security/audit"),
                          "POST /api/network/scan": await v.post("/api/network/scan"),
                          "PUT /api/notifications/settings": await v.put("/api/notifications/settings", {}),
                          "POST /api/remote/tailscale/check": await v.post("/api/remote/tailscale/check"),
                          "POST /api/users": await v.post("/api/users", {"username": "x_evil", "password": "x" * 16,
                                                                         "role": "admin"})}
            finally:
                await v.close()
            codes = {k: r.status_code for k, r in probes.items()}
            # an account created with the default "must change password" flag can do nothing else first
            pw = secrets.token_urlsafe(18)
            await self.api.ok("post", "/api/users", {"username": "acc_newuser", "password": pw, "role": "operator"})
            m = Api(base)
            try:
                await m.login("acc_newuser", pw)
                codes["must-change user GET /api/devices"] = (await m.get("/api/devices")).status_code
            finally:
                await m.close()
            ok = codes["GET /api/devices"] == 200 and all(code == 403 for k, code in codes.items()
                                                          if k != "GET /api/devices")
            return dict(status=PASS if ok else FAIL, actual=f"viewer: {codes}", evidence=_ev(codes=codes))
        await c.run("D2", "Authorization", authorization, "role-based permissions (viewer < operator < admin)",
                    "viewer may read monitoring data, every management/security action returns 403")

        async def session():
            s = Api(base)
            try:
                await s.login("acc_admin", self.inst.passwords["acc_admin"])
                token = s.c.cookies.get("nexus_session")
                before = (await s.get("/api/auth/me")).status_code
                no_csrf = (await s.c.post("/api/auth/logout")).status_code
                lo = (await s.post("/api/auth/logout")).status_code
            finally:
                await s.close()
            async with httpx.AsyncClient(base_url=base, timeout=10, cookies={"nexus_session": token}) as replay:
                after = (await replay.get("/api/auth/me")).status_code
            cfg = yaml.safe_load((self.inst.dir / "nexus.yaml").read_text()).get("security", {})
            ok = before == 200 and no_csrf == 403 and lo == 200 and after == 401
            return dict(status=PASS if ok else FAIL,
                        actual=f"session valid {before}; logout without CSRF {no_csrf}; logout {lo}; replay of the old "
                               f"cookie {after}; idle timeout {cfg.get('session_idle_minutes')} min, absolute "
                               f"{cfg.get('session_absolute_hours')} h",
                        evidence=_ev(codes=[before, no_csrf, lo, after]))
        await c.run("D3", "Session Security", session, "server-side sessions, CSRF on state changes, revocation on "
                    "logout", "logged-out session can not be replayed; state change without CSRF refused")

        async def api_protection():
            paths = ["/api/devices", "/api/devices/summary", "/api/network/scan", "/api/network/ping", "/api/wifi/status",
                     "/api/traffic/current", "/api/cameras", "/api/cameras/1/snapshot", "/api/cameras/1/live",
                     "/api/remote", "/api/remote/active", "/api/remote/wireguard/server", "/api/notifications",
                     "/api/notifications/settings", "/api/recovery", "/api/users", "/api/security/audit",
                     "/api/system/health", "/api/auth/sessions", "/api/auth/tokens"]
            async with httpx.AsyncClient(base_url=base, timeout=10) as cl:
                anon = {p: (await cl.get(p)).status_code for p in paths}
                forged = (await cl.get("/api/devices", cookies={"nexus_session": secrets.token_urlsafe(32)})).status_code
                bearer = (await cl.get("/api/devices", headers={"Authorization": "Bearer nx_" + secrets.token_hex(20)}
                                       )).status_code
                # brute force: a dedicated victim account is locked after max_failed_attempts
                await self.api.ok("post", "/api/users", {"username": "acc_victim", "password": secrets.token_urlsafe(18),
                                                         "role": "viewer"})
                seq = [(await cl.post("/api/auth/login", json={"username": "acc_victim",
                                                                "password": f"guess-{i}-xxxxxxxx"})).status_code
                       for i in range(7)]
            leaks = [p for p, code in anon.items() if code != 401]
            ok = not leaks and forged == 401 and bearer == 401 and 429 in seq
            return dict(status=PASS if ok else FAIL,
                        actual=f"{len(paths) - len(leaks)}/{len(paths)} endpoints refuse anonymous access; forged "
                               f"cookie {forged}; forged API token {bearer}; brute force sequence {seq}",
                        error=f"not protected: {leaks}" if leaks else "",
                        evidence=_ev(anonymous=anon, brute_force=seq))
        await c.run("D4", "API Protection", api_protection, "authentication on every API route, forged credentials, "
                    "lockout/rate limit", "401 for anonymous/forged, 429 after repeated failures")

        async def unknown_devices():
            summ = await api.ok("get", "/api/devices/summary")
            notes = await api.ok("get", "/api/notifications?limit=200")
            items = notes.get("items", notes) if isinstance(notes, dict) else notes
            dev_notes = [n for n in items if str(n.get("category", "")).startswith("device.")]
            unknown = summ.get("unknown")
            ok = unknown is not None and (unknown == 0 or dev_notes)
            return dict(status=PASS if ok else FAIL,
                        actual=f"{unknown} devices not marked as known; {len(dev_notes)} device notifications raised "
                               f"({', '.join(sorted({n['category'] for n in dev_notes}))})",
                        evidence=_ev(summary=summ, notifications=[{k: n.get(k) for k in ("category", "title", "severity")}
                                                                  for n in dev_notes[:5]]),
                        recommendation="mark your own devices as known on the Devices page so only real newcomers "
                                       "are reported")
        await c.run("D5", "Unknown Device Detection", unknown_devices, "devices not marked known are flagged and "
                    "notified", "unknown devices visible + notification")

        async def unauthorized_access():
            async with httpx.AsyncClient(base_url=base, timeout=10) as cl:
                tampered_csrf = (await cl.post("/api/network/scan", cookies=dict(self.api.c.cookies),
                                               headers={"X-CSRF-Token": "x" * 43})).status_code
            ws_none = await _ws_attempt(base.replace("http", "ws") + "/ws", None, base)
            ws_evil = await _ws_attempt(base.replace("http", "ws") + "/ws", self.api.c.cookies.get("nexus_session"),
                                        "https://evil.example")
            ws_good = await _ws_attempt(base.replace("http", "ws") + "/ws", self.api.c.cookies.get("nexus_session"), base)
            audit = await api.ok("get", "/api/security/audit?limit=200")
            items = audit.get("items", audit) if isinstance(audit, dict) else audit
            failed = [a for a in items if a.get("action") == "auth.login" and not a.get("success")]
            ok = tampered_csrf == 403 and not ws_none[0] and not ws_evil[0] and ws_good[0] and failed
            return dict(status=PASS if ok else FAIL,
                        actual=f"valid session + wrong CSRF {tampered_csrf}; WebSocket anonymous: {ws_none[1]}; "
                               f"foreign Origin: {ws_evil[1]}; own origin: {ws_good[1]}; {len(failed)} failed logins "
                               "in the audit log",
                        evidence=_ev(ws=[ws_none, ws_evil, ws_good], audit_sample=failed[:3]))
        await c.run("D6", "Unauthorized Access", unauthorized_access, "cross-site request and WebSocket hijacking "
                    "attempts, audit trail", "refused and audited")

        c.add(Result(id="D7", section="D", name="Firewall Rules", status=NOT_CONFIGURED,
                     description="NEXUS-managed nftables rules", expected="rules applied only with approval, rollback",
                     actual="firewall management module not built (see A9); NEXUS itself listens on loopback only",
                     evidence=_ev(listeners=_listeners()),
                     recommendation="host firewall state needs root to read: sudo nft list ruleset / sudo ufw status"))

        async def secret_protection():
            sentinel = "acc-webhook-secret-" + secrets.token_hex(8)
            r = await api.put("/api/notifications/channels/webhook", {"url": "https://hooks.invalid/acceptance",
                                                                      "secret": sentinel})
            settings = await api.get("/api/notifications/settings")
            channels = await api.get("/api/notifications/deliveries")
            leak_api = sentinel in settings.text or sentinel in channels.text
            db = self.inst.dir / "data" / "nexus.db"
            raw = b"".join(p.read_bytes() for p in db.parent.glob("nexus.db*") if p.is_file())
            leak_db = sentinel.encode() in raw
            key = self.inst.dir / "data" / "secrets" / "master.key"
            key_mode = oct(stat.S_IMODE(key.stat().st_mode)) if key.exists() else None
            src_hits = _scan_source_for_secrets()
            prod_data = ROOT / "data"
            pd = prod_data.stat()
            prod_mode = oct(stat.S_IMODE(pd.st_mode))
            ok = r.status_code == 200 and not leak_api and not leak_db and key_mode == "0o600" and not src_hits \
                and prod_mode == "0o700"
            return dict(status=PASS if ok else FAIL,
                        actual=f"stored webhook secret: in API responses {leak_api}, in database file plaintext "
                               f"{leak_db}; master key mode {key_mode}; production data dir {prod_mode} owner uid "
                               f"{pd.st_uid}; hard-coded secrets in source: {len(src_hits)}",
                        error=_clip(src_hits, 500) if src_hits else ("" if r.status_code == 200 else r.text[:200]),
                        evidence=_ev(set_status=r.status_code, key_mode=key_mode, data_dir_mode=prod_mode))
        await c.run("D8", "Secret Protection", secret_protection, "AES-256-GCM secret store, secrets never returned "
                    "by the API, key file permissions, no secrets in source", "no plaintext secret anywhere")

    # ================================================================ driver
    async def run(self) -> list[Result]:
        try:
            await self.setup()
            for s, fn in (("A", self.section_a), ("B", self.section_b), ("C", self.section_c), ("D", self.section_d)):
                if s in self.sections:
                    print(f"\n== {s}. {SECTIONS[s]}", flush=True)
                    if s == "C" and "B" not in self.sections:
                        await self.section_b_quiet()
                    await fn()
        finally:
            await self.api.close()
        return self.chk.results

    async def section_b_quiet(self) -> None:
        self.ctx["remote"] = {}
        for m in ("tailscale", "zerotier", "cloudflare"):
            st = await self.api.ok("post", f"/api/remote/{m}/check")
            self.ctx["remote"][m] = st.get("live", st)


SECRET_RX = re.compile(r"(?i)(tskey-[a-z]+-[a-z0-9]{8,}|eyJhIjoi[A-Za-z0-9+/=]{20,}|\d{8,10}:AA[A-Za-z0-9_-]{30,}|"
                       r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|password\s*[:=]\s*['\"][^'\"\s]{6,}['\"])")


def _scan_source_for_secrets() -> list[str]:
    hits = []
    for p in ROOT.rglob("*"):
        if any(part in (".venv", "data", "logs", "__pycache__", "tests", "acceptance") for part in p.relative_to(ROOT).parts):
            continue
        if not p.is_file() or p.suffix not in (".py", ".js", ".yaml", ".yml", ".sh", ".in", ".env", ".md", ".html", ".json"):
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for m in SECRET_RX.finditer(text):
            hits.append(f"{p.relative_to(ROOT)}: {m.group(0)[:20]}…")
    return hits


def _listeners() -> list[str]:
    r = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True)
    return sorted({l.split()[3] for l in r.stdout.splitlines() if l.split()[3].endswith(":8000")})


def production_urls(config: Path) -> dict[str, str]:
    cfg = yaml.safe_load(config.read_text()) or {}
    out = {"local": f"http://{cfg.get('host', '127.0.0.1')}:{cfg.get('port', 8000)}"}
    px = cfg.get("proxy") or {}
    if px.get("tcp_listen") not in (None, "off"):
        out["tailscale_proxy"] = "http://" + px["tcp_listen"]
    if px.get("cloudflare_listen") not in (None, "off"):
        out["cloudflare_origin"] = "http://" + px["cloudflare_listen"]
    return out


# ====================================================================== report
def write_reports(results: list[Result], out_dir: Path, meta: dict[str, Any]) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    jpath = out_dir / f"acceptance-{stamp}.json"
    jpath.write_text(json.dumps({"meta": meta, "results": [asdict(r) for r in results]}, indent=2, ensure_ascii=False))
    counts = {s: sum(r.status == s for r in results) for s in STATUSES}
    lines = [f"# NEXUS Acceptance Test — {time.strftime('%Y-%m-%d %H:%M:%S %Z')}", "",
             f"Host: {meta['host']} · commit/tree: {meta['tree']} · runner user: {meta['user']} · duration "
             f"{meta['duration_s']} s", "",
             " · ".join(f"**{s}** {n}" for s, n in counts.items()), "",
             "Every PASS below comes from an action executed during this run. Manual results (operator) are marked.", ""]
    for sec, title in SECTIONS.items():
        rows = [r for r in results if r.section == sec]
        if not rows:
            continue
        lines += [f"## {sec}. {title}", "", "| # | Test | Status | Actual |", "|---|---|---|---|"]
        for r in rows:
            lines.append(f"| {r.id} | {r.name}{' (manual)' if r.manual else ''} | {r.status} | "
                         f"{r.actual.replace('|', '/')} |")
        lines.append("")
    lines += ["## Detail", ""]
    for r in results:
        lines += [f"### {r.id} {r.name} — {r.status}",
                  f"- Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r.ts))}",
                  f"- Description: {r.description}", f"- Expected: {r.expected}", f"- Actual: {r.actual}",
                  f"- Error: {r.error or '-'}", f"- Evidence: `{r.evidence.replace('`', chr(39))}`" if r.evidence
                  else "- Evidence: -", f"- Recommendation: {r.recommendation or '-'}", ""]
    mpath = out_dir / f"acceptance-{stamp}.md"
    mpath.write_text("\n".join(lines))
    for p in (jpath, mpath):
        os.chmod(p, 0o644)   # no secrets in reports; readable by the admin when run as the service user
    return jpath, mpath


def record(results: list[Result], db_path: Path) -> int:
    from database.database import Database
    from database.models import TestResultRepo
    repo = TestResultRepo(Database(db_path))
    for r in results:
        repo.record(f"acceptance.{r.section}", f"{r.id} {r.name}", r.status, description=r.description,
                    expected=r.expected, actual=r.actual, error=r.error,
                    evidence=("[manual] " if r.manual else "") + r.evidence, recommendation=r.recommendation,
                    duration_ms=r.duration_ms)
    return len(results)


def load_manual(path: Path | None) -> dict[str, dict[str, str]]:
    if not path:
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    out = {}
    for rid, v in data.items():
        if not isinstance(v, dict) or v.get("status") not in STATUSES:
            raise SystemExit(f"manual result {rid}: status must be one of {STATUSES}")
        if not v.get("evidence") or not v.get("tested_at"):
            raise SystemExit(f"manual result {rid}: 'evidence' and 'tested_at' are required")
        out[str(rid)] = {k: str(x) for k, x in v.items()}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="acceptance.runner", description=__doc__.split("\n\n")[0])
    ap.add_argument("--sections", default="ABCD", help="subset of A B C D (default all)")
    ap.add_argument("--config", type=Path, default=Path(os.environ.get("NEXUS_CONFIG", ROOT / "config" / "nexus.yaml")))
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "acceptance")
    ap.add_argument("--manual", type=Path, help="YAML with operator results of manual tests (id: {status, tested_at, "
                                                "evidence, actual})")
    ap.add_argument("--record", type=Path, help="store results in this NEXUS database (connection_tests)")
    ap.add_argument("--keep", action="store_true", help="keep the temporary instance directory for inspection")
    ap.add_argument("--camera-credentials", action="store_true",
                    help="ask (hidden prompt) for one camera username/password to test RTSP/ONVIF/live view")
    ap.add_argument("--tailscale-socket", type=Path, default=ROOT / "data" / "tailscale-user" / "tailscaled.sock",
                    help="socket of the NEXUS tailscaled (default: the one used by nexus-tailscaled.service)")
    a = ap.parse_args(argv)
    sections = {s for s in a.sections.upper() if s in SECTIONS}
    t0 = time.time()
    inst = Instance(a.config, keep=a.keep)
    suite = Suite(inst, production_urls(a.config), load_manual(a.manual), sections)
    suite.ts_socket = a.tailscale_socket
    if a.camera_credentials:
        import getpass
        suite.camera_credentials = (input("camera username: ").strip(), getpass.getpass("camera password: "))
    print(f"isolated instance: {inst.url} (data {inst.dir})", flush=True)
    try:
        results = asyncio.run(suite.run())
    except Exception as exc:
        print(f"\nRUNNER ERROR: {type(exc).__name__}: {exc}\n--- instance output ---\n{inst.tail()}", file=sys.stderr)
        return 2
    finally:
        errors = inst.log_lines(r" (ERROR|CRITICAL) ")
        inst.cleanup()
    meta = {"host": socket.gethostname(), "user": os.environ.get("USER") or str(os.getuid()),
            "tree": _tree_hash(), "duration_s": round(time.time() - t0, 1), "sections": "".join(sorted(sections)),
            "instance_error_log_lines": errors[:20], "startup_s": suite.ctx.get("startup_s")}
    jpath, mpath = write_reports(results, a.out, meta)
    counts = {s: sum(r.status == s for r in results) for s in STATUSES}
    print(f"\n{counts}\nreport: {mpath}\njson:   {jpath}")
    if errors:
        print(f"instance logged {len(errors)} ERROR lines (see json meta)")
    if a.record:
        print(f"recorded {record(results, a.record)} results in {a.record}")
    return 1 if counts[FAIL] else 0


def _tree_hash() -> str:
    import hashlib
    h = hashlib.sha256()
    for p in sorted(ROOT.rglob("*.py")) + sorted((ROOT / "static").rglob("*.js")):
        if ".venv" in p.parts or "data" in p.relative_to(ROOT).parts:
            continue
        h.update(p.read_bytes())
    return h.hexdigest()[:12]


if __name__ == "__main__":
    raise SystemExit(main())
