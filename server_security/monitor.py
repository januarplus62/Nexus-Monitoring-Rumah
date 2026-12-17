"""Server Security monitoring (SSH, ports, firewall, Fail2ban, integrity, connections, processes).

MONITOR ONLY: this module never changes sshd, UFW, Fail2ban or any other system configuration. Hardening and
firewall changes stay with the separate /opt/nexus-security scripts (backup, validation, rollback); the dashboard
only shows those commands.

Data sources, in order of preference:
1. the read-only root helper nexus-sec (server_security/nexus_sec.py, socket /run/nexus-sec/nexus-sec.sock);
2. /opt/nexus-security/reports/status.json (world-readable summary written every minute by nexus-ssh-monitor);
3. what the unprivileged NEXUS user can read itself (ss without process names, /proc, /etc/passwd, /etc/group,
   world-readable configuration files).
Each source fails on its own: a missing helper or tool only blanks the panels that depend on it.

Alerts for events the /opt/nexus-security monitor already sends to Telegram (SSH logins, brute force, root attempts,
Fail2ban bans, sshd/UFW/sudoers/authorized_keys changes) are kept inside NEXUS while its status.json is fresh, so
the administrator does not get every message twice (setting `defer_covered_alerts`).
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import os
import statistics
import time
from collections import deque
from pathlib import Path
from typing import Any, Awaitable, Callable

from database.database import Database
from database.models import SettingsRepo
from notifications.rules import Alert
from server_security import nexus_sec
from server_security import parsers as P

log = logging.getLogger("nexus.server_security")

DEFAULT_SOCKET = "/run/nexus-sec/nexus-sec.sock"
DEFAULT_STATUS_JSON = "/opt/nexus-security/reports/status.json"
SETTINGS_KEY = "serversec.settings"
BASELINE_KEY = "serversec.baseline"
CURSORS_KEY = "serversec.cursors"
STATUS_FRESH_S = 300
STATUS_MAX_BYTES = 1024 * 1024
FAST_INTERVAL = 30
SLOW_INTERVAL = 120
INTEGRITY_INTERVAL = 600
SAMPLE_EVERY = 60
OUTBOUND_LEARNING_S = 24 * 3600
MAX_ALERTED = 500
SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}

DEFAULTS: dict[str, Any] = {
    "bruteforce_count": 5, "bruteforce_window_s": 600,
    "portscan_ports": 10, "portscan_window_s": 60,
    "conn_surge_factor": 3.0, "conn_surge_min": 200,
    "heavy_cpu_percent": 90, "heavy_samples": 6,
    "ignore_networks": [],             # CIDRs never reported as brute force / port scan (e.g. a monitoring host)
    "outbound_alerts": True,
    "defer_covered_alerts": True,
}
LIMITS = {"bruteforce_count": (2, 1000), "bruteforce_window_s": (60, 86400), "portscan_ports": (3, 1000),
          "portscan_window_s": (10, 3600), "conn_surge_factor": (1.5, 50.0), "conn_surge_min": (10, 100000),
          "heavy_cpu_percent": (20, 400), "heavy_samples": (2, 120)}

# files whose change the /opt/nexus-security monitor already reports to Telegram
COVERED_PREFIXES = ("/etc/ssh/", "/etc/sudoers", "/etc/ufw/", "/etc/fail2ban/", "/root/.ssh/", "/home/")
CRITICAL_FILES = ("/etc/sudoers", "/etc/ld.so.preload", "/etc/pam.d/", "/etc/ssh/", "/root/.ssh/", "/home/")
AUDIT_ALERT_KEYS = {"nexus-identity", "nexus-sudo", "nexus-ssh", "nexus-modules"}


class ServerSecurityError(ValueError):
    pass


def validate_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ServerSecurityError("settings must be an object")
    out = copy.deepcopy(current or DEFAULTS)
    for k in set(DEFAULTS) - set(out):
        out[k] = copy.deepcopy(DEFAULTS[k])
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise ServerSecurityError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    for k, v in raw.items():
        if k in LIMITS:
            lo, hi = LIMITS[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
                raise ServerSecurityError(f"{k} must be a number {lo}-{hi}")
            out[k] = float(v) if isinstance(DEFAULTS[k], float) else int(v)
        elif k in ("outbound_alerts", "defer_covered_alerts"):
            if not isinstance(v, bool):
                raise ServerSecurityError(f"{k} must be true/false")
            out[k] = v
        elif k == "ignore_networks":
            if not isinstance(v, list) or len(v) > 50 or not all(isinstance(x, str) for x in v):
                raise ServerSecurityError("ignore_networks must be a list of up to 50 CIDRs")
            nets = [x.strip() for x in v if x.strip()]
            if len(P.parse_networks(nets)) != len(nets):
                raise ServerSecurityError("ignore_networks: invalid network (use e.g. 192.168.1.10/32)")
            out[k] = nets
    return out


class LocalSource:
    """What the unprivileged NEXUS user can read itself (fallback when the helper is not installed)."""

    async def ports(self) -> str:
        proc = await asyncio.create_subprocess_exec("ss", "-H", "-tuna", stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.DEVNULL,
                                                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), 20)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise
        return out[:nexus_sec.MAX_OUTPUT].decode(errors="replace")

    def files(self) -> dict[str, Any]:
        return nexus_sec.op_files({})["files"]

    def read_text(self, path: str, limit: int = 2 * 1024 * 1024) -> str | None:
        try:
            with open(path, "r", errors="replace") as f:
                return f.read(limit)
        except OSError:
            return None


class ProcSampler:
    """CPU use per process from /proc (utime+stime deltas), readable for every process without privileges."""

    def __init__(self, proc_root: str = "/proc") -> None:
        self.root = Path(proc_root)
        self._prev: dict[int, tuple[float, float]] = {}
        self._tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        try:
            self._page = os.sysconf("SC_PAGE_SIZE")
        except (ValueError, OSError, AttributeError):
            self._page = 4096

    def sample(self, now: float) -> list[dict[str, Any]]:
        out, seen = [], {}
        for d in self.root.iterdir() if self.root.is_dir() else ():
            if not d.name.isdigit():
                continue
            pid = int(d.name)
            try:
                raw = (d / "stat").read_text()
            except OSError:
                continue
            r = raw.rfind(")")
            comm = raw[raw.find("(") + 1:r][:32]
            f = raw[r + 2:].split()
            if len(f) < 22:
                continue
            ticks = int(f[11]) + int(f[12])
            rss = int(f[21]) * self._page
            seen[pid] = (ticks, now)
            prev = self._prev.get(pid)
            cpu = None
            if prev and now > prev[1]:
                cpu = round((ticks - prev[0]) / self._tick / (now - prev[1]) * 100, 1)
            out.append({"pid": pid, "comm": comm, "cpu": cpu, "rss": rss})
        self._prev = seen
        return out


class ServerSecurityMonitor:
    name = "server_security"

    def __init__(self, db: Database, helper=None, status_path: str = DEFAULT_STATUS_JSON,
                 notify: Callable[[Alert], Awaitable[Any]] | None = None, local: LocalSource | None = None,
                 proc: ProcSampler | None = None, clock: Callable[[], float] = time.time,
                 enabled: bool = True) -> None:
        self.db = db
        self.helper = helper
        self.status_path = status_path
        self.notify = notify
        self.local = local or LocalSource()
        self.proc = proc or ProcSampler()
        self.clock = clock
        self.enabled = enabled
        self.settings_repo = SettingsRepo(db)
        self.engine = None
        self._lock = asyncio.Lock()
        self._blocks: deque[dict[str, Any]] = deque(maxlen=50_000)
        self._block_sources: dict[str, dict[str, Any]] = {}
        self._surge_hits = 0
        self._heavy: dict[int, int] = {}
        self._last_sample = 0.0
        self.state: dict[str, Any] = {
            "helper": {"available": False, "error": "not checked yet", "tools": {}},
            "status_json": None, "ufw": None, "fail2ban": None, "sshd": None, "sshd_source": None,
            "aide": None, "audit": None, "listening": [], "connections": {}, "top_processes": [],
            "integrity": {"changes": [], "checked_at": None, "source": None}, "identity": {"changes": []},
            "errors": {}, "last_run": {},
        }

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.engine = engine
        if not self.enabled:
            log.info("server security monitoring disabled (server_security.enabled = 0)")
            return
        engine.scheduler.add_job("serversec_fast", self.fast_cycle, interval=FAST_INTERVAL, timeout=60)
        engine.scheduler.add_job("serversec_slow", self.slow_cycle, interval=SLOW_INTERVAL, timeout=120)
        engine.scheduler.add_job("serversec_integrity", self.integrity_cycle, interval=INTEGRITY_INTERVAL, timeout=180)

    async def stop(self) -> None:
        pass

    # ------------------------------------------------------------ settings / cursors / baseline
    def settings(self) -> dict[str, Any]:
        try:
            return validate_settings(self.settings_repo.get(SETTINGS_KEY) or {}, DEFAULTS)
        except ServerSecurityError as exc:
            log.error("stored server security settings invalid (%s); using defaults", exc)
            return copy.deepcopy(DEFAULTS)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        s = validate_settings(raw, self.settings())
        self.settings_repo.set(SETTINGS_KEY, s)
        return s

    def _cursors(self) -> dict[str, Any]:
        c = self.settings_repo.get(CURSORS_KEY)
        return c if isinstance(c, dict) else {}

    def _set_cursor(self, key: str, value: Any) -> None:
        c = self._cursors()
        c[key] = value
        self.settings_repo.set(CURSORS_KEY, c)

    def _baseline(self) -> dict[str, Any]:
        b = self.settings_repo.get(BASELINE_KEY)
        return b if isinstance(b, dict) else {}

    def _save_baseline(self, b: dict[str, Any]) -> None:
        b["alerted"] = list(b.get("alerted") or [])[-MAX_ALERTED:]
        self.settings_repo.set(BASELINE_KEY, b)

    # ------------------------------------------------------------ helpers
    async def _helper(self, op: str, **kw: Any) -> dict[str, Any] | None:
        """Helper answer, or None when the helper is not installed / not reachable."""
        if self.helper is None:
            self.state["helper"] = {"available": False, "error": "not configured", "tools": {}}
            return None
        from firewall.firewall_manager import HelperUnavailable
        try:
            res = await self.helper.request({"op": op, **kw})
        except HelperUnavailable as exc:
            self.state["helper"] = {"available": False, "error": str(exc), "tools": {}}
            return None
        self.state["helper"]["available"] = True
        self.state["helper"]["error"] = None
        return res if isinstance(res, dict) else {"ok": False, "error": "invalid answer"}

    def status_json_fresh(self) -> bool:
        sj = self.state.get("status_json")
        return bool(sj and sj.get("age") is not None and sj["age"] <= STATUS_FRESH_S)

    def _covered(self) -> bool:
        """True when /opt/nexus-security is running and already sends this kind of alert itself."""
        return self.settings()["defer_covered_alerts"] and self.status_json_fresh()

    async def _event(self, kind: str, severity: str, title: str, message: str, *, category: str | None = None,
                     ip: str | None = None, dedup: str | None = None, detail: dict[str, Any] | None = None,
                     covered: bool = False) -> None:
        """Record a detection in the timeline, push it to dashboards and (with a category) to notifications."""
        now = self.clock()
        detail = dict(detail or {})
        await asyncio.to_thread(self.db.execute,
                                "INSERT INTO serversec_events(ts, kind, severity, title, ip, detail) VALUES (?,?,?,?,?,?)",
                                (now, kind, severity, title[:200], ip, json.dumps({"message": message[:500], **detail},
                                                                                default=str)[:4000]))
        payload = {"ts": now, "kind": kind, "severity": severity, "title": title, "message": message, "ip": ip}
        if self.engine is not None:
            await self.engine.events.publish("serversec.event", payload)
        if category and self.notify is not None:
            external = not (covered and self._covered())
            try:
                await self.notify(Alert(category, severity, title, message, "server-security",
                                        dedup or f"serversec:{kind}:{ip or title}", {**detail, "ip": ip},
                                        external=external))
            except Exception:                    # a notification problem must not stop monitoring
                log.exception("server security alert could not be stored")

    async def _step(self, name: str, fn: Callable[[], Awaitable[Any]]) -> None:
        try:
            await fn()
            self.state["errors"].pop(name, None)
        except Exception as exc:
            log.warning("server security step %s failed: %s", name, exc, exc_info=log.isEnabledFor(logging.DEBUG))
            self.state["errors"][name] = f"{type(exc).__name__}: {exc}"[:300]
        self.state["last_run"][name] = self.clock()

    # ------------------------------------------------------------ cycles
    async def fast_cycle(self) -> None:
        async with self._lock:
            await self._step("helper", self.check_helper)
            await self._step("ports", self.check_ports)
            await self._step("ssh", self.check_ssh)
            await self._step("ufw_blocks", self.check_ufw_blocks)
            await self._step("processes", self.check_processes)
        if self.engine is not None:
            await self.engine.events.publish("serversec.updated", {"ts": self.clock()})

    async def slow_cycle(self) -> None:
        async with self._lock:
            await self._step("status_json", self.check_status_json)
            await self._step("ufw", self.check_ufw)
            await self._step("fail2ban", self.check_fail2ban)
            await self._step("sshd", self.check_sshd)
            await self._step("sudo", self.check_sudo)

    async def integrity_cycle(self) -> None:
        async with self._lock:
            await self._step("files", self.check_files)
            await self._step("identity", self.check_identity)
            await self._step("audit", self.check_audit)
            await self._step("aide", self.check_aide)

    async def run_all(self) -> None:
        await self.slow_cycle()
        await self.fast_cycle()
        await self.integrity_cycle()

    # ------------------------------------------------------------ helper status
    async def check_helper(self) -> None:
        res = await self._helper("status")
        if res and res.get("ok"):
            self.state["helper"] = {"available": True, "error": None, "tools": res.get("tools") or {},
                                    "version": res.get("version")}

    # ------------------------------------------------------------ status.json (/opt/nexus-security)
    async def check_status_json(self) -> None:
        def read() -> dict[str, Any] | None:
            p = Path(self.status_path)
            try:
                if p.stat().st_size > STATUS_MAX_BYTES:
                    raise ValueError("status.json is too large")
                data = json.loads(p.read_text())
            except FileNotFoundError:
                return None
            if not isinstance(data, dict):
                raise ValueError("status.json is not an object")
            return data
        data = await asyncio.to_thread(read)
        if data is None:
            self.state["status_json"] = None
            return
        gen = _parse_time(data.get("generated"))
        out = {"generated": gen, "age": (self.clock() - gen) if gen else None,
               "ssh_profile": str(data.get("ssh_profile") or "")[:40] or None,
               "last24h": {k: int(v) for k, v in (data.get("last24h") or {}).items()
                           if isinstance(v, (int, float)) and not isinstance(v, bool)},
               "services": {str(k)[:60]: str(v)[:20] for k, v in (data.get("services") or {}).items()},
               "fail2ban_banned": [ip for ip in (P.norm_ip(str(x)) for x in data.get("fail2ban_banned") or []) if ip],
               "tailscale": {"online": bool((data.get("tailscale") or {}).get("online")),
                             "backend": str((data.get("tailscale") or {}).get("backend") or "")[:40]},
               "last_logins": []}
        for x in (data.get("last_logins") or [])[:50]:
            if not isinstance(x, dict):
                continue
            out["last_logins"].append({"user": str(x.get("user") or "")[:64], "ip": P.norm_ip(str(x.get("src") or "")),
                                       "method": str(x.get("method") or "")[:20], "key_type": str(x.get("key_type") or "")[:20],
                                       "via": str(x.get("via") or "")[:40], "ts": _parse_time(x.get("time"))})
        self.state["status_json"] = out
        # without the helper the SSH login history comes from status.json
        if not self.state["helper"]["available"]:
            await asyncio.to_thread(self._import_logins, out["last_logins"])

    def _import_logins(self, logins: list[dict[str, Any]]) -> None:
        with self.db.transaction() as conn:
            for x in logins:
                if not x["ts"] or not x["ip"]:
                    continue
                dup = conn.execute("SELECT 1 FROM serversec_ssh_events WHERE kind='success' AND ts=? AND ip=? AND username=?",
                                   (x["ts"], x["ip"], x["user"])).fetchone()
                if not dup:
                    conn.execute("INSERT INTO serversec_ssh_events(ts, kind, username, ip, method, key_type, message) "
                                 "VALUES (?,?,?,?,?,?,?)", (x["ts"], "success", x["user"], x["ip"], x["method"] or None,
                                                             x["key_type"] or None, f"via {x['via']} (status.json)"))

    # ------------------------------------------------------------ ports & connections
    async def _sockets(self) -> tuple[list[dict[str, Any]], str]:
        res = await self._helper("ports")
        if res and res.get("ok"):
            return P.parse_ss(res.get("text") or ""), "helper"
        return P.parse_ss(await self.local.ports()), "local"

    async def check_ports(self) -> None:
        socks, source = await self._sockets()
        now = self.clock()
        lo, hi = _ephemeral_range()
        listening = []
        for s in P.listening(socks):
            if s["proto"] == "udp" and lo <= (s["local_port"] or 0) <= hi:
                continue                        # client-side UDP sockets (random port per process start)
            listening.append(s)
        new_ports = await asyncio.to_thread(self._store_ports, listening, now)
        for s in new_ports:
            local_only = P.is_loopback(s["local_ip"])
            exposure = self._exposure(s)
            sev = "info" if local_only else ("warning" if exposure != "OPEN" else "critical")
            where = s["local_ip"] if s["local_ip"] not in ("*", "0.0.0.0", "::") else "semua antarmuka"
            await self._event("port_new", sev, f"Port baru {s['proto'].upper()} {s['local_port']} terbuka",
                              f"{P.service_name(s['local_port'], s['process'])} mendengarkan di {where} "
                              f"({'hanya lokal' if local_only else exposure.lower()})",
                              category="security.ports", dedup=f"port:{s['proto']}:{s['local_ip']}:{s['local_port']}",
                              detail={"proto": s["proto"], "address": s["local_ip"], "port": s["local_port"],
                                      "process": s["process"], "exposure": exposure})
        self.state["listening_source"] = source
        await self._connections(socks, listening, now)

    def _store_ports(self, listening: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
        new = []
        with self.db.transaction() as conn:
            first_run = conn.execute("SELECT COUNT(*) FROM serversec_ports").fetchone()[0] == 0
            current = set()
            for s in listening:
                key = (s["proto"], s["local_ip"] or "*", s["local_port"])
                current.add(key)
                row = conn.execute("SELECT known, closed_at, process FROM serversec_ports WHERE proto=? AND address=? "
                                   "AND port=?", key).fetchone()
                if row is None:
                    conn.execute("INSERT INTO serversec_ports(proto, address, port, process, first_seen, last_seen, known) "
                                 "VALUES (?,?,?,?,?,?,?)", (*key, s["process"], now, now, 1 if first_run else 0))
                    if not first_run:
                        new.append(s)
                else:
                    conn.execute("UPDATE serversec_ports SET last_seen=?, closed_at=NULL, process=COALESCE(?, process) "
                                 "WHERE proto=? AND address=? AND port=?", (now, s["process"], *key))
            for r in conn.execute("SELECT proto, address, port FROM serversec_ports WHERE closed_at IS NULL").fetchall():
                if tuple(r) not in current:
                    conn.execute("UPDATE serversec_ports SET closed_at=? WHERE proto=? AND address=? AND port=?",
                                 (now, *tuple(r)))
        return new

    def _exposure(self, s: dict[str, Any]) -> str:
        """OPEN (reachable from the network), BLOCKED (listening, firewall drops it), LOCAL, or LISTENING (unknown)."""
        ip = s.get("local_ip") or s.get("address")
        if P.is_loopback(ip):
            return "LOCAL"
        ufw = self.state.get("ufw")
        if not ufw or ufw.get("active") is None:
            return "LISTENING"
        if not ufw["active"]:
            return "OPEN"
        if ufw.get("source") != "helper":
            return "LISTENING"                  # UFW is active, but its rules are only readable through the helper
        allowed = P.ufw_allows(ufw.get("rules") or [], s.get("local_port") or s.get("port") or 0, s["proto"])
        if allowed is True:
            return "OPEN"
        if allowed is None and "allow (incoming)" in (ufw.get("default") or ""):
            return "OPEN"
        return "BLOCKED"

    async def _connections(self, socks: list[dict[str, Any]], listening: list[dict[str, Any]], now: float) -> None:
        s = self.settings()
        listen_ports = {(x["proto"], x["local_port"]) for x in P.listening(socks)}
        conns = [c for c in P.connections(socks) if c["proto"] == "tcp"]
        inbound = [c for c in conns if (c["proto"], c["local_port"]) in listen_ports]
        outbound = [c for c in conns if (c["proto"], c["local_port"]) not in listen_ports]
        out_public = [c for c in outbound if P.is_public(c["peer_ip"])]
        per_ip: dict[str, int] = {}
        for c in conns:
            if not P.is_loopback(c["peer_ip"]):
                per_ip[c["peer_ip"]] = per_ip.get(c["peer_ip"], 0) + 1
        snap = {"established": len(conns), "listening": len(listening), "inbound": len(inbound),
                "outbound_public": len(out_public), "remote_ips": len(per_ip),
                "top_remote": sorted(({"ip": k, "count": v} for k, v in per_ip.items()), key=lambda x: -x["count"])[:10]}
        self.state["connections"] = snap
        if now - self._last_sample >= SAMPLE_EVERY - 1:
            self._last_sample = now
            baseline = await asyncio.to_thread(self._store_sample, snap, now)
            limit = max(s["conn_surge_min"], baseline * s["conn_surge_factor"]) if baseline is not None else None
            if limit is not None and snap["established"] > limit:
                self._surge_hits += 1
                if self._surge_hits == 2:
                    await self._event("conn_surge", "warning", "Lonjakan koneksi jaringan",
                                      f"{snap['established']} koneksi aktif (normal ±{baseline:.0f}); "
                                      f"{snap['remote_ips']} IP berbeda",
                                      category="security.network", dedup="conn_surge",
                                      detail={"established": snap["established"], "baseline": baseline,
                                              "top_remote": snap["top_remote"][:5]})
            else:
                self._surge_hits = 0
        if s["outbound_alerts"]:
            new = await asyncio.to_thread(self._learn_outbound, out_public, now)
            for proc, proto, rport, ip in new:
                await self._event("outbound_new", "warning", f"Koneksi keluar tidak biasa: {proc} → port {rport}",
                                  f"{proc} membuka koneksi {proto.upper()} ke {ip}:{rport}, pola yang belum pernah "
                                  "terlihat sejak monitoring dimulai", category="security.network", ip=ip,
                                  dedup=f"outbound:{proc}:{rport}", detail={"process": proc, "port": rport})

    def _store_sample(self, snap: dict[str, Any], now: float) -> float | None:
        rows = self.db.query("SELECT established FROM serversec_conn_samples WHERE ts >= ? ORDER BY ts DESC LIMIT 60",
                             (now - 3600,))
        self.db.execute("INSERT OR REPLACE INTO serversec_conn_samples(ts, established, listening, inbound, "
                        "outbound_public, remote_ips) VALUES (?,?,?,?,?,?)",
                        (now, snap["established"], snap["listening"], snap["inbound"], snap["outbound_public"],
                         snap["remote_ips"]))
        return statistics.median(r["established"] for r in rows) if len(rows) >= 10 else None

    def _learn_outbound(self, conns: list[dict[str, Any]], now: float) -> list[tuple[str, str, int, str]]:
        new: list[tuple[str, str, int, str]] = []
        with self.db.transaction() as conn:
            first = conn.execute("SELECT MIN(first_seen) FROM serversec_outbound").fetchone()[0]
            learning = first is None or now - first < OUTBOUND_LEARNING_S
            for c in conns:
                proc = c["process"] or "-"
                key = (proc, c["proto"], c["peer_port"])
                cur = conn.execute("UPDATE serversec_outbound SET last_seen=? WHERE process=? AND proto=? AND rport=?",
                                   (now, *key))
                if cur.rowcount == 0:
                    conn.execute("INSERT INTO serversec_outbound(process, proto, rport, first_seen, last_seen) "
                                 "VALUES (?,?,?,?,?)", (*key, now, now))
                    if not learning and c["peer_port"] not in P.COMMON_OUTBOUND:
                        new.append((proc, c["proto"], c["peer_port"], c["peer_ip"]))
        return new[:5]

    # ------------------------------------------------------------ SSH
    async def check_ssh(self) -> None:
        cursor = self._cursors().get("ssh")
        req: dict[str, Any] = {"limit": 5000}
        if cursor:
            req["cursor"] = cursor
        else:
            req["since"] = int(self.clock() - 86400)
        res = await self._helper("ssh_journal", **req)
        if res is None:
            return                              # no helper: status.json import (slow cycle) covers logins
        if not res.get("ok"):
            if "cursor" in str(res.get("error")):
                await asyncio.to_thread(self._set_cursor, "ssh", None)
            raise RuntimeError(res.get("error") or "ssh journal unavailable")
        events = [e for e in (P.parse_ssh(x.get("msg", ""), float(x.get("ts") or 0)) for x in res.get("entries") or []) if e]
        stored = [e for e in events if e["kind"] != "connection"]
        known_ips = await asyncio.to_thread(self._store_ssh, stored)
        if res.get("cursor"):
            await asyncio.to_thread(self._set_cursor, "ssh", res["cursor"])
        initial = cursor is None                 # first import: history only, no alerts for old events
        if not initial:
            await self._ssh_alerts(stored, known_ips)

    def _store_ssh(self, events: list[dict[str, Any]]) -> set[str]:
        """Insert events; return source IPs with an earlier successful login (90 days) before this batch."""
        with self.db.transaction() as conn:
            known = {r[0] for r in conn.execute("SELECT DISTINCT ip FROM serversec_ssh_events WHERE kind='success' "
                                                "AND ts >= ?", (self.clock() - 90 * 86400,)).fetchall()}
            conn.executemany("INSERT INTO serversec_ssh_events(ts, kind, username, ip, port, method, key_type, "
                             "fingerprint, invalid_user, message) VALUES (?,?,?,?,?,?,?,?,?,?)",
                             [(e["ts"], e["kind"], e["username"], e["ip"], e["port"], e["method"], e["key_type"],
                               e["fingerprint"], int(e["invalid_user"]), e["message"]) for e in events])
        return known

    async def _ssh_alerts(self, events: list[dict[str, Any]], known_ips: set[str]) -> None:
        s = self.settings()
        ignore = P.parse_networks(s["ignore_networks"])
        for e in events:
            if e["kind"] == "success":
                if e["username"] == "root":
                    await self._event("ssh_root_login", "critical", "Login SSH sebagai root",
                                      f"root masuk dari {e['ip']} ({e['method']})", category="security.ssh",
                                      ip=e["ip"], dedup=f"ssh-root-ok:{e['ip']}", covered=True)
                elif e["ip"] not in known_ips:
                    known_ips.add(e["ip"])
                    await self._event("ssh_new_ip", "warning", "Login SSH dari IP baru",
                                      f"{e['username']} masuk dari {e['ip']} ({e['method']}"
                                      f"{', ' + e['key_type'] if e['key_type'] else ''}) — IP ini belum pernah login",
                                      category="security.ssh", ip=e["ip"], dedup=f"ssh-new-ip:{e['ip']}", covered=True,
                                      detail={"username": e["username"], "method": e["method"]})
                else:
                    await self._event("ssh_login", "info", "Login SSH berhasil",
                                      f"{e['username']} dari {e['ip']} ({e['method']})", category="security.ssh",
                                      ip=e["ip"], dedup=f"ssh-login:{e['username']}:{e['ip']}", covered=True,
                                      detail={"username": e["username"], "method": e["method"]})
                if e["method"] == "password":
                    await self._event("ssh_password_login", "warning", "Login SSH memakai password",
                                      f"{e['username']} dari {e['ip']} masuk dengan password (bukan SSH key)",
                                      category="security.ssh", ip=e["ip"], dedup=f"ssh-pw:{e['username']}", covered=True)
            elif e["kind"] in P.FAILURE_KINDS and e["username"] == "root" and not P.in_networks(e["ip"], ignore):
                await self._event("ssh_root_attempt", "warning", "Percobaan login SSH sebagai root",
                                  f"percobaan login root dari {e['ip']}", category="security.ssh", ip=e["ip"],
                                  dedup=f"ssh-root:{e['ip']}", covered=True)
        if not any(e["kind"] in P.FAILURE_KINDS for e in events):
            return
        since = self.clock() - s["bruteforce_window_s"]
        rows = await asyncio.to_thread(self.db.query, "SELECT * FROM serversec_ssh_events WHERE ts >= ? AND kind IN "
                                       f"({','.join('?' * len(P.FAILURE_KINDS))})", (since, *sorted(P.FAILURE_KINDS)))
        attempts = P.failure_attempts([{**r, "invalid_user": bool(r["invalid_user"])} for r in rows])
        for ip, a in attempts.items():
            if a["count"] >= s["bruteforce_count"] and not P.in_networks(ip, ignore):
                await self._event("ssh_bruteforce", "critical", "Brute-force SSH terdeteksi",
                                  f"{a['count']} percobaan gagal dari {ip} dalam {s['bruteforce_window_s'] // 60} menit "
                                  f"(user: {', '.join(sorted(a['users'])[:5]) or '-'})", category="security.ssh",
                                  ip=ip, dedup=f"ssh-bf:{ip}", covered=True,
                                  detail={"attempts": a["count"], "users": sorted(a["users"])[:20],
                                          "invalid_user": a["invalid"], "root": a["root"]})

    # ------------------------------------------------------------ UFW blocks / port scans
    async def check_ufw_blocks(self) -> None:
        cursor = self._cursors().get("ufw_blocks")
        req: dict[str, Any] = {"limit": 20000}
        if cursor:
            req["cursor"] = cursor
        else:
            req["since"] = int(self.clock() - 600)
        res = await self._helper("ufw_blocks", **req)
        if res is None:
            return
        if not res.get("ok"):
            if "cursor" in str(res.get("error")):
                await asyncio.to_thread(self._set_cursor, "ufw_blocks", None)
            raise RuntimeError(res.get("error") or "UFW log unavailable")
        if res.get("cursor"):
            await asyncio.to_thread(self._set_cursor, "ufw_blocks", res["cursor"])
        now = self.clock()
        blocks = [b for b in (P.parse_ufw_block(x.get("msg", ""), float(x.get("ts") or 0))
                              for x in res.get("entries") or []) if b]
        for b in blocks:
            self._blocks.append(b)
            if P.unicast_to(b, set()):
                src = self._block_sources.setdefault(b["src"], {"ip": b["src"], "count": 0, "ports": set(), "last": 0})
                src["count"] += 1
                if len(src["ports"]) < 200 and b["dpt"] is not None:
                    src["ports"].add(b["dpt"])
                src["last"] = max(src["last"], b["ts"])
        for ip in [ip for ip, v in self._block_sources.items() if v["last"] < now - 86400]:
            del self._block_sources[ip]
        s = self.settings()
        window = s["portscan_window_s"]
        while self._blocks and self._blocks[0]["ts"] < now - max(window, 600):
            self._blocks.popleft()
        if not blocks:
            return
        for scan in P.port_scans(list(self._blocks), set(), s["portscan_ports"], window,
                                 P.parse_networks(s["ignore_networks"])):
            await self._event("port_scan", "warning", "Port scan terdeteksi",
                              f"{scan['ip']} mencoba {scan['ports']} port berbeda dalam {window} detik "
                              f"(diblokir UFW): {', '.join(map(str, scan['sample_ports'][:10]))}",
                              category="security.ports", ip=scan["ip"], dedup=f"scan:{scan['ip']}", detail=scan)

    # ------------------------------------------------------------ processes
    async def check_processes(self) -> None:
        s = self.settings()
        procs = await asyncio.to_thread(self.proc.sample, self.clock())
        measured = [p for p in procs if p["cpu"] is not None]
        top = sorted(measured, key=lambda p: -p["cpu"])[:10]
        self.state["top_processes"] = top
        self.state["top_memory"] = sorted(procs, key=lambda p: -p["rss"])[:10]
        heavy = {p["pid"]: p for p in measured if p["cpu"] >= s["heavy_cpu_percent"]}
        self._heavy = {pid: self._heavy.get(pid, 0) + 1 for pid in heavy}
        for pid, n in self._heavy.items():
            if n == s["heavy_samples"]:
                p = heavy[pid]
                await self._event("heavy_process", "warning", f"Proses berat: {p['comm']}",
                                  f"{p['comm']} (pid {pid}) memakai {p['cpu']:.0f}% CPU selama "
                                  f"{n * FAST_INTERVAL // 60} menit", category="security.network",
                                  dedup=f"heavy:{p['comm']}", detail={"pid": pid, "comm": p["comm"], "cpu": p["cpu"]})

    # ------------------------------------------------------------ UFW / Fail2ban / sshd
    async def check_ufw(self) -> None:
        res = await self._helper("ufw")
        if res is None or not res.get("ok"):
            sj = self.state.get("status_json") or {}
            state = (sj.get("services") or {}).get("ufw")
            self.state["ufw"] = {"active": None if state is None else state == "active", "rules": [], "default": None,
                                 "logging": None, "source": "status.json" if state else None,
                                 "error": None if res is None else res.get("error")}
            if state == "inactive":
                await self._ufw_inactive()
            return
        u = P.parse_ufw_status(res.get("verbose") or "", res.get("numbered") or "")
        u["source"] = "helper"
        self.state["ufw"] = u
        if u["active"] is False:
            await self._ufw_inactive()
            u["changed"] = False
            return                              # an inactive UFW lists no rules: not a "rules changed" event
        rules_hash = hashlib.sha256(json.dumps(u["rules"], sort_keys=True).encode()).hexdigest()
        b = await asyncio.to_thread(self._baseline)
        if not b.get("ufw_rules_hash"):
            b["ufw_rules_hash"] = rules_hash
            b["ufw_rules"] = u["rules"]
            await asyncio.to_thread(self._save_baseline, b)
        elif b["ufw_rules_hash"] != rules_hash and f"ufw:{rules_hash}" not in (b.get("alerted") or []):
            b.setdefault("alerted", []).append(f"ufw:{rules_hash}")
            await asyncio.to_thread(self._save_baseline, b)
            await self._event("ufw_rules_changed", "warning", "Aturan firewall UFW berubah",
                              f"{len(u['rules'])} aturan sekarang (baseline {len(b.get('ufw_rules') or [])}). "
                              "Terima sebagai baseline di halaman Keamanan Server bila perubahan ini disengaja.",
                              category="security.firewall", dedup="ufw-rules", covered=True)
        u["changed"] = b.get("ufw_rules_hash") != rules_hash

    async def _ufw_inactive(self) -> None:
        await self._event("ufw_inactive", "critical", "Firewall UFW tidak aktif",
                          "UFW berstatus inactive: semua port yang mendengarkan dapat dijangkau dari jaringan",
                          category="security.firewall", dedup="ufw-inactive", covered=True)

    async def check_fail2ban(self) -> None:
        res = await self._helper("fail2ban")
        sj = self.state.get("status_json") or {}
        service = (sj.get("services") or {}).get("fail2ban.service")
        if res is None or not res.get("ok"):
            self.state["fail2ban"] = {"active": None if service is None else service == "active", "jails": {},
                                      "banned": sj.get("fail2ban_banned") or [], "source": "status.json" if service else None,
                                      "error": None if res is None else res.get("error")}
        else:
            jails = {}
            for name, info in (res.get("jails") or {}).items():
                j = P.parse_fail2ban_jail(info.get("status") or "")
                j["ignoreip"] = P.parse_ignoreip(info.get("ignoreip") or "")
                for k in ("maxretry", "bantime", "findtime"):
                    j[k] = str(info.get(k) or "")[:20] or None
                j["error"] = info.get("error")
                jails[str(name)[:64]] = j
            self.state["fail2ban"] = {"active": True, "jails": jails, "source": "helper",
                                      "banned": sorted({ip for j in jails.values() for ip in j["banned"]})}
        if self.state["fail2ban"]["active"] is False or service == "failed":
            await self._event("fail2ban_down", "warning", "Fail2ban tidak berjalan",
                              "Fail2ban tidak aktif: brute-force SSH tidak diblokir otomatis",
                              category="security.firewall", dedup="f2b-down", covered=True)
        # ban history
        since = self._cursors().get("f2b_since") or int(self.clock() - 7 * 86400)
        log_res = await self._helper("fail2ban_log", since=int(since))
        if log_res and log_res.get("ok"):
            items = [x for x in (P.parse_fail2ban_line(line) for line in log_res.get("lines") or []) if x]
            new = await asyncio.to_thread(self._store_bans, items)
            if items:
                await asyncio.to_thread(self._set_cursor, "f2b_since", int(max(i["ts"] for i in items)))
            first = self._cursors().get("f2b_seen")
            if not first:
                await asyncio.to_thread(self._set_cursor, "f2b_seen", True)
                return
            for b in new:
                if b["action"] == "ban":
                    await self._event("fail2ban_ban", "warning", f"Fail2ban memblokir {b['ip']}",
                                      f"IP {b['ip']} diblokir oleh jail {b['jail']}", category="security.firewall",
                                      ip=b["ip"], dedup=f"f2b-ban:{b['ip']}", covered=True, detail={"jail": b["jail"]})

    def _store_bans(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        new = []
        with self.db.transaction() as conn:
            for i in items:
                cur = conn.execute("INSERT OR IGNORE INTO serversec_bans(ts, jail, ip, action) VALUES (?,?,?,?)",
                                   (i["ts"], i["jail"], i["ip"], i["action"]))
                if cur.rowcount:
                    new.append(i)
        return new

    async def check_sshd(self) -> None:
        res = await self._helper("sshd")
        if res and res.get("ok"):
            self.state["sshd"] = {k: str(v)[:300] for k, v in (res.get("effective") or {}).items()}
            self.state["sshd_source"] = "sshd -T (helper)"
            return
        eff = await asyncio.to_thread(self._sshd_from_files)
        self.state["sshd"] = eff or None
        self.state["sshd_source"] = "file konfigurasi (tanpa helper)" if eff else None

    def _sshd_from_files(self) -> dict[str, str]:
        """First value wins, like sshd. Includes of sshd_config.d are followed (readable files only)."""
        eff: dict[str, str] = {}

        def read(path: str, depth: int = 0) -> None:
            text = self.local.read_text(path)
            if text is None or depth > 3:
                return
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                k, _, v = line.replace("=", " ", 1).partition(" ")
                k, v = k.lower(), v.strip()
                if k == "match":
                    return                         # Match blocks apply conditionally: stop at the first one
                if k == "include":
                    import glob as _glob
                    for pat in v.split():
                        pat = pat if pat.startswith("/") else f"/etc/ssh/{pat}"
                        for p in sorted(_glob.glob(pat)):
                            read(p, depth + 1)
                elif k in nexus_sec.SSHD_KEYS and k not in eff:
                    eff[k] = v.lower() if k not in ("allowusers", "allowgroups", "authenticationmethods") else v
        read("/etc/ssh/sshd_config")
        return eff

    async def check_sudo(self) -> None:
        cursor = self._cursors().get("sudo")
        req: dict[str, Any] = {"limit": 2000}
        if cursor:
            req["cursor"] = cursor
        else:
            req["since"] = int(self.clock() - 86400)
        res = await self._helper("sudo_journal", **req)
        if res is None:
            return
        if not res.get("ok"):
            if "cursor" in str(res.get("error")):
                await asyncio.to_thread(self._set_cursor, "sudo", None)
            raise RuntimeError(res.get("error") or "sudo journal unavailable")
        if res.get("cursor"):
            await asyncio.to_thread(self._set_cursor, "sudo", res["cursor"])
        for e in (res.get("entries") or [])[-200:]:
            user = str(e.get("user") or "?")[:32]
            if e.get("kind") == "command":
                await asyncio.to_thread(self.db.execute,
                                        "INSERT INTO serversec_events(ts, kind, severity, title, detail) VALUES (?,?,?,?,?)",
                                        (float(e.get("ts") or self.clock()), "admin", "info",
                                         f"sudo: {user} → {e.get('runas') or 'root'}: {e.get('command') or '?'}",
                                         json.dumps({"user": user, "runas": e.get("runas"), "command": e.get("command"),
                                                     "tty": e.get("tty")})))
            elif cursor:                           # failures: alert only for new lines
                what = {"incorrect_password": "password sudo salah", "not_in_sudoers": "user tidak ada di sudoers",
                        "auth_failure": "autentikasi sudo gagal"}.get(e.get("kind"), "sudo gagal")
                await self._event("sudo_failure", "warning", "Percobaan sudo gagal", f"{user}: {what}",
                                  category="security.integrity", dedup=f"sudo-fail:{user}",
                                  detail={"user": user, "kind": e.get("kind")})

    # ------------------------------------------------------------ integrity
    async def check_files(self) -> None:
        res = await self._helper("files")
        if res and res.get("ok"):
            files, source = res.get("files") or {}, "helper"
        else:
            files, source = await asyncio.to_thread(self.local.files), "local"
        b = await asyncio.to_thread(self._baseline)
        base = b.get("files")
        comparable = {p: i for p, i in files.items() if isinstance(i, dict) and "error" not in i}
        if not base or b.get("files_source") != source:
            # first run (or the helper appeared / disappeared): a new baseline, not a flood of "changes"
            b["files"] = {p: _fingerprint(i) for p, i in comparable.items() if not i.get("missing")}
            b["files_source"] = source
            b["files_at"] = self.clock()
            await asyncio.to_thread(self._save_baseline, b)
            base = b["files"]
        changes = []
        for p, i in comparable.items():
            fp = _fingerprint(i)
            old = base.get(p)
            if i.get("missing"):
                if old:
                    changes.append({"path": p, "change": "removed"})
            elif old is None:
                changes.append({"path": p, "change": "added"})
            elif old != fp:
                what = [k for k in ("sha256", "mode", "uid", "gid", "link") if old.get(k) != fp.get(k)]
                changes.append({"path": p, "change": "modified", "fields": what})
        for p in base:
            if p not in files:
                changes.append({"path": p, "change": "removed"})
        self.state["integrity"] = {"changes": changes, "checked_at": self.clock(), "source": source,
                                   "files": len(comparable), "unreadable": len(files) - len(comparable),
                                   "baseline_at": b.get("files_at")}
        alerted = set(b.get("alerted") or [])
        fresh = []
        for c in changes:
            key = f"file:{c['path']}:{c['change']}:{(comparable.get(c['path']) or {}).get('sha256')}"
            if key not in alerted:
                fresh.append(c)
                b.setdefault("alerted", []).append(key)
        if not fresh:
            return
        await asyncio.to_thread(self._save_baseline, b)
        for c in fresh[:20]:
            critical = c["path"].startswith(CRITICAL_FILES)
            label = {"added": "file baru", "removed": "file dihapus", "modified": "file berubah"}[c["change"]]
            await self._event("file_changed", "critical" if critical else "warning",
                              f"Integritas: {label} {c['path']}",
                              f"{c['path']}: {label}" + (f" ({', '.join(c.get('fields') or [])})" if c.get("fields") else ""),
                              category="security.integrity", dedup=f"file:{c['path']}",
                              covered=c["path"].startswith(COVERED_PREFIXES), detail=c)

    async def check_identity(self) -> None:
        passwd = await asyncio.to_thread(self.local.read_text, "/etc/passwd")
        group = await asyncio.to_thread(self.local.read_text, "/etc/group")
        if passwd is None or group is None:
            raise RuntimeError("/etc/passwd or /etc/group is not readable")
        users = P.parse_passwd(passwd)
        admins = P.parse_group_members(group)
        b = await asyncio.to_thread(self._baseline)
        if "users" not in b:
            b["users"] = {u: {"uid": i["uid"], "shell": i["shell"]} for u, i in users.items()}
            b["admin_groups"] = admins
            await asyncio.to_thread(self._save_baseline, b)
        changes = []
        for u, i in users.items():
            old = b["users"].get(u)
            if old is None:
                sev = "critical" if i["uid"] == 0 else ("warning" if P.login_shell(i["shell"]) else "info")
                changes.append((sev, f"user:add:{u}:{i['uid']}", f"User baru: {u}",
                                f"{u} (uid {i['uid']}, shell {i['shell']})"))
            elif i["uid"] == 0 and old["uid"] != 0:
                changes.append(("critical", f"user:uid0:{u}", f"User {u} sekarang uid 0", "hak root penuh"))
            elif P.login_shell(i["shell"]) and not P.login_shell(old["shell"]):
                changes.append(("warning", f"user:shell:{u}:{i['shell']}", f"User {u} kini bisa login",
                                f"shell {old['shell']} → {i['shell']}"))
        for u in b["users"]:
            if u not in users:
                changes.append(("info", f"user:del:{u}", f"User dihapus: {u}", u))
        for g, members in admins.items():
            old = set((b.get("admin_groups") or {}).get(g, []))
            for m in sorted(set(members) - old):
                changes.append(("critical", f"group:{g}:+{m}", f"{m} ditambahkan ke grup {g}",
                                f"{m} kini punya hak administrator (grup {g})"))
            for m in sorted(old - set(members)):
                changes.append(("info", f"group:{g}:-{m}", f"{m} dikeluarkan dari grup {g}", f"grup {g}"))
        self.state["identity"] = {"changes": [{"severity": s, "title": t, "message": m} for s, _, t, m in changes],
                                  "users": len(users), "login_users": sum(P.login_shell(i["shell"]) for i in users.values()),
                                  "admins": admins, "checked_at": self.clock()}
        alerted = set(b.get("alerted") or [])
        fresh = [c for c in changes if c[1] not in alerted]
        if not fresh:
            return
        b.setdefault("alerted", []).extend(c[1] for c in fresh)
        await asyncio.to_thread(self._save_baseline, b)
        for sev, key, title, msg in fresh[:20]:
            await self._event("identity_changed", sev, title, msg, category="security.integrity", dedup=key,
                              covered=key.startswith("group:"))

    async def check_audit(self) -> None:
        since = self._cursors().get("audit_since") or int(self.clock() - 3600)
        res = await self._helper("audit", since=int(since))
        if res is None or not res.get("ok"):
            self.state["audit"] = {"installed": False if res is not None else None,
                                   "error": None if res is None else res.get("error")}
            return
        now = int(self.clock())
        counts, alerts = {}, []
        for key, text in (res.get("keys") or {}).items():
            if isinstance(text, dict):
                counts[key] = {"error": text.get("error")}
                continue
            rows = P.parse_ausearch_csv(text)
            counts[key] = len(rows)
            for r in rows[-20:]:
                await asyncio.to_thread(self.db.execute,
                                        "INSERT INTO serversec_events(ts, kind, severity, title, detail) VALUES (?,?,?,?,?)",
                                        (self.clock(), "audit", "info", f"auditd {key}: {r.get('action') or r.get('event_kind') or '?'} "
                                         f"{r.get('obj_primary') or ''}"[:200], json.dumps(r)[:4000]))
            if rows and key in AUDIT_ALERT_KEYS:
                alerts.append((key, len(rows)))
        self.state["audit"] = {"installed": True, "since": since, "counts": counts, "checked_at": now}
        await asyncio.to_thread(self._set_cursor, "audit_since", now)
        if self._cursors().get("audit_seen"):
            for key, n in alerts:
                await self._event("audit_hit", "warning", f"auditd: aktivitas {key}",
                                  f"{n} kejadian tercatat oleh aturan {key} sejak pemeriksaan terakhir",
                                  category="security.integrity", dedup=f"audit:{key}", detail={"key": key, "count": n})
        else:
            await asyncio.to_thread(self._set_cursor, "audit_seen", True)

    async def check_aide(self) -> None:
        res = await self._helper("aide")
        if res is None or not res.get("ok"):
            self.state["aide"] = {"installed": False if res is not None else None,
                                  "error": None if res is None else res.get("error")}
            return
        summary = P.parse_aide(res.get("text") or "")
        summary.update({"installed": True, "report_time": res.get("mtime")})
        self.state["aide"] = summary
        last = self._cursors().get("aide_mtime")
        if res.get("mtime") and res["mtime"] != last:
            await asyncio.to_thread(self._set_cursor, "aide_mtime", res["mtime"])
            total = summary["added"] + summary["removed"] + summary["changed"]
            if not summary["clean"] and total:
                await self._event("aide_changes", "warning", "AIDE menemukan perubahan file",
                                  f"{summary['added']} ditambah, {summary['removed']} dihapus, {summary['changed']} "
                                  "berubah sejak database AIDE dibuat", category="security.integrity", dedup="aide",
                                  detail={"paths": summary["paths"][:20]})

    # ------------------------------------------------------------ baseline acceptance (admin action)
    async def accept_baseline(self, what: str) -> dict[str, Any]:
        """Make the current state the new reference. Changes NEXUS data only, never the server."""
        if what not in ("ports", "files", "identity", "ufw", "all"):
            raise ServerSecurityError("unknown baseline")
        async with self._lock:
            b = await asyncio.to_thread(self._baseline)
            done = []
            if what in ("ports", "all"):
                await asyncio.to_thread(self.db.execute, "UPDATE serversec_ports SET known=1 WHERE closed_at IS NULL")
                done.append("ports")
            if what in ("files", "all"):
                b.pop("files", None)
                b["alerted"] = [a for a in b.get("alerted") or [] if not a.startswith("file:")]
                done.append("files")
            if what in ("identity", "all"):
                b.pop("users", None)
                b.pop("admin_groups", None)
                b["alerted"] = [a for a in b.get("alerted") or [] if not a.startswith(("user:", "group:"))]
                done.append("identity")
            if what in ("ufw", "all"):
                b.pop("ufw_rules_hash", None)
                b.pop("ufw_rules", None)
                b["alerted"] = [a for a in b.get("alerted") or [] if not a.startswith("ufw:")]
                done.append("ufw")
            await asyncio.to_thread(self._save_baseline, b)
        # rebuild immediately so the dashboard reflects the new reference
        if what in ("files", "identity", "all"):
            await self.integrity_cycle()
        if what in ("ufw", "all"):
            async with self._lock:
                await self._step("ufw", self.check_ufw)
        return {"accepted": done}

    # ------------------------------------------------------------ read API
    def overview(self) -> dict[str, Any]:
        now = self.clock()
        q = self.db.query_one
        day = now - 86400
        ssh = q("SELECT SUM(kind='success') AS ok, SUM(kind IN ('failed','invalid_user','not_allowed','preauth_closed',"
                "'max_auth')) AS failed, COUNT(DISTINCT CASE WHEN kind!='success' THEN ip END) AS ips "
                "FROM serversec_ssh_events WHERE ts >= ?", (day,)) or {}
        ev = {r["severity"]: r["n"] for r in self.db.query(
            "SELECT severity, COUNT(*) AS n FROM serversec_events WHERE ts >= ? AND kind NOT IN ('admin','audit') "
            "GROUP BY severity", (day,))}
        bf = q("SELECT COUNT(*) AS n FROM serversec_events WHERE kind='ssh_bruteforce' AND ts >= ?", (day,))
        scans = q("SELECT COUNT(*) AS n FROM serversec_events WHERE kind='port_scan' AND ts >= ?", (day,))
        ports = self.ports()
        open_ports = [p for p in ports if p["state"] == "OPEN"]
        f2b = self.state.get("fail2ban") or {}
        ufw = self.state.get("ufw") or {}
        level = "ok"
        if ev.get("critical") or ufw.get("active") is False:
            level = "critical"
        elif ev.get("warning") or self.state["integrity"]["changes"] or f2b.get("active") is False:
            level = "warning"
        sj = self.state.get("status_json")
        return {
            "level": level, "time": now,
            "helper": self.state["helper"],
            "nexus_security": {"present": sj is not None, "fresh": self.status_json_fresh(),
                               "age": sj.get("age") if sj else None, "ssh_profile": sj.get("ssh_profile") if sj else None,
                               "services": sj.get("services") if sj else {}, "last24h": sj.get("last24h") if sj else {},
                               "tailscale": sj.get("tailscale") if sj else None},
            "ssh": {"success_24h": int(ssh.get("ok") or 0), "failed_24h": int(ssh.get("failed") or 0),
                    "failed_ips_24h": int(ssh.get("ips") or 0), "bruteforce_24h": (bf or {}).get("n", 0)},
            "ports": {"listening": len([p for p in ports if p["state"] != "CLOSED"]), "open": len(open_ports),
                      "new": len([p for p in ports if not p["known"] and p["state"] != "CLOSED"]),
                      "scans_24h": (scans or {}).get("n", 0)},
            "firewall": {"ufw_active": ufw.get("active"), "ufw_rules": len(ufw.get("rules") or []),
                         "ufw_changed": bool(ufw.get("changed")), "ufw_source": ufw.get("source"),
                         "fail2ban_active": f2b.get("active"), "banned_now": len(f2b.get("banned") or []),
                         "fail2ban_source": f2b.get("source")},
            "events_24h": {"critical": ev.get("critical", 0), "warning": ev.get("warning", 0), "info": ev.get("info", 0)},
            "integrity": {"changes": len(self.state["integrity"]["changes"]) + len(self.state["identity"].get("changes") or []),
                          "checked_at": self.state["integrity"]["checked_at"],
                          "auditd": (self.state.get("audit") or {}).get("installed"),
                          "aide": (self.state.get("aide") or {}).get("installed")},
            "connections": self.state.get("connections") or {},
            "errors": self.state["errors"], "last_run": self.state["last_run"],
        }

    def ports(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM serversec_ports ORDER BY closed_at IS NOT NULL, port, proto")
        out = []
        for r in rows:
            r = dict(r)
            r["known"] = bool(r["known"])
            r["service"] = P.service_name(r["port"], r["process"])
            r["state"] = "CLOSED" if r["closed_at"] else self._exposure({**r, "local_ip": r["address"],
                                                                          "local_port": r["port"]})
            out.append(r)
        return out

    def ssh_events(self, limit: int = 200, kind: str | None = None) -> list[dict[str, Any]]:
        if kind == "failed":
            where, args = f"kind IN ({','.join('?' * len(P.FAILURE_KINDS))})", tuple(sorted(P.FAILURE_KINDS))
        elif kind:
            where, args = "kind = ?", (kind,)
        else:
            where, args = "kind != 'penalty'", ()
        rows = self.db.query(f"SELECT * FROM serversec_ssh_events WHERE {where} ORDER BY ts DESC LIMIT ?", (*args, limit))
        for r in rows:
            r["invalid_user"] = bool(r["invalid_user"])
        return rows

    def suspicious_ips(self, hours: int = 24) -> list[dict[str, Any]]:
        since = self.clock() - hours * 3600
        out: dict[str, dict[str, Any]] = {}

        def row(ip: str) -> dict[str, Any]:
            return out.setdefault(ip, {"ip": ip, "ssh_failures": 0, "users": [], "blocked_packets": 0, "ports_probed": 0,
                                       "banned": False, "scan": False, "bruteforce": False, "last": 0.0,
                                       "public": P.is_public(ip)})
        rows = self.db.query("SELECT * FROM serversec_ssh_events WHERE ts >= ? AND kind IN "
                             f"({','.join('?' * len(P.FAILURE_KINDS))})", (since, *sorted(P.FAILURE_KINDS)))
        for ip, a in P.failure_attempts([{**r, "invalid_user": bool(r["invalid_user"])} for r in rows]).items():
            x = row(ip)
            x["ssh_failures"], x["users"], x["last"] = a["count"], sorted(a["users"])[:10], max(x["last"], a["last"])
        for ip, v in self._block_sources.items():
            if v["last"] >= since:
                x = row(ip)
                x["blocked_packets"], x["ports_probed"], x["last"] = v["count"], len(v["ports"]), max(x["last"], v["last"])
        for r in self.db.query("SELECT ip, kind, MAX(ts) AS ts FROM serversec_events WHERE ts >= ? AND ip IS NOT NULL "
                               "AND kind IN ('port_scan','ssh_bruteforce') GROUP BY ip, kind", (since,)):
            x = row(r["ip"])
            x["scan" if r["kind"] == "port_scan" else "bruteforce"] = True
            x["last"] = max(x["last"], r["ts"])
        for ip in (self.state.get("fail2ban") or {}).get("banned") or []:
            row(ip)["banned"] = True
        for x in out.values():
            x["score"] = (x["ssh_failures"] * 3 + min(x["ports_probed"], 100) * 2 + min(x["blocked_packets"], 100)
                          + (50 if x["bruteforce"] else 0) + (40 if x["scan"] else 0))
        return sorted(out.values(), key=lambda x: -x["score"])[:100]

    def bans(self, limit: int = 200) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM serversec_bans WHERE action != 'found' ORDER BY ts DESC LIMIT ?", (limit,))

    def events(self, limit: int = 200, kind: str | None = None, severity: str | None = None,
               before: float | None = None) -> list[dict[str, Any]]:
        where, args = ["1=1"], []
        if kind == "admin":
            where.append("kind IN ('admin','audit','sudo_failure','identity_changed')")
        elif kind:
            where.append("kind = ?")
            args.append(kind)
        else:
            where.append("kind NOT IN ('admin','audit')")
        if severity:
            where.append("severity = ?")
            args.append(severity)
        if before:
            where.append("ts < ?")
            args.append(before)
        rows = self.db.query(f"SELECT * FROM serversec_events WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?",
                             (*args, limit))
        for r in rows:
            try:
                r["detail"] = json.loads(r["detail"] or "{}")
            except ValueError:
                r["detail"] = {}
        return rows

    def connection_history(self, hours: int = 24) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM serversec_conn_samples WHERE ts >= ? ORDER BY ts",
                             (self.clock() - hours * 3600,))

    def firewall(self) -> dict[str, Any]:
        return {"ufw": self.state.get("ufw"), "fail2ban": self.state.get("fail2ban")}

    def integrity(self) -> dict[str, Any]:
        return {"files": self.state["integrity"], "identity": self.state["identity"],
                "audit": self.state.get("audit"), "aide": self.state.get("aide")}

    def processes(self) -> dict[str, Any]:
        return {"cpu": self.state.get("top_processes") or [], "memory": self.state.get("top_memory") or []}

    def hardening(self) -> dict[str, Any]:
        return {"items": hardening_checklist(self.state, self.ports()), "source": self.state.get("sshd_source")}


# ----------------------------------------------------------------------------- hardening checklist
NS = "/opt/nexus-security/scripts"


def hardening_checklist(state: dict[str, Any], ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pass/fail/unknown per recommendation, with the command that fixes it. Nothing is executed by NEXUS."""
    sshd = state.get("sshd") or {}
    ufw = state.get("ufw") or {}
    f2b = state.get("fail2ban") or {}
    helper = (state.get("helper") or {}).get("available")
    items: list[dict[str, Any]] = []

    def add(key: str, title: str, ok: bool | None, value: Any, fix: str, why: str, risk: str = "sedang") -> None:
        items.append({"key": key, "title": title, "status": "unknown" if ok is None else ("pass" if ok else "fail"),
                      "value": value, "fix": fix, "why": why, "risk": risk})

    def sv(k: str) -> str | None:
        return sshd.get(k)

    ssh_fix = f"sudo {NS}/apply_ssh.sh final   # validasi sshd -t, backup, auto-rollback; lalu {NS}/confirm.sh"
    add("root_login", "Login root lewat SSH dimatikan", None if sv("permitrootlogin") is None else sv("permitrootlogin") == "no",
        sv("permitrootlogin"), ssh_fix, "Penyerang selalu mencoba user root lebih dulu.", "rendah")
    add("password_auth", "Login password dimatikan (SSH key saja)",
        None if sv("passwordauthentication") is None else sv("passwordauthentication") == "no",
        sv("passwordauthentication"), ssh_fix, "Password bisa ditebak lewat brute-force; SSH key tidak.",
        "tinggi bila belum ada SSH key yang bisa login")
    add("kbd_auth", "Keyboard-interactive dimatikan",
        None if sv("kbdinteractiveauthentication") is None else sv("kbdinteractiveauthentication") == "no",
        sv("kbdinteractiveauthentication"), ssh_fix, "Jalur password kedua lewat PAM.")
    add("pubkey", "Autentikasi SSH key aktif", None if sv("pubkeyauthentication") is None else sv("pubkeyauthentication") == "yes",
        sv("pubkeyauthentication"), ssh_fix, "Metode login yang aman.", "rendah")
    add("empty_pw", "Password kosong ditolak", None if sv("permitemptypasswords") is None else sv("permitemptypasswords") == "no",
        sv("permitemptypasswords"), ssh_fix, "Akun tanpa password tidak boleh bisa login.", "rendah")
    mat = sv("maxauthtries")
    add("max_auth", "MaxAuthTries ≤ 4", None if mat is None or not mat.isdigit() else int(mat) <= 4, mat, ssh_fix,
        "Membatasi tebakan per koneksi.", "rendah")
    lgt = sv("logingracetime")
    add("grace", "LoginGraceTime ≤ 60 detik", None if lgt is None or not lgt.isdigit() else int(lgt) <= 60, lgt, ssh_fix,
        "Koneksi yang tidak login segera diputus.", "rendah")
    add("x11", "X11 forwarding dimatikan", None if sv("x11forwarding") is None else sv("x11forwarding") == "no",
        sv("x11forwarding"), ssh_fix, "Mengurangi permukaan serangan.", "rendah")
    allow = sv("allowusers") or sv("allowgroups")
    add("allow_users", "Hanya user tertentu yang boleh SSH (AllowUsers/AllowGroups)",
        None if not sshd else bool(allow), "diatur" if allow else "tidak diatur", ssh_fix,
        "Akun layanan atau akun baru tidak otomatis bisa login lewat SSH.", "sedang")
    loglevel = sv("loglevel")
    add("loglevel", "LogLevel VERBOSE (fingerprint key dicatat)", None if loglevel is None else loglevel.upper() == "VERBOSE",
        loglevel, ssh_fix, "Fingerprint key setiap login tercatat untuk audit.", "rendah")
    ssh_ports = [p for p in ports if p["port"] == 22 and p["proto"] == "tcp" and p["state"] != "CLOSED"]
    ssh_public = [p for p in ssh_ports if p["state"] == "OPEN"]
    unknown = not ports or not ufw or any(p["state"] == "LISTENING" for p in ssh_ports)
    add("ssh_exposed", "Port SSH tidak terbuka ke jaringan (hanya lewat VPN/tailnet)",
        None if unknown and not ssh_public else not ssh_public,
        "terbuka" if ssh_public else ("belum diketahui (aturan UFW butuh helper)" if unknown else "tertutup/diblokir"),
        f"sudo {NS}/apply_firewall.sh final   # 10 menit auto-rollback; lalu {NS}/confirm.sh",
        "Port 22 yang terbuka ke Internet/LAN menarik brute-force.", "tinggi bila tidak ada jalur VPN/console")
    add("ufw_active", "Firewall UFW aktif", ufw.get("active"), "aktif" if ufw.get("active") else ufw.get("active"),
        f"sudo {NS}/apply_firewall.sh transition", "Tanpa firewall semua port yang mendengarkan dapat dijangkau.", "tinggi")
    default = ufw.get("default") or ""
    add("ufw_default", "UFW default menolak koneksi masuk", None if not default else "deny (incoming)" in default
        or "reject (incoming)" in default, default or None, f"sudo {NS}/apply_firewall.sh transition",
        "Hanya port yang diizinkan eksplisit yang terbuka.", "tinggi")
    add("fail2ban", "Fail2ban aktif", f2b.get("active"), "aktif" if f2b.get("active") else f2b.get("active"),
        "sudo /opt/nexus-security/install.sh base", "Memblokir IP setelah beberapa kali gagal login.", "rendah")
    jails = f2b.get("jails") or {}
    add("f2b_sshd", "Jail Fail2ban sshd aktif", None if not jails else "sshd" in jails,
        ", ".join(sorted(jails)) or None, "sudo /opt/nexus-security/install.sh base", "Jail yang memantau log SSH.", "rendah")
    audit = state.get("audit") or {}
    add("auditd", "auditd terpasang (jejak perubahan file & perintah admin)", audit.get("installed"),
        "terpasang" if audit.get("installed") else audit.get("error"),
        "sudo /opt/nexus-network/nexus/scripts/install-auditd-aide.sh --plan   # lalu --apply",
        "Mencatat siapa mengubah file sensitif.", "rendah")
    aide = state.get("aide") or {}
    add("aide", "AIDE terpasang (pemeriksa integritas file harian)", aide.get("installed"),
        "terpasang" if aide.get("installed") else aide.get("error"),
        "sudo /opt/nexus-network/nexus/scripts/install-auditd-aide.sh --plan   # lalu --apply",
        "Mendeteksi file sistem yang diganti.", "rendah")
    add("helper", "Helper baca-saja nexus-sec terpasang", bool(helper), "terpasang" if helper else "belum",
        "sudo /opt/nexus-network/nexus/scripts/install-security-helper.sh",
        "Tanpa helper, NEXUS tidak bisa membaca log SSH, status UFW/Fail2ban dan nama proses per port.", "rendah")
    return items


# ----------------------------------------------------------------------------- utilities
def _fingerprint(info: dict[str, Any]) -> dict[str, Any]:
    return {k: info.get(k) for k in ("sha256", "mode", "uid", "gid", "link") if info.get(k) is not None}


def _parse_time(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str) or not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z"):
        try:
            from datetime import datetime
            return datetime.strptime(value, fmt).timestamp()
        except ValueError:
            continue
    try:
        return time.mktime(time.strptime(value[:19], "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None


def _ephemeral_range() -> tuple[int, int]:
    try:
        lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(lo), int(hi)
    except (OSError, ValueError):
        return 32768, 60999
