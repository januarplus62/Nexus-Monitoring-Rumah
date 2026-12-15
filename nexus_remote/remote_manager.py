"""Multi Remote Access Engine.

Runs every adapter (Tailscale, ZeroTier, WireGuard, Cloudflare Tunnel, Direct
HTTPS) independently: a failing or hanging adapter never affects the others or
local monitoring. Results are persisted (remote_connections, remote_events,
remote_devices) and published as events.

Connection selection is advisory. NEXUS reports which enabled method is
currently usable (lowest priority number with state CONNECTED, then DEGRADED)
and its access URLs; it never logs in, joins networks or switches a client's
VPN by itself. Every method keeps its own authentication, and the NEXUS login
is always required on top of it.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from database.database import Database
from database.models import SettingsRepo
from nexus_remote.base import (CONNECTED, DEGRADED, ERROR, NOT_CONFIGURED, STATES, AdapterStatus, RemoteAdapter,
                               Runner, TestResult)
from nexus_remote.cloudflare_manager import CloudflareAdapter
from nexus_remote.connection_health import internet_status
from nexus_remote.https_manager import HttpsAdapter
from nexus_remote.tailscale_manager import TailscaleAdapter
from nexus_remote.wireguard_manager import WireGuardAdapter
from nexus_remote.zerotier_manager import ZeroTierAdapter
from security.cf_access import AccessError, valid_aud, valid_team_domain

log = logging.getLogger("nexus.remote")

METHODS = ("tailscale", "zerotier", "wireguard", "cloudflare", "https")
ADAPTERS: dict[str, type[RemoteAdapter]] = {
    "tailscale": TailscaleAdapter, "zerotier": ZeroTierAdapter, "wireguard": WireGuardAdapter,
    "cloudflare": CloudflareAdapter, "https": HttpsAdapter,
}
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class RemoteConfigError(ValueError):
    pass


def validate_config(method: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """Validate the non-secret per-method settings. Secrets never go here (SecretStore only)."""
    if not isinstance(cfg, dict):
        raise RemoteConfigError("config must be an object")
    allowed = {
        "tailscale": {"socket"},
        "zerotier": {"network_id", "central_edition"},
        "wireguard": {"interface"},
        "cloudflare": {"hostname", "metrics_url", "managed", "access_team_domain", "access_aud", "access_required",
                       "allow_camera_streams"},
        "https": {"public_url", "cert_file", "key_file", "local_tls_port"},
    }[method]
    unknown = set(cfg) - allowed
    if unknown:
        raise RemoteConfigError(f"unknown {method} option(s): {', '.join(sorted(unknown))}")
    out: dict[str, Any] = {}
    for key, value in cfg.items():
        if value is None or value == "":
            continue
        if key in ("managed", "access_required", "allow_camera_streams"):
            if not isinstance(value, bool):
                raise RemoteConfigError(f"{key} must be true or false")
        elif key == "central_edition":
            if value not in ("legacy", "new"):
                raise RemoteConfigError("central_edition must be 'legacy' or 'new'")
        elif key == "access_team_domain":
            try:
                value = valid_team_domain(str(value))
            except AccessError as exc:
                raise RemoteConfigError(str(exc)) from None
        elif key == "access_aud":
            try:
                value = valid_aud(str(value))
            except AccessError as exc:
                raise RemoteConfigError(str(exc)) from None
        elif key == "socket":
            if not (Path(str(value)).is_absolute() and str(value).endswith(".sock")):
                raise RemoteConfigError("socket must be an absolute path to a tailscaled .sock file")
            from nexus_remote.tailscale_manager import is_system_socket
            if is_system_socket(str(value)):
                raise RemoteConfigError("the system tailscaled is not managed by NEXUS; use NEXUS's own instance")
            value = str(value)
        elif key == "network_id":
            if not re.fullmatch(r"[0-9a-f]{16}", str(value)):
                raise RemoteConfigError("network_id must be 16 lowercase hex characters")
        elif key == "interface":
            if not IFNAME_RE.fullmatch(str(value)):
                raise RemoteConfigError("invalid interface name")
        elif key == "hostname":
            value = str(value).lower().rstrip(".")
            if not HOSTNAME_RE.fullmatch(value):
                raise RemoteConfigError("hostname must be a fully qualified DNS name")
        elif key == "metrics_url":
            u = urlparse(str(value))
            if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1") or not u.port:
                raise RemoteConfigError("metrics_url must be http://127.0.0.1:<port> (local only)")
        elif key == "public_url":
            u = urlparse(str(value))
            if u.scheme != "https" or not u.hostname:
                raise RemoteConfigError("public_url must be an https:// URL")
        elif key in ("cert_file", "key_file"):
            if not Path(str(value)).is_absolute():
                raise RemoteConfigError(f"{key} must be an absolute path")
        elif key == "local_tls_port":
            try:
                value = int(value)
            except (TypeError, ValueError) as exc:
                raise RemoteConfigError("local_tls_port must be an integer") from exc
            if not 1 <= value <= 65535:
                raise RemoteConfigError("local_tls_port must be 1-65535")
        out[key] = value
    return out


def choose_active(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Pick the usable enabled method: CONNECTED first, then DEGRADED; lowest priority number wins."""
    for wanted in (CONNECTED, DEGRADED):
        cands = sorted((r for r in rows if r["enabled"] and r["status"] == wanted), key=lambda r: r["priority"])
        if cands:
            return cands[0]
    return None


class RemoteManager:
    name = "remote_manager"

    def __init__(self, db: Database, nexus_host: str, nexus_port: int, interval: float = 120.0,
                 adapter_timeout: float = 60.0, runner: Runner | None = None,
                 adapters: dict[str, RemoteAdapter] | None = None, context: dict[str, Any] | None = None) -> None:
        self.db = db
        self.nexus_host, self.nexus_port = nexus_host, nexus_port
        self.interval, self.adapter_timeout = interval, adapter_timeout
        self.runner = runner
        self._adapters = adapters
        self.context = context or {}
        self.latest: dict[str, AdapterStatus] = {}
        self.internet: TestResult | None = None
        self._locks = {m: asyncio.Lock() for m in METHODS}
        self._engine = None
        self._active: str | None = None

    # ------------------------------------------------------------------ setup
    def adapter(self, method: str) -> RemoteAdapter:
        if method not in METHODS:
            raise KeyError(method)
        if self._adapters and method in self._adapters:
            return self._adapters[method]
        row = self.db.query_one("SELECT config_json FROM remote_connections WHERE method = ?", (method,))
        cfg = json.loads(row["config_json"]) if row else {}
        return ADAPTERS[method](self.runner, cfg, self.context)

    async def start(self, engine) -> None:
        self._engine = engine
        self._active = SettingsRepo(self.db).get("remote.active_method")
        if self.interval > 0 and not engine.scheduler.has_job(self.name):  # 0 = manual checks only
            engine.scheduler.add_job(self.name, self.check_all, self.interval, timeout=self.adapter_timeout + 30)

    async def stop(self) -> None:
        pass

    async def _publish(self, topic: str, payload: dict[str, Any]) -> None:
        if self._engine is not None:
            await self._engine.events.publish(topic, payload)

    # ------------------------------------------------------------------ queries
    def connections(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM remote_connections ORDER BY priority, method")
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            d["config"] = json.loads(d.pop("config_json") or "{}")
            a = ADAPTERS[d["method"]]
            d["title"], d["full_network"], d["official_docs"] = a.title, a.full_network, a.official_docs
            st = self.latest.get(d["method"])
            d["live"] = st.as_dict() if st else None
            out.append(d)
        return out

    def connection(self, method: str) -> dict[str, Any]:
        for c in self.connections():
            if c["method"] == method:
                return c
        raise KeyError(method)

    def active(self) -> dict[str, Any]:
        rows = self.connections()
        chosen = choose_active(rows)
        result: dict[str, Any] = {"method": None, "status": None, "urls": [], "full_network": None,
                                  "local_monitoring": "independent of remote access",
                                  "internet": self.internet.as_dict() if self.internet else None}
        if chosen:
            st = self.latest.get(chosen["method"])
            a = self.adapter(chosen["method"])
            result.update(method=chosen["method"], title=chosen["title"], status=chosen["status"],
                          full_network=chosen["full_network"], latency_ms=chosen["latency_ms"],
                          urls=a.access_urls(st, self.nexus_port, host=self.nexus_host) if st else [])
        else:
            enabled = [r["method"] for r in rows if r["enabled"]]
            result["reason"] = ("no remote access method is enabled" if not enabled
                                else "no enabled method is currently connected")
        return result

    def events(self, method: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if method:
            rows = self.db.query("SELECT * FROM remote_events WHERE method = ? ORDER BY ts DESC, id DESC LIMIT ?",
                                 (method, limit))
        else:
            rows = self.db.query("SELECT * FROM remote_events ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def devices(self, method: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM remote_devices" + (" WHERE method = ?" if method else "") + " ORDER BY method, is_online DESC, name"
        return [dict(r) for r in self.db.query(q, (method,) if method else ())]

    async def dependencies(self) -> dict[str, Any]:
        res = await asyncio.gather(*(self.adapter(m).dependencies() for m in METHODS), return_exceptions=True)
        return {m: (r.as_dict() if not isinstance(r, BaseException) else {"installed": None, "error": str(r)})
                for m, r in zip(METHODS, res)}

    # ------------------------------------------------------------------ changes
    def update(self, method: str, enabled: bool | None = None, priority: int | None = None,
               config: dict[str, Any] | None = None) -> dict[str, Any]:
        if method not in METHODS:
            raise KeyError(method)
        sets, args = [], []
        if enabled is not None:
            sets.append("enabled = ?"); args.append(int(bool(enabled)))
        if priority is not None:
            if not 1 <= int(priority) <= 99:
                raise RemoteConfigError("priority must be 1-99")
            sets.append("priority = ?"); args.append(int(priority))
        if config is not None:
            sets.append("config_json = ?"); args.append(json.dumps(validate_config(method, config), sort_keys=True))
        if sets:
            sets.append("updated_at = ?"); args.append(time.time())
            self.db.execute(f"UPDATE remote_connections SET {', '.join(sets)} WHERE method = ?", (*args, method))
        return self.connection(method)

    def set_device_known(self, device_id: int, known: bool) -> dict[str, Any]:
        self.db.execute("UPDATE remote_devices SET is_known = ? WHERE id = ?", (int(known), device_id))
        row = self.db.query_one("SELECT * FROM remote_devices WHERE id = ?", (device_id,))
        if not row:
            raise KeyError(device_id)
        return dict(row)

    # ------------------------------------------------------------------ checks
    async def check(self, method: str) -> AdapterStatus:
        async with self._locks[method]:
            adapter = self.adapter(method)
            start = time.monotonic()
            try:
                st = await asyncio.wait_for(adapter.status(self.nexus_port, self.nexus_host), self.adapter_timeout)
            except asyncio.TimeoutError:
                st = AdapterStatus(method, ERROR, error=f"status check exceeded {self.adapter_timeout:.0f}s")
            except Exception as exc:  # isolate adapter bugs: one method never breaks the others
                log.exception("remote adapter %s failed", method)
                st = AdapterStatus(method, ERROR, error=f"{type(exc).__name__}: {exc}"[:300])
            if st.state not in STATES:
                st.state, st.error = ERROR, f"adapter returned invalid state {st.state!r}"
            st.details["check_ms"] = round((time.monotonic() - start) * 1000, 1)
            await asyncio.to_thread(self._persist, method, st)
            self.latest[method] = st
            return st

    async def check_all(self) -> dict[str, str]:
        self.internet = await internet_status()
        results = await asyncio.gather(*(self.check(m) for m in METHODS), return_exceptions=True)
        await self.refresh_active()
        return {m: (r.state if isinstance(r, AdapterStatus) else ERROR) for m, r in zip(METHODS, results)}

    def _persist(self, method: str, st: AdapterStatus) -> None:
        now = time.time()
        with self.db.transaction() as conn:
            prev = conn.execute("SELECT status FROM remote_connections WHERE method = ?", (method,)).fetchone()
            prev_status = prev["status"] if prev else None
            conn.execute(
                "UPDATE remote_connections SET status = ?, last_check = ?, last_error = ?, latency_ms = ?, "
                "last_success = CASE WHEN ? IN ('CONNECTED','DEGRADED') THEN ? ELSE last_success END, updated_at = ? "
                "WHERE method = ?",
                (st.state, now, st.error, st.latency_ms, st.state, now, now, method))
            if prev_status != st.state:
                conn.execute("INSERT INTO remote_events (ts, method, event, status, detail) VALUES (?, ?, ?, ?, ?)",
                             (now, method, "status_changed", st.state,
                              json.dumps({"from": prev_status, "error": st.error})))
            new_devices = self._sync_devices(conn, method, st, now)
        st.details["_status_changed_from"] = prev_status if prev_status != st.state else None
        st.details["_new_devices"] = new_devices

    @staticmethod
    def _device_list(conn, method: str, st: AdapterStatus) -> list[dict[str, Any]] | None:
        """Normalized {node_id, name, os, ip, online, authorized} per method, or None when unknown."""
        if method == "tailscale":
            peers = st.details.get("peers")
            if not isinstance(peers, list):
                return None
            return [{"node_id": str(p.get("node_id") or ""), "name": p.get("hostname"), "os": p.get("os"),
                     "ip": (p.get("ips") or [None])[0], "online": bool(p.get("online")), "authorized": None}
                    for p in peers]
        if method == "wireguard":
            peers = st.details.get("peers")
            if not isinstance(peers, list) or not st.details.get("handshake_readable"):
                return None
            names = {r["public_key"]: (r["name"], bool(r["enabled"]))
                     for r in conn.execute("SELECT public_key, name, enabled FROM wireguard_peers")}
            out = []
            for p in peers:
                name, enabled = names.get(p.get("public_key"), (None, None))
                age = p.get("handshake_age_s")
                out.append({"node_id": p.get("public_key") or "", "name": name or "(not managed by NEXUS)", "os": None,
                            "ip": ((p.get("allowed_ips") or [""])[0] or "").split("/")[0] or None,
                            "online": age is not None and age <= 180, "authorized": enabled})
            return out
        devices = st.details.get("devices")
        return devices if isinstance(devices, list) else None

    @classmethod
    def _sync_devices(cls, conn, method: str, st: AdapterStatus, now: float) -> list[dict[str, Any]]:
        devices = cls._device_list(conn, method, st)
        if devices is None:
            return []
        new = []
        seen = set()
        for p in devices:
            node = str(p.get("node_id") or "")
            if not node:
                continue
            seen.add(node)
            ip, online = p.get("ip"), bool(p.get("online"))
            auth = None if p.get("authorized") is None else int(bool(p["authorized"]))
            row = conn.execute("SELECT id FROM remote_devices WHERE method = ? AND node_id = ?", (method, node)).fetchone()
            if row:
                conn.execute("UPDATE remote_devices SET name = ?, os = ?, ip = ?, is_online = ?, authorized = ?, "
                             "last_seen = CASE WHEN ? THEN ? ELSE last_seen END WHERE id = ?",
                             (p.get("name"), p.get("os"), ip, int(online), auth, int(online), now, row["id"]))
            else:
                conn.execute("INSERT INTO remote_devices (method, node_id, name, os, ip, is_online, authorized, "
                             "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (method, node, p.get("name"), p.get("os"), ip, int(online), auth, now,
                              now if online else None))
                new.append({"node_id": node, "name": p.get("name"), "os": p.get("os"), "ip": ip})
        if seen:
            marks = ",".join("?" * len(seen))
            conn.execute(f"UPDATE remote_devices SET is_online = 0 WHERE method = ? AND node_id NOT IN ({marks})",
                         (method, *seen))
        for d in new:
            conn.execute("INSERT INTO remote_events (ts, method, event, status, detail) VALUES (?, ?, 'device_new', NULL, ?)",
                         (now, method, json.dumps(d)))
        return new

    async def refresh_active(self) -> None:
        for method, st in self.latest.items():
            prev = st.details.pop("_status_changed_from", None)
            new_devices = st.details.pop("_new_devices", [])
            if prev is not None:
                topic = {CONNECTED: "remote.connected", DEGRADED: "remote.degraded"}.get(st.state, "remote.disconnected")
                if st.state == NOT_CONFIGURED:
                    topic = "remote.not_configured"
                await self._publish(topic, {"method": method, "status": st.state, "from": prev, "error": st.error})
            for d in new_devices:
                await self._publish("remote.device_new", {"method": method, **d})
        chosen = choose_active(await asyncio.to_thread(self.connections))
        method = chosen["method"] if chosen else None
        if method != self._active:
            now = time.time()
            detail = json.dumps({"from": self._active, "to": method})
            await asyncio.to_thread(self.db.execute,
                                    "INSERT INTO remote_events (ts, method, event, status, detail) VALUES (?, ?, ?, ?, ?)",
                                    (now, method or self._active or "none", "active_changed",
                                     chosen["status"] if chosen else None, detail))
            await asyncio.to_thread(SettingsRepo(self.db).set, "remote.active_method", method)
            await self._publish("remote.active_changed", {"from": self._active, "to": method})
            log.info("remote access: active method %s -> %s", self._active, method)
            self._active = method

