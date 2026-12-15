"""Automatic recovery (engine module "recovery").

What it does, all inside the NEXUS process and without root:
* Module watchdog: a module that failed to start/restart is restarted with exponential backoff,
  at most `max_attempts` times; then it gives up and raises a critical notification.
* Job watchdog: a scheduler loop that died is revived; a job failing repeatedly raises an alert
  (the scheduler already backs off its retries) and a recovery alert when it succeeds again.
* Server checks: database read+write, event-loop lag, and an HTTP health check against NEXUS's
  own listener (API Health Check).
* Network recovery: when the router becomes reachable again, the scans that depend on it
  (devices, Wi-Fi, CCTV, remote access) run immediately ("sinkronisasi setelah koneksi kembali").
  When a remote method drops, it is re-tested with backoff; cloudflared (if NEXUS manages it) is
  restarted by its own supervisor. System daemons (tailscaled, zerotier-one, wg-quick) are not
  restarted by NEXUS: that needs root and belongs to systemd/the administrator.
* systemd integration: READY=1 and WATCHDOG=1 via $NOTIFY_SOCKET (only when it is set), sent only
  while the database and the HTTP API are healthy, so systemd can restart a hung NEXUS
  (restart limits: StartLimitBurst in scripts/systemd/nexus.service.in).
Every action is written to recovery_events and logged.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import time
from typing import Any, Callable

import httpx

from core.event_manager import Event
from core.http import client as http_client

log = logging.getLogger("nexus.recovery")

WATCHDOG_INTERVAL = 30
JOB_FAILING_AFTER = 3
API_FAILURES_ALERT = 3
LOOP_LAG_ALERT = 2.0
RESYNC_JOBS = ("network_scan", "ping_monitor", "wifi_monitor", "camera_check", "remote_manager")
REMOTE_RECHECK = (15, 30, 60, 120, 300)


def sd_notify(message: str) -> bool:
    """Send a datagram to systemd's notify socket. No-op (False) when not started by systemd."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            s.sendall(message.encode())
        return True
    except OSError as exc:
        log.warning("sd_notify failed: %s", exc)
        return False


class RecoveryManager:
    name = "recovery"

    def __init__(self, db, api_url: str | None = None, max_attempts: int = 5, base_delay: float = 30.0,
                 interval: float = WATCHDOG_INTERVAL, clock: Callable[[], float] = time.time,
                 transport: httpx.AsyncBaseTransport | None = None, instance_id: str | None = None) -> None:
        self.db = db
        self.api_url = api_url
        self.instance_id = instance_id
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.interval = interval
        self.clock = clock
        self.transport = transport
        self.engine = None
        self._unsubs: list[Callable[[], None]] = []
        self.modules: dict[str, dict[str, Any]] = {}       # per failed module: attempts, next_at, gave_up
        self._job_alerted: set[str] = set()
        self.api = {"url": api_url, "ok": None, "failures": 0, "ever_ok": False, "last_ok": None, "last_error": None,
                    "alerted": False}
        self.database = {"ok": None, "last_error": None, "alerted": False, "last_ok": None}
        self.loop = {"max_lag_s": 0.0, "last_lag_s": 0.0}
        self._lag_task: asyncio.Task | None = None
        self._remote_tasks: dict[str, asyncio.Task] = {}
        self._gateway_down_since: float | None = None
        self.systemd = {"notify_socket": bool(os.environ.get("NOTIFY_SOCKET")), "ready_sent": False,
                        "last_watchdog": None}
        self.last_pass: float | None = None

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.engine = engine
        if not self._unsubs:
            self._unsubs = [engine.events.subscribe("network.gateway_down", self._on_gateway_down),
                            engine.events.subscribe("network.gateway_up", self._on_gateway_up),
                            engine.events.subscribe("remote.disconnected", self._on_remote_down),
                            engine.events.subscribe("remote.connected", self._on_remote_up)]
        if not engine.scheduler.has_job("recovery_watchdog"):
            engine.scheduler.add_job("recovery_watchdog", self.watchdog, self.interval, timeout=60)
        if self._lag_task is None or self._lag_task.done():
            self._lag_task = asyncio.create_task(self._lag_monitor(), name="recovery:loop-lag")
        if sd_notify("READY=1\nSTATUS=NEXUS running"):
            self.systemd["ready_sent"] = True

    async def stop(self) -> None:
        for u in self._unsubs:
            u()
        self._unsubs = []
        tasks = [t for t in [self._lag_task, *self._remote_tasks.values()] if t]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._lag_task = None
        self._remote_tasks.clear()
        sd_notify("STOPPING=1")
        self.engine = None

    # ------------------------------------------------------------ helpers
    def _record_sync(self, target: str, action: str, result: str, attempt: int | None = None,
                     detail: dict[str, Any] | None = None) -> None:
        self.db.execute("INSERT INTO recovery_events (ts, target, action, result, attempt, detail) VALUES (?,?,?,?,?,?)",
                        (self.clock(), target[:64], action[:64], result, attempt, json.dumps(detail or {}, default=str)))

    async def _record(self, target: str, action: str, result: str, attempt: int | None = None,
                      detail: dict[str, Any] | None = None) -> None:
        log.log(logging.WARNING if result in ("failed", "gave_up", "detected") else logging.INFO,
                "recovery %s %s: %s", action, target, result, extra={"ctx": {"attempt": attempt, **(detail or {})}})
        try:
            await asyncio.to_thread(self._record_sync, target, action, result, attempt, detail)
        except Exception:
            log.exception("could not write recovery event")

    async def _publish(self, topic: str, payload: dict[str, Any]) -> None:
        if self.engine:
            await self.engine.events.publish(topic, payload)

    # ------------------------------------------------------------ watchdog pass
    async def watchdog(self) -> dict[str, Any]:
        engine = self.engine
        if engine is None:
            return {}
        await self._check_modules()
        await self._check_jobs()
        db_ok = await self._check_database()
        api_ok = await self._check_api()
        lag = self.loop["max_lag_s"]
        self.loop["max_lag_s"] = 0.0
        if lag >= LOOP_LAG_ALERT:
            await self._record("event_loop", "lag", "detected", detail={"lag_s": round(lag, 2)})
            await self._publish("recovery.loop_lag", {"target": "event_loop", "lag_s": round(lag, 2)})
        self.last_pass = self.clock()
        if db_ok and api_ok is not False and sd_notify("WATCHDOG=1"):
            self.systemd["last_watchdog"] = self.last_pass
        return self.status()

    async def _check_modules(self) -> None:
        engine = self.engine
        states = engine.module_status()
        now = self.clock()
        for name, st in states.items():
            if name == self.name:
                continue
            info = self.modules.get(name)
            if st["state"] != "failed":
                if info and not info.get("gave_up"):
                    self.modules.pop(name, None)
                continue
            if info is None:
                info = self.modules[name] = {"attempts": 0, "next_at": now, "gave_up": False,
                                             "error": st.get("error"), "since": now}
                await self._record(name, "module_failed", "detected", detail={"error": st.get("error")})
                await self._publish("recovery.module_failed", {"target": name, "error": st.get("error")})
            if info["gave_up"] or now < info["next_at"]:
                continue
            info["attempts"] += 1
            result = await engine.restart_module(name)
            if result["state"] == "running":
                await self._record(name, "restart_module", "ok", info["attempts"])
                await self._publish("recovery.module_restarted", {"target": name, "attempt": info["attempts"]})
                self.modules.pop(name, None)
                continue
            info["error"] = result.get("error")
            if info["attempts"] >= self.max_attempts:
                info["gave_up"] = True
                await self._record(name, "restart_module", "gave_up", info["attempts"], {"error": info["error"]})
                await self._publish("recovery.gave_up", {"target": name, "attempt": info["attempts"],
                                                         "error": info["error"]})
            else:
                info["next_at"] = now + self.base_delay * 2 ** (info["attempts"] - 1)
                await self._record(name, "restart_module", "failed", info["attempts"], {"error": info["error"]})

    async def restart_module(self, name: str) -> dict[str, Any]:
        """Manual restart from the dashboard: resets the attempt counter."""
        engine = self.engine
        if engine is None or name not in engine.module_names() or name == self.name:
            raise KeyError(name)
        result = await engine.restart_module(name)
        ok = result["state"] == "running"
        await self._record(name, "manual_restart", "ok" if ok else "failed", detail={"error": result.get("error")})
        if ok:
            self.modules.pop(name, None)
        else:
            self.modules[name] = {"attempts": 0, "next_at": self.clock() + self.base_delay, "gave_up": False,
                                  "error": result.get("error"), "since": self.clock()}
        return result

    async def _check_jobs(self) -> None:
        sched = self.engine.scheduler
        for name in sched.dead_jobs():
            if sched.revive(name):
                await self._record(f"job:{name}", "revive_job", "ok")
                await self._publish("recovery.module_restarted", {"target": f"job:{name}", "attempt": 1})
        for job in sched.status():
            name = job["name"]
            if job["consecutive_failures"] >= JOB_FAILING_AFTER and name not in self._job_alerted:
                self._job_alerted.add(name)
                await self._record(f"job:{name}", "job_failing", "detected",
                                   detail={"failures": job["consecutive_failures"], "error": job["last_error"]})
                await self._publish("recovery.job_failing", {"target": name, "failures": job["consecutive_failures"],
                                                             "error": job["last_error"]})
            elif job["consecutive_failures"] == 0 and name in self._job_alerted:
                self._job_alerted.discard(name)
                await self._record(f"job:{name}", "job_failing", "recovered")
                await self._publish("recovery.job_recovered", {"target": name})

    def _db_probe(self) -> None:
        self.db.query_one("SELECT MAX(version) FROM schema_migrations")
        self.db.execute("INSERT INTO system_settings(key, value, updated_at) VALUES ('recovery.heartbeat', ?, ?)"
                        " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                        (json.dumps(self.clock()), self.clock()))

    async def _check_database(self) -> bool:
        try:
            await asyncio.wait_for(asyncio.to_thread(self._db_probe), timeout=20)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:300]
            self.database.update(ok=False, last_error=err)
            if not self.database["alerted"]:
                self.database["alerted"] = True
                log.error("database check failed: %s", err)
                await self._publish("recovery.database_error", {"target": "database", "error": err})
            return False
        if self.database["alerted"]:
            self.database["alerted"] = False
            await self._record("database", "database_check", "recovered")
            await self._publish("recovery.database_recovered", {"target": "database"})
        self.database.update(ok=True, last_error=None, last_ok=self.clock())
        return True

    async def _check_api(self) -> bool | None:
        """None when no URL is configured. Alerts only after the API had answered at least once
        (a test client without a listener is not an outage)."""
        if not self.api_url:
            return None
        a = self.api
        try:
            async with http_client(timeout=10, transport=self.transport) as client:
                r = await client.get(self.api_url, headers={"User-Agent": "NEXUS-recovery"})
            ok = r.status_code == 200
            err = None if ok else f"HTTP {r.status_code}"
            if ok and self.instance_id and r.headers.get("x-nexus-instance") != self.instance_id:
                ok, err = False, "another process answers on this address (not this NEXUS instance)"
        except httpx.HTTPError as exc:
            ok, err = False, f"{type(exc).__name__}: {exc}"[:300]
        if ok:
            if a["alerted"]:
                await self._record("api", "api_check", "recovered")
                await self._publish("recovery.api_recovered", {"target": self.api_url})
            a.update(ok=True, failures=0, ever_ok=True, last_ok=self.clock(), last_error=None, alerted=False)
            return True
        a.update(ok=False, failures=a["failures"] + 1, last_error=err)
        if a["ever_ok"] and a["failures"] >= API_FAILURES_ALERT and not a["alerted"]:
            a["alerted"] = True
            await self._record("api", "api_check", "detected", detail={"failures": a["failures"], "error": err})
            await self._publish("recovery.api_unreachable", {"target": self.api_url, "failures": a["failures"],
                                                             "error": err})
        return False if a["ever_ok"] else None

    async def _lag_monitor(self) -> None:
        while True:
            start = time.monotonic()
            await asyncio.sleep(1.0)
            lag = max(0.0, time.monotonic() - start - 1.0)
            self.loop["last_lag_s"] = round(lag, 3)
            self.loop["max_lag_s"] = max(self.loop["max_lag_s"], lag)

    # ------------------------------------------------------------ network recovery
    async def _on_gateway_down(self, event: Event) -> None:
        if self._gateway_down_since is None:
            self._gateway_down_since = event.ts
            await self._record("router", "gateway_down", "detected", detail={"ip": event.payload.get("ip")})

    async def _on_gateway_up(self, event: Event) -> None:
        since, self._gateway_down_since = self._gateway_down_since, None
        if since is None or self.engine is None:
            return
        triggered = [j for j in RESYNC_JOBS if self.engine.scheduler.trigger(j)]
        outage = round(event.ts - since)
        await self._record("router", "resync", "ok", detail={"jobs": triggered, "outage_s": outage})
        await self._publish("recovery.sync", {"target": "Router", "jobs": triggered, "outage_s": outage})

    async def _on_remote_down(self, event: Event) -> None:
        method = str(event.payload.get("method") or "")
        if event.payload.get("from") == "NOT CONFIGURED" or not method:
            return
        task = self._remote_tasks.get(method)
        if task and not task.done():
            return
        await self._record(f"remote:{method}", "disconnected", "detected", detail={"error": event.payload.get("error")})
        self._remote_tasks[method] = asyncio.create_task(self._recheck_remote(method), name=f"recovery:{method}")

    async def _recheck_remote(self, method: str) -> None:
        """Re-test a dropped method sooner than the normal check interval (the adapter test is the reconnect probe;
        NEXUS-managed cloudflared restarts itself)."""
        for attempt, delay in enumerate(REMOTE_RECHECK, 1):
            await asyncio.sleep(delay)
            engine = self.engine
            if engine is None:
                return
            rm = engine.module("remote_manager") if "remote_manager" in engine.module_names() else None
            st = getattr(rm, "latest", {}).get(method) if rm else None
            if st is not None and st.state in ("CONNECTED", "DEGRADED"):
                return
            engine.scheduler.trigger("remote_manager")
            await self._record(f"remote:{method}", "recheck", "ok", attempt)
        await self._record(f"remote:{method}", "recheck", "gave_up", len(REMOTE_RECHECK),
                           detail={"note": "still down; normal check interval continues"})

    async def _on_remote_up(self, event: Event) -> None:
        method = str(event.payload.get("method") or "")
        task = self._remote_tasks.pop(method, None)
        if task and not task.done():
            task.cancel()
        if event.payload.get("from") in ("DISCONNECTED", "ERROR", "DEGRADED"):
            await self._record(f"remote:{method}", "reconnected", "recovered", detail={"from": event.payload.get("from")})

    # ------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        engine = self.engine
        jobs = engine.scheduler.status() if engine else []
        return {
            "last_pass": self.last_pass,
            "interval_s": self.interval,
            "max_attempts": self.max_attempts,
            "modules": engine.module_status() if engine else {},
            "recovering": {k: {kk: v for kk, v in i.items()} for k, i in self.modules.items()},
            "failing_jobs": [j["name"] for j in jobs if j["consecutive_failures"] >= JOB_FAILING_AFTER],
            "jobs": [{k: j[k] for k in ("name", "consecutive_failures", "last_error", "last_success", "active", "revived")}
                     for j in jobs],
            "api": {k: v for k, v in self.api.items() if k != "alerted"},
            "database": {k: v for k, v in self.database.items() if k != "alerted"},
            "event_loop": dict(self.loop),
            "gateway_down_since": self._gateway_down_since,
            "remote_rechecks": sorted(m for m, t in self._remote_tasks.items() if not t.done()),
            "systemd": dict(self.systemd),
        }

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM recovery_events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),))
        for r in rows:
            try:
                r["detail"] = json.loads(r["detail"] or "{}")
            except ValueError:
                r["detail"] = {}
        return rows
