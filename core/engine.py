"""NEXUS Core Engine: owns settings, event bus, scheduler and module lifecycle.

Modules register with `register_module`. A module failing to start is marked
as failed and logged; it never prevents the other modules (in particular local
monitoring) from running.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Protocol

from config import Settings
from core.event_manager import EventManager
from core.scheduler import Scheduler
from core.system_health import SystemHealth
from database.database import Database
from database.models import SettingsRepo

log = logging.getLogger("nexus.engine")

MAINTENANCE_INTERVAL = 3600          # check hourly
BACKUP_INTERVAL = 20 * 3600          # back up at most ~daily (survives frequent restarts)


class Module(Protocol):
    name: str

    async def start(self, engine: "NexusEngine") -> None: ...
    async def stop(self) -> None: ...


class NexusEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.events = EventManager()
        self.scheduler = Scheduler()
        self.health = SystemHealth(settings.data_dir)
        self.db = Database(settings.db_path)
        self.app_settings = SettingsRepo(self.db)
        self.latest_health: dict[str, Any] | None = None
        self._modules: dict[str, Module] = {}
        self._module_state: dict[str, dict[str, Any]] = {}
        self.started_at: float | None = None
        self.running = False

    def register_module(self, module: Module) -> None:
        if module.name in self._modules:
            raise ValueError(f"module already registered: {module.name}")
        self._modules[module.name] = module
        self._module_state[module.name] = {"state": "registered", "error": None}

    def module(self, name: str) -> Module:
        return self._modules[name]

    async def _collect_health(self) -> None:
        snap = self.health.snapshot()
        self.latest_health = snap
        await self.events.publish("system.health", snap)

    def _maintenance_sync(self) -> dict[str, Any]:
        result: dict[str, Any] = {"backup": None}
        last = self.app_settings.get("maintenance.last_backup", 0)
        if time.time() - float(last) >= BACKUP_INTERVAL:
            path = self.db.backup(self.settings.backup_dir, keep=self.settings.backup_keep)
            self.app_settings.set("maintenance.last_backup", time.time())
            result["backup"] = str(path)
        result["purged"] = self.db.purge_old(self.settings.retention_days)
        return result

    async def _maintenance(self) -> None:
        result = await asyncio.to_thread(self._maintenance_sync)
        await self.events.publish("system.maintenance", result)

    async def start(self) -> None:
        if self.running:
            return
        self.settings.ensure_dirs()
        # The database is a hard dependency: fail fast if it cannot be migrated.
        applied = await asyncio.to_thread(self.db.migrate)
        if applied:
            log.info("migrations applied: %s", ", ".join(applied))
        self.health.cpu_percent()  # prime the CPU delta counter
        if not self.scheduler.has_job("system_health"):
            self.scheduler.add_job("system_health", self._collect_health, self.settings.health_interval, timeout=10)
            self.scheduler.add_job("db_maintenance", self._maintenance, MAINTENANCE_INTERVAL, timeout=600)
        for name, module in self._modules.items():
            try:
                await module.start(self)
                self._module_state[name] = {"state": "running", "error": None}
                log.info("module started: %s", name)
            except Exception as exc:
                self._module_state[name] = {"state": "failed", "error": f"{type(exc).__name__}: {exc}"}
                log.exception("module failed to start: %s", name)
        await self.scheduler.start()
        self.started_at = time.time()
        self.running = True
        await self.events.publish("system.started", {"modules": self.module_status()})

    async def stop(self) -> None:
        if not self.running:
            return
        await self.scheduler.stop()
        for name, module in reversed(list(self._modules.items())):
            if self._module_state[name]["state"] != "running":
                continue
            try:
                await module.stop()
                self._module_state[name]["state"] = "stopped"
            except Exception as exc:
                self._module_state[name] = {"state": "failed", "error": f"{type(exc).__name__}: {exc}"}
                log.exception("module failed to stop: %s", name)
        self.running = False
        log.info("engine stopped")

    async def restart_module(self, name: str) -> dict[str, Any]:
        """Stop (if running) and start one module again; other modules are not touched."""
        module = self._modules[name]
        if self._module_state[name]["state"] == "running":
            try:
                await module.stop()
            except Exception:
                log.exception("module failed to stop before restart: %s", name)
        try:
            await module.start(self)
            self._module_state[name] = {"state": "running", "error": None, "restarted_at": time.time()}
            log.info("module restarted: %s", name)
        except Exception as exc:
            self._module_state[name] = {"state": "failed", "error": f"{type(exc).__name__}: {exc}"}
            log.exception("module failed to restart: %s", name)
        return dict(self._module_state[name])

    def module_names(self) -> list[str]:
        return list(self._modules)

    def module_status(self) -> dict[str, dict[str, Any]]:
        return {k: dict(v) for k, v in self._module_state.items()}

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "started_at": self.started_at,
            "modules": self.module_status(),
            "jobs": self.scheduler.status(),
            "event_handler_errors": self.events.handler_errors,
        }
