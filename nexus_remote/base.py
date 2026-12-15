"""Common types for remote-access adapters.

Each method (Tailscale, ZeroTier, WireGuard, Cloudflare Tunnel, Direct HTTPS)
has its own adapter module. In this base layer an adapter only *observes*:
dependency check, real status, real connectivity tests, access URLs and a
setup guide. Actions that change system or VPN configuration are separate,
explicit, administrator-approved operations added per adapter.

Status values (specification §9F):
  CONNECTED       real communication test succeeded
  DEGRADED        configured and partly working (some tests fail)
  DISCONNECTED    configured but not connected
  NOT CONFIGURED  not installed / not set up
  ERROR           status could not be determined (command failure etc.)
"""
from __future__ import annotations

import abc
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from core.commands import CommandResult, run_command

CONNECTED, DEGRADED, DISCONNECTED, NOT_CONFIGURED, ERROR = (
    "CONNECTED", "DEGRADED", "DISCONNECTED", "NOT CONFIGURED", "ERROR")
STATES = (CONNECTED, DEGRADED, DISCONNECTED, NOT_CONFIGURED, ERROR)
PASS, FAIL, WARNING, TEST_NOT_CONFIGURED = "PASS", "FAIL", "WARNING", "NOT CONFIGURED"

Runner = Callable[..., Awaitable[CommandResult]]


@dataclass
class TestResult:
    __test__ = False  # not a pytest test class
    name: str
    status: str
    description: str = ""
    expected: str = ""
    actual: str = ""
    error: str = ""
    evidence: str = ""
    recommendation: str = ""
    duration_ms: float | None = None
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class DependencyInfo:
    installed: bool
    binary: str | None = None
    version: str | None = None
    service: str | None = None          # systemd unit or daemon name
    service_active: bool | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class AdapterStatus:
    method: str
    state: str
    authenticated: bool = False          # logged in / authorized with its control plane
    addresses: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    tests: list[TestResult] = field(default_factory=list)
    error: str | None = None
    latency_ms: float | None = None
    checked_at: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["tests"] = [t.as_dict() for t in self.tests]
        return d


def summarize(tests: list[TestResult], required: set[str]) -> str:
    """CONNECTED if all required tests pass; DEGRADED if some pass; DISCONNECTED if none of them pass."""
    req = [t for t in tests if t.name in required]
    if not req:
        return NOT_CONFIGURED
    passed = [t for t in req if t.status == PASS]
    if len(passed) == len(req):
        return CONNECTED
    return DEGRADED if passed else DISCONNECTED


class RemoteAdapter(abc.ABC):
    method: str = ""
    title: str = ""
    full_network: bool = True            # VPN reaching the LAN vs dashboard/API only
    official_docs: str = ""

    def __init__(self, runner: Runner | None = None, config: dict[str, Any] | None = None,
                 context: dict[str, Any] | None = None) -> None:
        self.run = runner or run_command
        self.config = config or {}
        self.context = context or {}     # runtime facts from NEXUS (proxy socket, proxy activity)

    @abc.abstractmethod
    async def dependencies(self) -> DependencyInfo: ...

    @abc.abstractmethod
    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        """Observe the real state and run the connectivity tests. Must not change configuration."""

    @abc.abstractmethod
    def guide(self) -> list[str]:
        """Step-by-step setup guide for an administrator."""

    def access_urls(self, status: AdapterStatus, port: int, scheme: str = "http", host: str = "127.0.0.1") -> list[str]:
        """URLs only for addresses NEXUS really listens on: its own VPN listeners, or any address when the
        main listener covers it (bound to 0.0.0.0 / that address)."""
        from nexus_remote.connection_health import bind_covers
        listen = {str(a): int(p) for a, p in self.context.get("vpn_listen") or []}
        out = []
        for a in status.addresses:
            if a in listen:
                out.append(f"{scheme}://{a}:{listen[a]}")
            elif bind_covers(host, a):
                out.append(f"{scheme}://[{a}]:{port}" if ":" in a else f"{scheme}://{a}:{port}")
        return out
