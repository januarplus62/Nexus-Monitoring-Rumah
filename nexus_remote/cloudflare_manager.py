"""Cloudflare Tunnel adapter (observation layer).

Cloudflare Tunnel publishes the NEXUS dashboard/API over HTTPS; it is NOT a
VPN and never carries RTSP or the database. Readiness is measured from
cloudflared's own metrics endpoint (/ready -> readyConnections), and, when a
public hostname is configured, by an HTTPS request through Cloudflare.

When NEXUS manages the connector itself (config `managed`), process state,
restarts and the ingress rules come from the supervisor
(nexus_remote/cloudflare_tunnel.py). Access protection is reported from the
origin policy and verified from outside: an unauthenticated request to the
public hostname must be stopped by Cloudflare Access.
"""
from __future__ import annotations

from pathlib import Path

import time

import httpx

from core.commands import CommandNotFound
from nexus_remote.base import (DISCONNECTED, ERROR, FAIL, NOT_CONFIGURED, PASS, WARNING, AdapterStatus, DependencyInfo,
                               RemoteAdapter, TestResult, summarize)
from nexus_remote.cloudflare_tunnel import check_ingress
from nexus_remote.connection_health import resolve
from core.http import client as http_client

CONFIG_PATHS = (Path("/etc/cloudflared/config.yml"), Path("/etc/cloudflared/config.yaml"),
                Path.home() / ".cloudflared" / "config.yml", Path.home() / ".cloudflared" / "config.yaml")
METRICS_PORTS = range(20241, 20246)   # cloudflared's default metrics port range


class CloudflareAdapter(RemoteAdapter):
    method = "cloudflare"
    title = "Cloudflare Tunnel"
    full_network = False
    official_docs = "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/"

    async def dependencies(self) -> DependencyInfo:
        try:
            ver = (await self.run("cloudflared", "--version", timeout=5, check=False)).stdout.strip().splitlines()
        except CommandNotFound:
            return DependencyInfo(False, notes=["cloudflared is not installed"])
        r = await self.run("systemctl", "is-active", "cloudflared", timeout=5, check=False)
        return DependencyInfo(True, "cloudflared", ver[0] if ver else None, "cloudflared", r.stdout.strip() == "active")

    async def _running(self) -> bool:
        try:
            r = await self.run("pgrep", "-x", "cloudflared", timeout=5, check=False)
        except CommandNotFound:
            return False
        return r.returncode == 0

    async def _ready(self) -> TestResult:
        sup = self.context.get("cloudflared")
        if self.config.get("metrics_url"):
            urls = [self.config["metrics_url"]]
        elif self.config.get("managed") is True and sup is not None:
            urls = [f"http://{sup.metrics}"]
        else:
            urls = [f"http://127.0.0.1:{p}" for p in METRICS_PORTS]
        async with http_client(timeout=2) as c:
            for base in urls:
                try:
                    r = await c.get(base.rstrip("/") + "/ready")
                except httpx.HTTPError:
                    continue
                try:
                    n = int(r.json().get("readyConnections", 0))
                except (ValueError, AttributeError):
                    n = 0
                return TestResult("edge_connections", PASS if n > 0 else FAIL,
                                  "tunnel connections to the Cloudflare edge", "readyConnections > 0",
                                  f"readyConnections = {n}", evidence=f"{base}/ready -> {r.status_code} {r.text[:120]}")
        return TestResult("edge_connections", FAIL, "tunnel connections to the Cloudflare edge", "readyConnections > 0",
                          "metrics endpoint not reachable",
                          recommendation="run cloudflared with --metrics 127.0.0.1:20241 or set metrics_url")

    def _origin(self) -> str | None:
        cf = self.context.get("cloudflare_listen")
        return f"http://{cf[0]}:{cf[1]}" if cf else None

    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = AdapterStatus(self.method, ERROR)
        deps = await self.dependencies()
        if not deps.installed:
            st.state, st.error = NOT_CONFIGURED, "cloudflared is not installed"
            return st
        sup = self.context.get("cloudflared")
        managed = self.config.get("managed") is True
        configs = [str(p) for p in CONFIG_PATHS if p.exists()]
        hostname = self.config.get("hostname")
        sup_status = sup.status() if sup is not None else None
        running = sup_status["running"] if managed and sup_status else await self._running()
        st.details = {"version": deps.version, "service_active": deps.service_active, "process_running": running,
                      "managed_by_nexus": managed, "config_files": configs, "hostname": hostname,
                      "origin": self._origin(), "full_network": False,
                      "access": self._access_summary(),
                      "note": "dashboard/API publishing only; not a VPN; RTSP and the database are never exposed"}
        if managed and sup_status:
            st.details["connector"] = {k: sup_status[k] for k in ("pid", "started_at", "restarts", "last_exit",
                                                                  "last_error", "next_start")}
            st.details["ingress"] = sup_status["ingress"]
            st.details["log"] = sup_status["log"]
        if not running and not configs and not hostname and not deps.service_active and not managed:
            st.state, st.error = NOT_CONFIGURED, "cloudflared installed but no tunnel is configured or running"
            return st
        if managed and not self._origin():
            st.tests.append(TestResult("origin_listener", FAIL, "NEXUS origin listener for the tunnel", "configured",
                                       "proxy.cloudflare_listen is off",
                                       recommendation="set proxy.cloudflare_listen (e.g. 127.77.0.2:8000) in "
                                                      "config/nexus.yaml and restart NEXUS"))
        last_err = (sup_status or {}).get("last_error") if managed else None
        st.tests.append(TestResult("process", PASS if running else FAIL, "cloudflared process running", "running",
                                   "running" if running else "not running", error=last_err or "",
                                   recommendation="" if running else (
                                       "store a tunnel token and enable 'NEXUS manages the connector'" if managed
                                       else "start the cloudflared service or let NEXUS manage the connector")))
        if not running:
            st.state, st.error = DISCONNECTED, last_err or "cloudflared is not running"
            return st
        ready = await self._ready()
        st.tests.append(ready)
        st.authenticated = ready.status == PASS
        required = {"process", "edge_connections"}
        if managed:
            st.tests.append(self._ingress_test(sup_status))
            required.add("ingress")
        st.tests.append(self._access_test())
        if hostname:
            st.tests.append(await resolve(hostname))
            st.tests.append(await self._external(hostname))
            st.addresses = [hostname]
            required.add("external_https")
        else:
            st.tests.append(TestResult("external_https", WARNING, "public hostname answers through Cloudflare",
                                       "Access login or NEXUS", "no hostname configured in NEXUS",
                                       recommendation="set the tunnel's public hostname in the Cloudflare settings"))
        act = self.context.get("cloudflare_activity")
        if act is not None:
            recent = act.last_ts is not None and time.time() - act.last_ts <= 86400
            st.tests.append(TestResult("remote_request_seen", PASS if recent else WARNING,
                                       "a real request arrived through the tunnel (last 24 h)", "seen",
                                       f"last from {act.last_ip} ({act.last_login or 'no Access identity'})" if recent
                                       else "no request through the tunnel yet"))
        st.state = summarize(st.tests, required)
        if st.state != "CONNECTED":
            st.error = "; ".join(f"{t.name}: {t.actual}" for t in st.tests if t.name in required and t.status != PASS)
        return st

    def _access_summary(self) -> dict:
        return {"required": self.config.get("access_required", True) is not False,
                "team_domain": self.config.get("access_team_domain"),
                "aud_configured": bool(self.config.get("access_aud")),
                "camera_streams_allowed": self.config.get("allow_camera_streams") is True}

    def _access_test(self) -> TestResult:
        a = self._access_summary()
        configured = bool(a["team_domain"] and a["aud_configured"])
        if configured:
            return TestResult("access_protection", PASS, "Cloudflare Access verified by NEXUS at the origin",
                              "team domain + AUD set", f"tokens from {a['team_domain']} are verified (RS256, aud, exp)")
        if a["required"]:
            return TestResult("access_protection", WARNING, "Cloudflare Access verified by NEXUS at the origin",
                              "team domain + AUD set", "not configured: NEXUS refuses every tunnel request (fail closed)",
                              recommendation="create an Access application for the hostname and enter its team "
                                             "domain and AUD tag in NEXUS")
        return TestResult("access_protection", FAIL, "Cloudflare Access verified by NEXUS at the origin",
                          "team domain + AUD set", "disabled by the administrator: only the NEXUS login protects the "
                          "public hostname", recommendation="enable Cloudflare Access")

    def _ingress_test(self, sup_status: dict | None) -> TestResult:
        rules = (sup_status or {}).get("ingress")
        origin = self._origin()
        if rules is None:
            return TestResult("ingress", WARNING, "only the NEXUS origin is published", f"service = {origin}",
                              "ingress rules not received yet from Cloudflare",
                              recommendation="add a public hostname for this tunnel in the Cloudflare dashboard")
        if not origin:
            return TestResult("ingress", FAIL, "only the NEXUS origin is published", "origin listener configured",
                              "proxy.cloudflare_listen is off")
        problems = check_ingress(rules, origin)
        return TestResult("ingress", FAIL if problems else PASS, "only the NEXUS origin is published",
                          f"service = {origin}", "; ".join(problems) or
                          ", ".join(f"{r.get('hostname')} -> {r.get('service')}" for r in rules if r.get("hostname")),
                          recommendation="remove every other public hostname/service from this tunnel (never RTSP, "
                                         "SSH or the database)" if problems else "")

    async def _external(self, hostname: str) -> TestResult:
        """Unauthenticated request from outside: Access must stop it (redirect to the Access login)."""
        url = f"https://{hostname}/api/health"
        start = time.monotonic()
        try:
            async with http_client(timeout=8, follow_redirects=False) as c:
                r = await c.get(url)
        except httpx.HTTPError as exc:
            return TestResult("external_https", FAIL, "public hostname answers through Cloudflare",
                              "Access login or NEXUS", f"{type(exc).__name__}: {exc}"[:200])
        ms = round((time.monotonic() - start) * 1000, 1)
        loc = r.headers.get("location", "")
        if r.status_code in (301, 302, 303, 307) and "cloudflareaccess.com" in loc:
            return TestResult("external_https", PASS, "public hostname answers through Cloudflare",
                              "Access login or NEXUS", f"HTTP {r.status_code} -> Cloudflare Access login "
                              "(unauthenticated request stopped at the edge)", evidence=f"{url} -> {loc[:120]}",
                              duration_ms=ms)
        if r.status_code == 403 and "Cloudflare Access" in r.text:
            return TestResult("external_https", WARNING, "public hostname answers through Cloudflare",
                              "Access login or NEXUS", "tunnel works, but Cloudflare Access is not enforced at the edge; "
                              "NEXUS refused the request itself", duration_ms=ms,
                              recommendation="create a Cloudflare Access application for this hostname")
        if r.status_code == 200:
            return TestResult("external_https", WARNING, "public hostname answers through Cloudflare",
                              "Access login or NEXUS", "NEXUS answered without Cloudflare Access", duration_ms=ms,
                              recommendation="enable Cloudflare Access for this hostname")
        return TestResult("external_https", FAIL, "public hostname answers through Cloudflare", "Access login or NEXUS",
                          f"HTTP {r.status_code}" + (" (Cloudflare cannot reach the tunnel/origin)"
                                                     if r.status_code in (502, 503, 530) else ""), duration_ms=ms)

    def access_urls(self, status: AdapterStatus, port: int, scheme: str = "https", host: str = "127.0.0.1") -> list[str]:
        return [f"https://{h}" for h in status.addresses]

    def guide(self) -> list[str]:
        return [
            "Requires a domain managed by Cloudflare (free plan is sufficient; check current terms for your use).",
            "Create a tunnel in Cloudflare Zero Trust and install it as a service on Ubuntu (needs approval).",
            "Public hostname -> service http://127.77.0.2:8000 (NEXUS's tunnel origin listener, proxy.cloudflare_listen). "
            "Never publish RTSP (554), SSH or the database.",
            "Simplest: copy the tunnel token into NEXUS and enable 'NEXUS manages the connector' (runs cloudflared as "
            "the NEXUS user, no root). Alternative: install cloudflared as a system service (administrator).",
            "Protect the hostname with a Cloudflare Access application (email one-time PIN or IdP) and enter its team "
            "domain and AUD tag in NEXUS: NEXUS then verifies every Access token and refuses requests without one.",
            "Set the public hostname in NEXUS so the adapter can test it end to end.",
            "Cloudflare Tunnel gives dashboard/API access only; use Tailscale/ZeroTier/WireGuard for CCTV and the LAN.",
        ]
