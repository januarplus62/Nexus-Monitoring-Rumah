"""Real connectivity tests shared by all remote-access adapters."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time

import httpx

from nexus_remote.base import FAIL, PASS, TEST_NOT_CONFIGURED, WARNING, TestResult
from core.http import client as http_client

INTERNET_PROBES = (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443))


def bind_covers(bind_host: str, ip: str) -> bool:
    """Whether a server bound to bind_host accepts connections on ip."""
    if bind_host in ("0.0.0.0", "::", ""):
        return True
    try:
        return ipaddress.ip_address(bind_host) == ipaddress.ip_address(ip)
    except ValueError:
        return False


async def tcp_connect(ip: str, port: int, timeout: float = 3.0) -> tuple[bool, float | None, str | None]:
    start = time.monotonic()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError) as exc:
        return False, None, f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    ms = round((time.monotonic() - start) * 1000, 2)
    w.close()
    try:
        await w.wait_closed()
    except OSError:
        pass
    return True, ms, None


async def nexus_health(url: str, timeout: float = 5.0, verify: bool | ssl.SSLContext = True) -> TestResult:
    """GET <url>/api/health and expect NEXUS's liveness answer."""
    name = f"nexus_api:{url}"
    start = time.monotonic()
    try:
        async with http_client(timeout=timeout, verify=verify, follow_redirects=False) as c:
            r = await c.get(url.rstrip("/") + "/api/health")
    except httpx.HTTPError as exc:
        return TestResult(name, FAIL, "NEXUS API reachable through this address", "HTTP 200 {status: ok}",
                          "no response", f"{type(exc).__name__}: {exc}"[:300],
                          recommendation="check that NEXUS listens on this interface and the firewall allows it")
    ms = round((time.monotonic() - start) * 1000, 2)
    try:
        ok = r.status_code == 200 and r.json().get("status") == "ok"
    except ValueError:
        ok = False
    if ok:
        return TestResult(name, PASS, "NEXUS API reachable through this address", "HTTP 200 {status: ok}",
                          f"HTTP 200 in {ms} ms", evidence=r.text[:200], duration_ms=ms)
    location = r.headers.get("location", "")
    return TestResult(name, WARNING if r.status_code in (301, 302, 303, 307, 401, 403) else FAIL,
                      "NEXUS API reachable through this address", "HTTP 200 {status: ok}",
                      f"HTTP {r.status_code}" + (f" -> {location[:120]}" if location else ""),
                      evidence=r.text[:200], duration_ms=ms,
                      recommendation="a redirect/401 usually means an access gateway (e.g. Cloudflare Access) is in front")


async def nexus_on_address(ip: str, port: int, bind_host: str,
                           vpn_listen: list[tuple[str, int]] | None = None) -> TestResult:
    """Is the NEXUS API reachable on this server address? Explains a localhost-only bind.
    `vpn_listen` are NEXUS's extra listeners on VPN addresses (proxy.vpn_listen)."""
    extra = {str(a): int(pt) for a, pt in (vpn_listen or [])}
    if ip in extra:
        port = extra[ip]
    elif not bind_covers(bind_host, ip):
        return TestResult("nexus_api", FAIL, f"NEXUS API reachable on {ip}",
                          f"listening on {ip}:{port}", f"NEXUS is bound to {bind_host} only",
                          recommendation=f"add '{ip}:{port}' to proxy.vpn_listen in config/nexus.yaml, allow it in "
                                         "UFW for the VPN interface only, and restart NEXUS (the NEXUS login is "
                                         "required for every API call)")
    host = f"[{ip}]" if ":" in ip else ip
    result = await nexus_health(f"http://{host}:{port}")
    result.name, result.description = "nexus_api", f"NEXUS API reachable on {ip}"
    return result


async def internet_status(timeout: float = 3.0) -> TestResult:
    """Internet uplink check: TCP 443 to well-known anycast resolvers (any one suffices)."""
    results = await asyncio.gather(*(tcp_connect(ip, port, timeout) for ip, port in INTERNET_PROBES))
    ok = [(INTERNET_PROBES[i][0], r[1]) for i, r in enumerate(results) if r[0]]
    if ok:
        return TestResult("internet", PASS, "server has internet connectivity", "TCP 443 to a public resolver",
                          f"{len(ok)}/{len(INTERNET_PROBES)} reachable, best {min(ms for _, ms in ok)} ms",
                          evidence=", ".join(f"{ip} {ms}ms" for ip, ms in ok))
    return TestResult("internet", FAIL, "server has internet connectivity", "TCP 443 to a public resolver",
                      "none reachable", "; ".join(r[2] or "" for r in results)[:300],
                      recommendation="check the router/uplink; local monitoring continues without internet")


async def resolve(hostname: str, timeout: float = 3.0) -> TestResult:
    try:
        infos = await asyncio.wait_for(asyncio.to_thread(socket.getaddrinfo, hostname, 443, 0, socket.SOCK_STREAM), timeout)
    except (OSError, asyncio.TimeoutError) as exc:
        return TestResult(f"dns:{hostname}", FAIL, f"DNS resolves {hostname}", "at least one address", "no answer",
                          f"{type(exc).__name__}: {exc}"[:200])
    addrs = sorted({i[4][0] for i in infos})
    return TestResult(f"dns:{hostname}", PASS, f"DNS resolves {hostname}", "at least one address", ", ".join(addrs))


def not_configured(name: str, what: str, recommendation: str = "") -> TestResult:
    return TestResult(name, TEST_NOT_CONFIGURED, what, actual="not configured", recommendation=recommendation)
