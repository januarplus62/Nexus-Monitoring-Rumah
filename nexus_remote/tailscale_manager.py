"""Tailscale adapter (observation layer).

Uses the official CLI (`tailscale status --json`, `debug prefs`, `netcheck`,
`ping`). CONNECTED requires a real communication test, never just a running
daemon: control-plane online + DERP/UDP reachability (netcheck) + a successful
peer ping when a pingable peer exists.

Works with tailscale.com and with self-hosted control servers (Headscale). When
the control server is not tailscale.com the tailnet is reported as externally
managed: NEXUS must not run `up/login/logout/set` there without the explicit
approval of whoever administers that tailnet.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from core.commands import CommandError, CommandNotFound
from nexus_remote.base import (CONNECTED, DISCONNECTED, ERROR, FAIL, NOT_CONFIGURED, PASS, WARNING,
                               AdapterStatus, DependencyInfo, RemoteAdapter, TestResult, summarize)
from nexus_remote.connection_health import nexus_on_address
from core.http import client as http_client

OFFICIAL_CONTROL_HOSTS = {"controlplane.tailscale.com", "login.tailscale.com"}
ZERO_TIME = "0001-01-01T00:00:00Z"


def control_info(control_url: str | None) -> dict[str, Any]:
    host = urlparse(control_url).hostname if control_url else None
    official = host in OFFICIAL_CONTROL_HOSTS or not control_url
    return {"control_url": control_url or "https://controlplane.tailscale.com",
            "control_type": "tailscale.com" if official else "self-hosted (Headscale or custom)",
            "managed_externally": not official}


def parse_peers(status: dict[str, Any]) -> list[dict[str, Any]]:
    peers = []
    for key, p in (status.get("Peer") or {}).items():
        hs = p.get("LastHandshake")
        peers.append({
            "node_id": p.get("ID") or key,
            "hostname": p.get("HostName"),
            "dns_name": (p.get("DNSName") or "").rstrip(".") or None,
            "os": p.get("OS"),
            "ips": p.get("TailscaleIPs") or [],
            "online": bool(p.get("Online")),
            "active": bool(p.get("Active")),
            "relay": p.get("Relay") or None,
            "direct": bool(p.get("CurAddr")),
            "last_handshake": None if not hs or hs == ZERO_TIME else hs,
            "last_seen": None if not p.get("LastSeen") or p.get("LastSeen") == ZERO_TIME else p.get("LastSeen"),
            "rx_bytes": p.get("RxBytes"), "tx_bytes": p.get("TxBytes"),
            "key_expiry": p.get("KeyExpiry"),
            "exit_node": bool(p.get("ExitNode")),
            "primary_routes": p.get("PrimaryRoutes") or [],
        })
    return sorted(peers, key=lambda x: (not x["online"], x["hostname"] or ""))


def parse_ping(text: str) -> tuple[bool, float | None, str]:
    m = re.search(r"pong from (\S+) \(([^)]+)\) via (.+?) in ([\d.]+)ms", text)
    if m:
        return True, float(m.group(4)), f"via {m.group(3)}"
    return False, None, text.strip().splitlines()[-1][:200] if text.strip() else "no output"


SYSTEM_SOCKETS = ("/run/tailscale/", "/var/run/tailscale/")
NO_SOCKET = ("no NEXUS tailscaled socket configured (NEXUS uses only its own instance, "
             "data/tailscale-user/tailscaled.sock; the system tailscaled is never used)")


def is_system_socket(path: str) -> bool:
    """The host's system tailscaled (on this server: a tailnet owned by another organisation)."""
    import os.path
    p = os.path.normpath(path)
    return any(p.startswith(x) or p + "/" == x for x in SYSTEM_SOCKETS)


class TailscaleAdapter(RemoteAdapter):
    method = "tailscale"
    title = "Tailscale"
    full_network = True
    official_docs = "https://tailscale.com/kb"

    def _socket(self) -> str | None:
        """NEXUS talks only to its OWN tailscaled. Without an explicit socket the tailscale CLI would fall back to
        the host's system daemon, which on this server belongs to another organisation: never do that."""
        sock = self.config.get("socket") or self.context.get("tailscale_socket")
        return str(sock) if sock and not is_system_socket(str(sock)) else None

    def _cmd(self, *args: str) -> tuple[str, ...]:
        sock = self._socket()
        if not sock:
            raise CommandError(NO_SOCKET)
        return ("tailscale", f"--socket={sock}", *args)

    async def _status_json(self) -> dict[str, Any]:
        return json.loads((await self.run(*self._cmd("status", "--json"), timeout=8)).stdout)

    async def dependencies(self) -> DependencyInfo:
        try:
            ver = (await self.run("tailscale", "version", timeout=5)).stdout.splitlines()[0].strip()
        except CommandNotFound:
            return DependencyInfo(False, notes=["tailscale is not installed"])
        except CommandError as exc:
            return DependencyInfo(True, "tailscale", notes=[str(exc)])
        active = None
        try:
            r = await self.run("systemctl", "is-active", "nexus-tailscaled", timeout=5, check=False)
            active = r.stdout.strip() == "active"
        except CommandError:
            pass
        return DependencyInfo(True, "tailscale", ver, "nexus-tailscaled", active)

    async def _prefs(self) -> dict[str, Any]:
        try:
            return json.loads((await self.run(*self._cmd("debug", "prefs"), timeout=5)).stdout)
        except (CommandError, ValueError):
            return {}

    async def _netcheck(self) -> TestResult:
        start = time.monotonic()
        try:
            data = json.loads((await self.run(*self._cmd("netcheck", "--format=json"), timeout=25)).stdout)
        except (CommandError, ValueError) as exc:
            return TestResult("derp_udp", FAIL, "UDP and DERP relay reachability (tailscale netcheck)",
                              "UDP true and DERP latency measured", "netcheck failed", str(exc)[:300])
        lat = data.get("RegionLatency") or {}
        best_ms = round(min(lat.values()) / 1e6, 2) if lat else None
        actual = f"UDP={data.get('UDP')}, IPv4={data.get('IPv4')}, IPv6={data.get('IPv6')}, DERP best={best_ms} ms"
        ok = bool(data.get("UDP")) and best_ms is not None
        status = PASS if ok else (WARNING if best_ms is not None else FAIL)
        return TestResult("derp_udp", status, "UDP and DERP relay reachability (tailscale netcheck)",
                          "UDP true and DERP latency measured", actual,
                          duration_ms=round((time.monotonic() - start) * 1000, 1),
                          evidence=json.dumps({"UDP": data.get("UDP"), "PreferredDERP": data.get("PreferredDERP"),
                                               "RegionLatencyMs": {k: round(v / 1e6, 2) for k, v in lat.items()}}),
                          recommendation="" if ok else "UDP blocked: Tailscale will use DERP relays only (slower)")

    async def _peer_ping(self, peers: list[dict[str, Any]]) -> TestResult:
        online = [p for p in peers if p["online"]]
        pingable = [p for p in online if p["ips"]]
        if not pingable:
            why = (f"{len(online)} peer(s) online but none exposes an IP to this node (restricted by tailnet ACL)"
                   if online else "no other device of the tailnet is online")
            return TestResult("peer_ping", WARNING, "ping a tailnet peer through the tunnel", "pong from a peer", why,
                              recommendation="connect the Android/admin device to the tailnet and allow it in the ACL")
        errors = []
        for p in pingable[:3]:
            try:
                r = await self.run(*self._cmd("ping", "-c", "1", "--timeout", "5s", p["ips"][0]), timeout=10, check=False)
            except CommandError as exc:
                errors.append(str(exc))
                continue
            ok, ms, info = parse_ping(r.stdout + r.stderr)
            if ok:
                return TestResult("peer_ping", PASS, "ping a tailnet peer through the tunnel", "pong from a peer",
                                  f"pong from {p['hostname']} in {ms} ms {info}", duration_ms=ms)
            errors.append(f"{p['hostname']}: {info}")
        return TestResult("peer_ping", FAIL, "ping a tailnet peer through the tunnel", "pong from a peer",
                          "no pong", "; ".join(errors)[:300])

    @staticmethod
    def filter_ports(netmap: dict[str, Any], own: list[str]) -> list[str]:
        """Inbound (proto:ports) the control server's packet filter allows to this node's own addresses."""
        import ipaddress
        mine = [ipaddress.ip_address(a) for a in own]
        names = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp", 132: "sctp"}
        out = set()
        for rule in netmap.get("PacketFilter") or []:
            protos = rule.get("IPProto") or [6, 17, 1, 58]
            for dst in rule.get("Dsts") or []:
                try:
                    net = ipaddress.ip_network(dst.get("Net") or dst.get("IP") or "0.0.0.0/0", strict=False)
                except ValueError:
                    continue
                if not any(a.version == net.version and a in net for a in mine):
                    continue
                pr = dst.get("Ports") or {}
                first, last = pr.get("First", 0), pr.get("Last", 65535)
                rng = str(first) if first == last else ("*" if (first, last) == (0, 65535) else f"{first}-{last}")
                for proto in protos:
                    name = names.get(proto, str(proto))
                    out.add(name if name == "icmp" else f"{name}:{rng}")
        return sorted(out)

    async def _inbound_ports(self, own: list[str]) -> list[str] | None:
        try:
            r = await self.run(*self._cmd("debug", "netmap"), timeout=10, check=False)
            return self.filter_ports(json.loads(r.stdout), own) if r.returncode == 0 else None
        except (CommandError, ValueError):
            return None

    @staticmethod
    def serve_handlers(serve: dict[str, Any]) -> list[tuple[str, str]]:
        """(public URL, proxy target) for every web handler in `tailscale serve status --json`."""
        out = []
        for hostport, web in (serve.get("Web") or {}).items():
            host = hostport[:-4] if hostport.endswith(":443") else hostport
            for path, h in (web.get("Handlers") or {}).items():
                out.append(("https://" + host + (path if path != "/" else ""), ((h or {}).get("Proxy") or "").rstrip("/")))
        return out

    async def _userspace_tests(self, prefs: dict[str, Any], nexus_port: int, st: AdapterStatus) -> list[TestResult]:
        """In userspace mode NEXUS is published with `tailscale serve` -> NEXUS's trusted proxy socket."""
        out: list[TestResult] = []
        sock = self.context.get("proxy_socket")
        ptcp = self.context.get("proxy_tcp")
        shields = bool(prefs.get("ShieldsUp"))
        desc, expected = ("localhost-only services not exposed to the tailnet",
                          "shields-up, or a tailnet ACL that allows only tcp:443 to this node")
        if shields:
            out.append(TestResult("localhost_exposure", PASS, desc, expected, "shields-up on"))
        else:
            ports = await self._inbound_ports(st.addresses)
            st.details["inbound_allowed"] = ports
            if ports is not None and ports and all(p == "tcp:443" for p in ports):
                out.append(TestResult("localhost_exposure", PASS, desc, expected,
                                      "tailnet ACL allows only tcp:443 to this node", evidence=json.dumps(ports)))
            else:
                out.append(TestResult(
                    "localhost_exposure", WARNING, desc, expected,
                    "packet filter unknown" if ports is None else f"tailnet may reach: {', '.join(ports) or 'nothing'}",
                    recommendation="userspace mode forwards tailnet connections to 127.0.0.1: restrict the node to "
                                   "tcp:443 in the tailnet ACL, or tailscale --socket=<sock> set --shields-up=true"))
        try:
            r = await self.run(*self._cmd("serve", "status", "--json"), timeout=8, check=False)
            text = (r.stdout or "").strip()
            serve = json.loads(text) if text.startswith("{") else {}
        except (CommandError, ValueError):
            serve = {}
        trusted = set()
        if sock:
            trusted.add(f"unix:{sock}")
        if ptcp:
            trusted |= {f"http://{ptcp[0]}:{ptcp[1]}", f"{ptcp[0]}:{ptcp[1]}"}
        untrusted = {f"http://127.0.0.1:{nexus_port}", f"http://localhost:{nexus_port}", f"127.0.0.1:{nexus_port}"}
        handlers = self.serve_handlers(serve)
        mine = [(u, t) for u, t in handlers if t in trusted or t in untrusted]
        st.details["serve_urls"] = [u for u, _ in mine]
        target = next((t for _, t in mine if t in trusted), None)
        suggested = f"http://{ptcp[0]}:{ptcp[1]}" if ptcp else (f"unix:{sock}" if sock else "<trusted proxy listener>")
        if mine:
            out.append(TestResult("serve_config", PASS, "tailscale serve publishes NEXUS over HTTPS",
                                  "HTTPS handler -> NEXUS trusted proxy listener", ", ".join(f"{u} -> {t}" for u, t in mine),
                                  recommendation="" if target else
                                  f"serve targets the main port, so client IPs appear as 127.0.0.1; use {suggested}"))
        else:
            others = "; ".join(f"{u} -> {t}" for u, t in handlers)
            out.append(TestResult("serve_config", FAIL, "tailscale serve publishes NEXUS over HTTPS",
                                  "HTTPS handler -> NEXUS", "no serve handler for NEXUS" + (f" (found: {others})" if others else ""),
                                  recommendation=f"tailscale --socket=<sock> serve --bg {suggested} "
                                                 "(needs Serve/HTTPS enabled for the tailnet; unix targets need root)"))
        if target is None:
            target = f"http://{ptcp[0]}:{ptcp[1]}" if ptcp else (f"unix:{sock}" if sock else None)
        if target:
            start = time.monotonic()
            try:
                if target.startswith("unix:"):
                    client = http_client(transport=httpx.AsyncHTTPTransport(uds=target[5:]), timeout=5)
                    url = "http://nexus/api/health"
                else:
                    client = http_client(timeout=5)
                    url = (target if target.startswith("http") else "http://" + target) + "/api/health"
                async with client as c:
                    resp = await c.get(url)
                ok = resp.status_code == 200 and resp.json().get("status") == "ok"
                out.append(TestResult("nexus_proxy", PASS if ok else FAIL, "NEXUS answers on its trusted proxy listener",
                                      "HTTP 200 {status: ok}", f"HTTP {resp.status_code} from {target}",
                                      duration_ms=round((time.monotonic() - start) * 1000, 1)))
            except (httpx.HTTPError, ValueError, OSError) as exc:
                out.append(TestResult("nexus_proxy", FAIL, "NEXUS answers on its trusted proxy listener",
                                      "HTTP 200 {status: ok}", f"no answer from {target}", f"{type(exc).__name__}: {exc}"[:200]))
        else:
            out.append(TestResult("nexus_proxy", FAIL, "NEXUS answers on its trusted proxy listener", "listener configured",
                                  "proxy.unix_socket and proxy.tcp_listen are off",
                                  recommendation="set proxy.tcp_listen: 127.77.0.1:8000"))
        act = self.context.get("proxy_activity")
        seen = act.last_ts if act else None
        if seen and time.time() - seen < 86400:
            out.append(TestResult("remote_request_seen", PASS, "a real request arrived through the tailnet proxy (24 h)",
                                  "request seen", f"{act.last_ip} at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(seen))}",
                                  evidence=json.dumps(act.as_dict())))
        else:
            out.append(TestResult("remote_request_seen", WARNING, "a real request arrived through the tailnet proxy (24 h)",
                                  "request seen", "none since NEXUS started",
                                  recommendation="open the HTTPS address from a tailnet device (e.g. the Android phone)"))
        return out

    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = AdapterStatus(self.method, ERROR)
        if not self._socket():
            st.state, st.error = NOT_CONFIGURED, NO_SOCKET
            return st
        try:
            data = await self._status_json()
        except CommandNotFound:
            st.state, st.error = NOT_CONFIGURED, "tailscale is not installed"
            return st
        except CommandError as exc:
            msg = str(exc)
            st.state = DISCONNECTED if "tailscaled" in msg or "connect" in msg else ERROR
            st.error = msg[:300]
            st.tests.append(TestResult("daemon", FAIL, "tailscaled reachable", "status returned", "no status", msg[:300],
                                       recommendation="sudo systemctl start nexus-tailscaled"))
            return st
        except ValueError as exc:
            st.error = f"invalid JSON from tailscale status: {exc}"
            return st

        backend = data.get("BackendState")
        me = data.get("Self") or {}
        prefs = await self._prefs()
        peers = parse_peers(data)
        st.addresses = data.get("TailscaleIPs") or me.get("TailscaleIPs") or []
        st.details = {
            "backend_state": backend,
            "hostname": me.get("HostName"),
            "dns_name": (me.get("DNSName") or "").rstrip(".") or None,
            "tailnet": (data.get("CurrentTailnet") or {}).get("Name"),
            "magicdns_suffix": data.get("MagicDNSSuffix"),
            "online": bool(me.get("Online")),
            "key_expiry": me.get("KeyExpiry"),
            "health": data.get("Health") or [],
            "version": data.get("Version"),
            "advertised_routes": prefs.get("AdvertiseRoutes") or [],
            "primary_routes": me.get("PrimaryRoutes") or [],
            "accept_routes": prefs.get("RouteAll"),
            "shields_up": prefs.get("ShieldsUp"),
            "peers": peers,
            "peers_online": sum(1 for p in peers if p["online"]),
            **control_info(prefs.get("ControlURL")),
        }
        st.tests.append(TestResult("daemon", PASS, "tailscaled reachable", "status returned", f"BackendState={backend}"))

        if backend == "NeedsLogin":
            st.state, st.error = NOT_CONFIGURED, "this node is not logged in to a tailnet"
            return st
        if backend == "NoState":
            # transient while tailscaled starts (e.g. right after a service restart): an outage, not "unconfigured",
            # so the disconnect/reconnect cycle is reported normally
            st.state, st.error = DISCONNECTED, "tailscaled has no state yet (starting up, or never logged in)"
            return st
        st.authenticated = backend not in ("NeedsMachineAuth",)
        if backend == "NeedsMachineAuth":
            st.state, st.error = DISCONNECTED, "waiting for the tailnet administrator to approve this device"
            return st
        if backend != "Running":
            st.state, st.error = DISCONNECTED, f"tailscale is {backend}"
            return st

        st.tests.append(TestResult(
            "control_plane", PASS if me.get("Online") else FAIL, "node online with the control server",
            "Self.Online = true", f"Self.Online = {bool(me.get('Online'))}",
            recommendation="" if me.get("Online") else "check internet access to the control server"))
        if data.get("Health"):
            st.tests.append(TestResult("health", WARNING, "tailscaled health warnings", "none",
                                       "; ".join(data["Health"])[:300]))
        st.tests.append(await self._netcheck())
        ping = await self._peer_ping(peers)
        st.tests.append(ping)
        userspace = data.get("TUN") is False
        st.details["mode"] = "userspace" if userspace else "kernel"
        required = {"daemon", "control_plane", "derp_udp"} | ({"peer_ping"} if ping.status != WARNING else set())
        # CONNECTED means NEXUS itself is usable over this tunnel, not only that the tunnel is up
        if userspace:
            st.tests.extend(await self._userspace_tests(prefs, nexus_port, st))
            required |= {"serve_config", "nexus_proxy"}
        else:
            v4 = [a for a in st.addresses if ":" not in a]
            if v4:
                st.tests.append(await nexus_on_address(v4[0], nexus_port, nexus_host))
                required.add("nexus_api")
        st.state = summarize(st.tests, required)
        lat = [t.duration_ms for t in st.tests if t.name == "peer_ping" and t.status == PASS]
        derp = next((t for t in st.tests if t.name == "derp_udp"), None)
        if lat:
            st.latency_ms = lat[0]
        elif derp and derp.evidence:
            ms = list(json.loads(derp.evidence).get("RegionLatencyMs", {}).values())
            st.latency_ms = min(ms) if ms else None
        failed = [t for t in st.tests if t.name in required and t.status != PASS]
        st.error = "; ".join(f"{t.name}: {t.actual}" for t in failed) or None
        if st.state == CONNECTED and ping.status == WARNING:
            st.details["note"] = "connected to the tailnet; peer-to-peer test not possible: " + ping.actual
        return st

    def access_urls(self, status: AdapterStatus, port: int, scheme: str = "http", host: str = "127.0.0.1") -> list[str]:
        if status.details.get("mode") == "userspace":
            return list(status.details.get("serve_urls") or [])   # the raw tailnet IP is not a NEXUS listener
        return super().access_urls(status, port, scheme, host)

    def guide(self) -> list[str]:
        return [
            "Server Ubuntu: install Tailscale from the official repository (scripts/install_tailscale.sh, needs approval).",
            "Log in: `sudo tailscale up` and open the printed URL; for a self-hosted control server add "
            "`--login-server=<URL>` (only with the tailnet administrator's approval).",
            "Android: install the official Tailscale app from Google Play and sign in to the SAME tailnet.",
            "Allow the Android device and this server to reach each other in the tailnet ACL/grants.",
            "Open http://<server Tailscale IP>:<NEXUS port> on Android and log in to NEXUS (separate NEXUS account).",
            "For CCTV over Tailscale: advertise the LAN subnet (subnet router) and approve the route in the admin "
            "console — both require explicit approval; IP forwarding is not enabled automatically.",
            "Separate tailnet on the same server (an existing tailnet stays untouched): run a userspace tailscaled "
            "with its own --statedir/--socket, log in, enable shields-up, enable HTTPS certificates in the tailnet DNS "
            "settings, then `tailscale --socket=<sock> serve --bg unix:<NEXUS proxy socket>`.",
            "Being in the tailnet does not grant NEXUS rights; every user still needs a NEXUS login.",
        ]
