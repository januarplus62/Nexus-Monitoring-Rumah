"""Network discovery: interfaces, neighbor table (ARP + IPv6 ND), unprivileged
ARP sweep, multi-indicator liveness, hostname / vendor / port fingerprinting.

Liveness uses several independent indicators; a device is considered alive if
any of them succeeds:
  * ARP/ND: kernel neighbor entry REACHABLE/DELAY/PROBE right after our probe
  * ICMP echo reply (system ping)
  * TCP: any connect success or refusal on common ports
No single missing ICMP reply marks a device offline.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from pathlib import Path
from typing import Any

from core.commands import CommandError, run_json
from monitoring.classifier import classify
from monitoring.oui import default_db, is_locally_administered, is_multicast, normalize_mac
from monitoring.ping_monitor import guess_os_from_ttl, ping_many, scan_ports, tcp_probe

log = logging.getLogger("nexus.scanner")

SYS_NET = Path("/sys/class/net")
ALIVE_STATES = {"REACHABLE", "DELAY", "PROBE", "PERMANENT"}
DEAD_STATES = {"FAILED", "INCOMPLETE", "NOARP"}
LIVENESS_PORTS = (80, 443, 22, 554, 8000, 62078)
FINGERPRINT_PORTS = (22, 23, 53, 80, 135, 139, 443, 445, 515, 554, 631, 3306, 3389, 5000, 5432,
                     8000, 8080, 8443, 8554, 8899, 9100, 34567, 37777, 62078)
MAX_SWEEP_HOSTS = 1024
PORT_RECHECK_SECONDS = 6 * 3600
HOSTNAME_RECHECK_SECONDS = 3600


# ---------------------------------------------------------------- interfaces

def _iface_kind(name: str, link_type: str | None) -> str:
    if link_type == "loopback" or name == "lo":
        return "loopback"
    if (SYS_NET / name / "wireless").exists() or (SYS_NET / name / "phy80211").exists():
        return "wifi"
    if link_type in ("none",) or name.startswith(("tun", "tailscale", "wg", "zt")):
        return "tun"
    if link_type == "ether":
        return "ethernet" if not (SYS_NET / name / "bridge").exists() else "bridge"
    return "other"


def _iface_speed(name: str) -> int | None:
    try:
        v = int((SYS_NET / name / "speed").read_text().strip())
        return v if v > 0 else None
    except (OSError, ValueError):
        return None


def parse_interfaces(data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in data:
        name = item.get("ifname")
        if not name:
            continue
        v4 = [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", []) if a.get("family") == "inet"]
        v6 = [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", [])
              if a.get("family") == "inet6" and a.get("scope") == "global"]
        flags = item.get("flags", [])
        out.append({
            "name": name,
            "mac": item.get("address") if item.get("link_type") == "ether" else None,
            "ipv4": ",".join(v4) or None,
            "ipv6": ",".join(v6) or None,
            "kind": _iface_kind(name, item.get("link_type")),
            "is_up": 1 if ("UP" in flags and item.get("operstate") in ("UP", "UNKNOWN")) else 0,
            "speed_mbps": _iface_speed(name),
            "mtu": item.get("mtu"),
        })
    return out


async def get_interfaces() -> list[dict[str, Any]]:
    return parse_interfaces(await run_json("ip", "-j", "addr", "show"))


def default_gateway_from(routes: list[dict[str, Any]]) -> str | None:
    best = None
    for r in routes:
        if r.get("dst") == "default" and r.get("gateway"):
            metric = r.get("metric", 0)
            if best is None or metric < best[0]:
                best = (metric, r["gateway"])
    return best[1] if best else None


def default_gateway() -> str | None:
    """Synchronous read of the IPv4 default gateway from /proc/net/route."""
    try:
        lines = Path("/proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return None
    best = None
    for line in lines:
        f = line.split()
        if len(f) >= 7 and f[1] == "00000000" and int(f[3], 16) & 2:
            gw = socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
            metric = int(f[6])
            if best is None or metric < best[0]:
                best = (metric, gw)
    return best[1] if best else None


def scan_networks(interfaces: list[dict[str, Any]]) -> list[tuple[ipaddress.IPv4Network, set[str]]]:
    """Private IPv4 LANs on up ethernet/wifi interfaces, deduplicated, with own IPs."""
    nets: dict[ipaddress.IPv4Network, set[str]] = {}
    for iface in interfaces:
        if not iface["is_up"] or iface["kind"] not in ("ethernet", "wifi", "bridge") or not iface["ipv4"]:
            continue
        for cidr in iface["ipv4"].split(","):
            ifc = ipaddress.ip_interface(cidr)
            if not ifc.ip.is_private or ifc.ip.is_loopback or ifc.ip.is_link_local:
                continue
            net = ifc.network
            if net.num_addresses - 2 > MAX_SWEEP_HOSTS:
                log.warning("network %s too large for sweep; limited to neighbor table", net)
                continue
            nets.setdefault(net, set()).add(str(ifc.ip))
    return list(nets.items())


# ---------------------------------------------------------------- neighbors

def merge_neighbors(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Group neighbor entries by MAC. Returns mac -> {ipv4, ipv6, interface, alive, states}."""
    devices: dict[str, dict[str, Any]] = {}
    for e in entries:
        mac = e.get("lladdr")
        if not mac:
            continue
        try:
            mac = normalize_mac(mac)
        except ValueError:
            continue
        if is_multicast(mac) or mac == "00:00:00:00:00:00":
            continue
        states = set(e.get("state", []))
        if states & DEAD_STATES:
            continue
        ip = ipaddress.ip_address(e["dst"])
        d = devices.setdefault(mac, {"mac": mac, "ipv4": None, "ipv6": None, "interface": None,
                                      "alive": False, "states": set()})
        alive_here = bool(states & ALIVE_STATES)
        d["states"] |= states
        if ip.version == 4:
            if d["ipv4"] is None or alive_here:
                d["ipv4"] = str(ip)
                d["interface"] = e.get("dev")
        elif not ip.is_link_local and (d["ipv6"] is None or alive_here):
            d["ipv6"] = str(ip)
        if d["interface"] is None:
            d["interface"] = e.get("dev")
        d["alive"] = d["alive"] or alive_here
    return devices


async def get_neighbors() -> list[dict[str, Any]]:
    v4 = await run_json("ip", "-j", "-4", "neigh", "show")
    try:
        v6 = await run_json("ip", "-j", "-6", "neigh", "show")
    except CommandError:
        v6 = []
    return list(v4) + list(v6)


async def arp_sweep(network: ipaddress.IPv4Network, own_ips: set[str], batch: int = 64,
                    pause: float = 0.02) -> int:
    """Trigger kernel ARP resolution for every host with a tiny UDP datagram (discard port).

    Needs no privileges. Hosts that answer ARP appear in the neighbor table.
    """
    sent = 0
    # Plain non-blocking sendto: works on every event loop (uvloop lacks sock_sendto).
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        for i, host in enumerate(network.hosts()):
            ip = str(host)
            if ip in own_ips:
                continue
            try:
                sock.sendto(b"\x00", (ip, 9))
                sent += 1
            except BlockingIOError:
                await asyncio.sleep(pause)  # send buffer full: back off briefly
            except OSError:
                pass  # EHOSTUNREACH etc. — the ARP request was still attempted
            if i % batch == batch - 1:
                await asyncio.sleep(pause)
    finally:
        sock.close()
    return sent


async def resolve_hostname(ip: str, timeout: float = 2.0) -> str | None:
    try:
        name, _, _ = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), timeout)
    except (asyncio.TimeoutError, OSError):
        return None
    name = name.rstrip(".")
    # systemd-resolved synthesizes "_gateway"/"_outbound"; those are not real hostnames
    if not name or name.startswith("_") or name == ip:
        return None
    return name


# ---------------------------------------------------------------- scanner

class NetworkScanner:
    name = "network_scanner"

    def __init__(self, device_manager, interval: float = 60.0, offline_after: int = 2,
                 settle: float = 2.0, known_after_days: float = 3) -> None:
        self.devices = device_manager
        self.interval = interval
        self.offline_after = offline_after
        self.known_after = known_after_days * 86400 if known_after_days else None   # None = automatic marking off
        self.settle = settle
        self.engine = None
        self._lock = asyncio.Lock()
        self.last_scan: dict[str, Any] | None = None
        self.scanning = False

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("network_scan"):
            engine.scheduler.add_job("network_scan", self.scan, self.interval, timeout=self.interval * 3)

    async def stop(self) -> None:
        self.engine = None

    async def scan(self, join_running: bool = False) -> dict[str, Any]:
        """Run a scan. If one is already running: the scheduler skips, while
        `join_running=True` (manual request) waits for it and returns its result."""
        if self._lock.locked():
            if not join_running:
                return {"skipped": "scan already running"}
            async with self._lock:
                pass
            return dict(self.last_scan or {}, joined=True)
        async with self._lock:
            self.scanning = True
            try:
                result = await self._scan()
            finally:
                self.scanning = False
            self.last_scan = result
            return result

    async def _scan(self) -> dict[str, Any]:
        started = time.time()
        errors: list[str] = []
        interfaces = await get_interfaces()
        await asyncio.to_thread(self.devices.upsert_interfaces, interfaces)
        gateway = default_gateway()
        networks = scan_networks(interfaces)

        swept = 0
        for net, own in networks:
            try:
                swept += await arp_sweep(net, own)
            except OSError as exc:
                errors.append(f"sweep {net}: {exc}")
        if swept:
            await asyncio.sleep(self.settle)

        neigh = merge_neighbors(await get_neighbors())
        known = await asyncio.to_thread(self.devices.monitored_targets)
        ips_in_use = {d["ipv4"] for d in neigh.values() if d["ipv4"]}
        for k in known:  # include known devices the neighbor table no longer lists
            # skip if another MAC now holds that IP: probing it would prove nothing about this device
            if k["mac"] and k["mac"] not in neigh and k["ip"] and not k["is_self"] and k["ip"] not in ips_in_use:
                neigh[k["mac"]] = {"mac": k["mac"], "ipv4": k["ip"], "ipv6": None, "interface": k["interface"],
                                   "alive": False, "states": set()}

        ping_targets = [d["ipv4"] for d in neigh.values() if d["ipv4"]]
        pings = await ping_many(ping_targets, timeout=1.0)

        need_tcp = [d for d in neigh.values() if d["ipv4"] and not pings[d["ipv4"]].alive and not d["alive"]]
        tcp_alive = await self._tcp_liveness([d["ipv4"] for d in need_tcp])

        known_by_mac = {k["mac"]: k for k in known if k["mac"]}
        oui = default_db()
        now = time.time()
        observations: list[dict[str, Any]] = []
        for mac, d in neigh.items():
            ip = d["ipv4"]
            pr = pings.get(ip) if ip else None
            methods = []
            if d["alive"]:
                methods.append("arp" if ip else "nd")
            if pr and pr.alive:
                methods.append("icmp")
            if ip and tcp_alive.get(ip):
                methods.append("tcp")
            prev = known_by_mac.get(mac, {})
            observations.append({
                "mac": mac, "ip": ip, "ipv6": d["ipv6"], "interface": d["interface"],
                "vendor": oui.lookup(mac), "mac_random": is_locally_administered(mac),
                "alive": bool(methods), "methods": methods,
                "rtt_ms": pr.rtt_ms if pr and pr.alive else None,
                "ttl": pr.ttl if pr and pr.alive else None,
                "is_gateway": ip is not None and ip == gateway,
                "is_self": False,
                "needs_ports": bool(methods and ip and now - (prev.get("ports_checked_at") or 0) > PORT_RECHECK_SECONDS),
                "needs_hostname": bool(methods and ip and now - (prev.get("hostname_checked_at") or 0) > HOSTNAME_RECHECK_SECONDS),
            })

        await self._enrich(observations)
        observations.extend(self._self_observations(interfaces))
        for o in observations:
            o["os_guess"] = guess_os_from_ttl(o.get("ttl"))
            c = classify(vendor=o["vendor"], open_ports=o.get("open_ports"), mac_random=o["mac_random"],
                         is_gateway=o["is_gateway"], is_self=o["is_self"], ttl=o.get("ttl"))
            o["category"], o["category_reason"] = c.category, c.reason

        changes = await asyncio.to_thread(self.devices.apply_scan, observations, now, self.offline_after,
                                        self.known_after)
        if self.engine:
            for topic, payload in changes["events"]:
                await self.engine.events.publish(topic, payload)

        summary = {
            "started": started,
            "duration_s": round(time.time() - started, 2),
            "networks": [str(n) for n, _ in networks],
            "gateway": gateway,
            "probed": swept,
            "observed": len(observations),
            "alive": sum(1 for o in observations if o["alive"]),
            "by_method": {m: sum(1 for o in observations if m in o.get("methods", []))
                          for m in ("arp", "nd", "icmp", "tcp", "local")},
            "new": changes["new"], "went_online": changes["online"], "went_offline": changes["offline"],
            "errors": errors,
        }
        if self.engine:
            await self.engine.events.publish("network.scan_complete", summary)
        log.info("scan complete", extra={"ctx": {k: summary[k] for k in ("duration_s", "observed", "alive", "new")}})
        return summary

    async def _tcp_liveness(self, ips: list[str]) -> dict[str, bool]:
        sem = asyncio.Semaphore(16)

        async def one(ip: str) -> tuple[str, bool]:
            async with sem:
                for port in LIVENESS_PORTS:
                    alive, _, _ = await tcp_probe(ip, port, timeout=0.6)
                    if alive:
                        return ip, True
                return ip, False

        return dict(await asyncio.gather(*(one(ip) for ip in ips)))

    async def _enrich(self, observations: list[dict[str, Any]]) -> None:
        sem = asyncio.Semaphore(8)

        async def one(o: dict[str, Any]) -> None:
            async with sem:
                if o["needs_ports"]:
                    alive, open_ports = await scan_ports(o["ip"], FINGERPRINT_PORTS, timeout=0.7)
                    o["open_ports"] = open_ports
                    if alive and "tcp" not in o["methods"]:
                        o["methods"].append("tcp")
                        o["alive"] = True
                if o["needs_hostname"]:
                    o["hostname"] = await resolve_hostname(o["ip"])
                    o["hostname_checked"] = True

        await asyncio.gather(*(one(o) for o in observations))

    @staticmethod
    def _self_observations(interfaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        host = socket.gethostname()
        for i in interfaces:
            if i["kind"] in ("ethernet", "wifi") and i["mac"] and i["ipv4"] and i["is_up"]:
                out.append({
                    "mac": normalize_mac(i["mac"]), "ip": i["ipv4"].split(",")[0].split("/")[0],
                    "ipv6": (i["ipv6"] or "").split(",")[0].split("/")[0] or None, "interface": i["name"],
                    "vendor": default_db().lookup(i["mac"]), "mac_random": is_locally_administered(i["mac"]),
                    "alive": True, "methods": ["local"], "rtt_ms": 0.0, "ttl": None,
                    "is_gateway": False, "is_self": True, "hostname": host, "hostname_checked": True,
                })
        return out
