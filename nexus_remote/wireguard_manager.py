"""WireGuard adapter (observation layer).

Interfaces come from `ip -j addr show type wireguard` (no privileges needed).
Handshake and transfer counters come from `wg show <if> dump`, which needs
CAP_NET_ADMIN; without it the handshake is reported as unknown (never assumed).
Private keys are never read, displayed or logged: the dump's private-key field
is discarded at parse time.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from core.commands import CommandError, CommandNotFound
from nexus_remote.base import (ERROR, FAIL, NOT_CONFIGURED, PASS, WARNING, AdapterStatus, DependencyInfo, RemoteAdapter,
                               TestResult, summarize)
from nexus_remote.connection_health import nexus_on_address

HANDSHAKE_FRESH_SECONDS = 180   # WireGuard re-handshakes at least every 2 minutes on an active tunnel


def parse_wg_dump(text: str, now: float | None = None) -> dict[str, Any]:
    """Parse `wg show <if> dump`. First line = interface (private key dropped), others = peers."""
    now = time.time() if now is None else now
    lines = [ln.split("\t") for ln in text.strip().splitlines() if ln.strip()]
    if not lines:
        return {"interface": None, "peers": []}
    iface = lines[0]
    out: dict[str, Any] = {"interface": {"public_key": iface[1] if len(iface) > 1 else None,
                                         "listen_port": int(iface[2]) if len(iface) > 2 and iface[2].isdigit() else None},
                           "peers": []}
    for f in lines[1:]:
        if len(f) < 8:
            continue
        hs = int(f[4]) if f[4].isdigit() else 0
        out["peers"].append({
            "public_key": f[0], "endpoint": None if f[2] == "(none)" else f[2], "allowed_ips": f[3].split(","),
            "latest_handshake": hs or None, "handshake_age_s": round(now - hs) if hs else None,
            "rx_bytes": int(f[5]), "tx_bytes": int(f[6]),
            "keepalive": None if f[7] == "off" else int(f[7]),
        })
    return out


class WireGuardAdapter(RemoteAdapter):
    method = "wireguard"
    title = "WireGuard"
    full_network = True
    official_docs = "https://www.wireguard.com"

    async def dependencies(self) -> DependencyInfo:
        module = Path("/sys/module/wireguard").exists()
        notes = [] if module else ["wireguard kernel module not loaded (it loads automatically when an interface is created)"]
        try:
            await self.run("wg", "--version", timeout=5, check=False)
            tools = True
        except CommandNotFound:
            tools = False
            notes.append("wireguard-tools (wg) not installed")
        try:
            r = await self.run("modinfo", "-F", "version", "wireguard", timeout=5, check=False)
            kver = r.stdout.strip() or None
        except CommandNotFound:
            kver = None
        return DependencyInfo(tools, "wg" if tools else None, kver, None, None, notes)

    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = AdapterStatus(self.method, ERROR)
        try:
            links = json.loads((await self.run("ip", "-j", "addr", "show", "type", "wireguard", timeout=5)).stdout or "[]")
        except (CommandError, ValueError) as exc:
            st.error = str(exc)
            return st
        links = [ln for ln in links if isinstance(ln, dict) and ln.get("ifname")]  # ip -j may emit empty objects
        want = self.config.get("interface")
        if want:
            links = [ln for ln in links if ln.get("ifname") == want]
        if not links:
            st.state = NOT_CONFIGURED
            st.error = f"WireGuard interface {want} not present" if want else "no WireGuard interface configured"
            return st
        iface = links[0]
        name = iface["ifname"]
        up = "UP" in (iface.get("flags") or [])
        st.addresses = [a["local"] for a in iface.get("addr_info", []) if a.get("family") in ("inet", "inet6")]
        st.details = {"interface": name, "up": up, "addresses": st.addresses, "peers": [], "handshake_readable": False}
        st.tests.append(TestResult("interface_up", PASS if up else FAIL, f"interface {name} is up", "UP",
                                   "UP" if up else "DOWN", recommendation="" if up else f"sudo wg-quick up {name}"))
        try:
            r = await self.run("wg", "show", name, "dump", timeout=5, check=False)
            if r.returncode != 0:
                raise PermissionError(r.stderr.strip() or f"rc={r.returncode}")
            dump = parse_wg_dump(r.stdout)
            st.details.update(handshake_readable=True, listen_port=dump["interface"]["listen_port"],
                              public_key=dump["interface"]["public_key"], peers=dump["peers"])
            fresh = [p for p in dump["peers"] if p["handshake_age_s"] is not None
                     and p["handshake_age_s"] <= HANDSHAKE_FRESH_SECONDS]
            st.authenticated = bool(fresh)
            st.tests.append(TestResult(
                "handshake", PASS if fresh else FAIL, "recent handshake with at least one peer",
                f"handshake within {HANDSHAKE_FRESH_SECONDS}s",
                f"{len(fresh)}/{len(dump['peers'])} peers fresh; ages: "
                + ", ".join(str(p["handshake_age_s"]) if p["handshake_age_s"] is not None else "never" for p in dump["peers"]),
                recommendation="" if fresh else "peer offline, wrong endpoint/keys, or UDP port blocked"))
        except (CommandNotFound, PermissionError, CommandError) as exc:
            st.tests.append(TestResult("handshake", WARNING, "recent handshake with at least one peer",
                                       "readable handshake data", "unknown", str(exc)[:200],
                                       recommendation="handshake data requires wireguard-tools and CAP_NET_ADMIN; the NEXUS "
                                                      "service has no capabilities by default (opt-in drop-in: "
                                                      "docs/INSTALLATION.md)"))
        v4 = [a for a in st.addresses if ":" not in a]
        if v4:
            st.tests.append(await nexus_on_address(v4[0], nexus_port, nexus_host, self.context.get("vpn_listen")))
        st.state = summarize(st.tests, {"interface_up", "handshake"} | ({"nexus_api"} if v4 else set()))
        return st

    def guide(self) -> list[str]:
        return [
            "Install wireguard-tools (needs approval). The kernel module ships with Ubuntu.",
            "Generate a UNIQUE key pair per device (never reuse private keys). NEXUS never shows private keys.",
            "Create /etc/wireguard/wg0.conf with the server address and one [Peer] per device.",
            "WireGuard needs a reachable UDP port: a public IP with port forwarding, or a VPS relay.",
            "Activate only after review: `sudo wg-quick up wg0` / `systemctl enable wg-quick@wg0`.",
            "Android: official WireGuard app; import the device's own configuration (QR code).",
        ]
