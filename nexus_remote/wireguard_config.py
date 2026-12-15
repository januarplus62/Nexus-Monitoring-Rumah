"""WireGuard key and configuration handling (pure functions, no system changes).

* Keys are Curve25519 (X25519) pairs generated with `cryptography`, byte-for-byte
  compatible with `wg genkey` / `wg pubkey` (base64 of 32 bytes, clamped scalar).
  Every peer gets its own key pair and its own preshared key: nothing is reused.
* Configuration files are rendered as text. Writing them to /etc/wireguard and
  activating the interface is done by the administrator (root), never by NEXUS.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")   # base64 of exactly 32 bytes
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,47}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")
DEFAULT_KEEPALIVE = 25


class WireGuardConfigError(ValueError):
    pass


# ---------------------------------------------------------------- keys
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _clamp(raw: bytes) -> bytes:
    b = bytearray(raw)
    b[0] &= 248
    b[31] = (b[31] & 127) | 64
    return bytes(b)


def generate_private_key() -> str:
    """Same format as `wg genkey`: 32 random bytes, clamped, base64."""
    return _b64(_clamp(os.urandom(32)))


def public_key(private_key: str) -> str:
    """Same result as `wg pubkey`."""
    raw = decode_key(private_key)
    pub = X25519PrivateKey.from_private_bytes(raw).public_key()
    return _b64(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def generate_preshared_key() -> str:
    """Same format as `wg genpsk`."""
    return _b64(os.urandom(32))


def decode_key(key: str) -> bytes:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key.strip()):
        raise WireGuardConfigError("not a WireGuard key (base64 of 32 bytes)")
    try:
        raw = base64.b64decode(key.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise WireGuardConfigError("not a WireGuard key (base64 of 32 bytes)") from exc
    if len(raw) != 32:
        raise WireGuardConfigError("not a WireGuard key (base64 of 32 bytes)")
    return raw


def valid_public_key(key: str) -> str:
    """Validate a public key supplied by a device. Rejects the all-zero key (invalid point)."""
    raw = decode_key(key)
    if raw == bytes(32):
        raise WireGuardConfigError("the all-zero public key is not valid")
    return key.strip()


# ---------------------------------------------------------------- server settings
@dataclass
class ServerSettings:
    interface: str = "wg0"
    address: str = "10.77.0.1/24"          # server tunnel address with the tunnel prefix
    listen_port: int = 51820
    endpoint_host: str = ""                # public IP or DNS name the devices dial
    endpoint_port: int | None = None       # external port if the router maps a different one
    lan_access: bool = False               # also route the LAN subnets through the tunnel
    lan_subnets: list[str] = field(default_factory=list)
    lan_interface: str = ""                # outgoing LAN interface for NAT when lan_access is on
    dns: list[str] = field(default_factory=list)
    keepalive: int = DEFAULT_KEEPALIVE

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_interface(self.address).network

    @property
    def server_ip(self) -> str:
        return str(ipaddress.ip_interface(self.address).ip)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def validate_settings(raw: dict[str, Any], local_networks: Iterable[str] = ()) -> ServerSettings:
    """Validate administrator-supplied server settings. `local_networks` are the host's existing networks
    (LAN, Tailscale, …); the tunnel subnet must not overlap any of them."""
    allowed = set(ServerSettings().__dict__)
    unknown = set(raw) - allowed
    if unknown:
        raise WireGuardConfigError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    s = ServerSettings(**{**ServerSettings().__dict__, **{k: v for k, v in raw.items() if v is not None}})
    if not IFNAME_RE.fullmatch(str(s.interface)):
        raise WireGuardConfigError("interface name must be 1-15 characters [A-Za-z0-9_=+.-]")
    try:
        iface = ipaddress.ip_interface(str(s.address))
    except ValueError as exc:
        raise WireGuardConfigError("address must look like 10.77.0.1/24") from exc
    if iface.version != 4 or not iface.ip.is_private or not 16 <= iface.network.prefixlen <= 29:
        raise WireGuardConfigError("address must be a private IPv4 address with a /16../29 prefix")
    if iface.ip in (iface.network.network_address, iface.network.broadcast_address):
        raise WireGuardConfigError("address must be a host address inside the subnet")
    for net in local_networks:
        try:
            other = ipaddress.ip_network(net, strict=False)
        except ValueError:
            continue
        if other.version == 4 and iface.network.overlaps(other):
            raise WireGuardConfigError(f"tunnel subnet {iface.network} overlaps an existing network {other}")
    for name in ("listen_port", "endpoint_port", "keepalive"):
        v = getattr(s, name)
        if v is None:
            continue
        try:
            v = int(v)
        except (TypeError, ValueError) as exc:
            raise WireGuardConfigError(f"{name} must be an integer") from exc
        lo, hi = (0, 600) if name == "keepalive" else (1, 65535)
        if not lo <= v <= hi:
            raise WireGuardConfigError(f"{name} must be {lo}-{hi}")
        setattr(s, name, v)
    s.endpoint_host = str(s.endpoint_host or "").strip()
    if s.endpoint_host:
        try:
            ip = ipaddress.ip_address(s.endpoint_host)
        except ValueError:
            ip = None
            if not HOST_RE.fullmatch(s.endpoint_host):
                raise WireGuardConfigError("endpoint_host must be an IP address or DNS name") from None
        if ip is not None and (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast):
            raise WireGuardConfigError("endpoint_host must be reachable by the devices")
    s.lan_access = bool(s.lan_access)
    subnets = []
    for n in s.lan_subnets or []:
        try:
            net = ipaddress.ip_network(str(n), strict=True)
        except ValueError as exc:
            raise WireGuardConfigError(f"invalid LAN subnet {n!r} (use network address, e.g. 192.168.1.0/24)") from exc
        if net.version != 4 or not net.is_private:
            raise WireGuardConfigError("LAN subnets must be private IPv4 networks")
        if net.overlaps(iface.network):
            raise WireGuardConfigError("a LAN subnet overlaps the tunnel subnet")
        subnets.append(str(net))
    s.lan_subnets = subnets
    if s.lan_access and not subnets:
        raise WireGuardConfigError("lan_access needs at least one LAN subnet")
    if s.lan_access and not IFNAME_RE.fullmatch(str(s.lan_interface or "")):
        raise WireGuardConfigError("lan_access needs the LAN interface name (e.g. enp2s0) for NAT")
    dns = []
    for d in s.dns or []:
        try:
            dns.append(str(ipaddress.ip_address(str(d))))
        except ValueError as exc:
            raise WireGuardConfigError(f"invalid DNS server {d!r}") from exc
    s.dns = dns
    return s


# ---------------------------------------------------------------- addressing
def next_free_address(settings: ServerSettings, used: Iterable[str]) -> str:
    taken = {ipaddress.ip_address(a.split("/")[0]) for a in used} | {ipaddress.ip_address(settings.server_ip)}
    for host in settings.network.hosts():
        if host not in taken:
            return str(host)
    raise WireGuardConfigError(f"no free address left in {settings.network}")


def check_peer_address(settings: ServerSettings, address: str, used: Iterable[str]) -> str:
    try:
        ip = ipaddress.ip_address(address.split("/")[0])
    except ValueError as exc:
        raise WireGuardConfigError("invalid peer address") from exc
    net = settings.network
    if ip not in net or ip in (net.network_address, net.broadcast_address) or str(ip) == settings.server_ip:
        raise WireGuardConfigError(f"peer address must be a free host address in {net}")
    if str(ip) in {a.split("/")[0] for a in used}:
        raise WireGuardConfigError(f"address {ip} is already used by another peer")
    return str(ip)


# ---------------------------------------------------------------- rendering
def _comment(text: str) -> str:
    return re.sub(r"[\r\n]", " ", text)[:80]


def render_server_config(settings: ServerSettings, private_key: str, peers: list[dict[str, Any]],
                         generated_at: str) -> str:
    """wg-quick configuration for the server. Contains the server private key: write it 0600, root only."""
    lines = [
        f"# NEXUS WireGuard server configuration for {settings.interface}, generated {generated_at}",
        "# Contains the server PRIVATE KEY: install as /etc/wireguard/<interface>.conf with mode 0600 (root).",
        "[Interface]",
        f"Address = {settings.address}",
        f"ListenPort = {settings.listen_port}",
        f"PrivateKey = {private_key}",
    ]
    if settings.lan_access:
        src = str(settings.network)
        for net in settings.lan_subnets:
            rule = f"POSTROUTING -s {src} -d {net} -o {settings.lan_interface} -j MASQUERADE"
            lines.append(f"PostUp = iptables -t nat -A {rule}")
            lines.append(f"PostDown = iptables -t nat -D {rule}")
        lines.append("# LAN access also needs net.ipv4.ip_forward=1 and a firewall rule allowing the forward "
                     "(see the NEXUS activation steps). NEXUS does not change these.")
    for p in peers:
        if not p.get("enabled", True):
            continue
        lines += ["", "[Peer]", f"# {_comment(p['name'])}", f"PublicKey = {p['public_key']}"]
        if p.get("preshared_key"):
            lines.append(f"PresharedKey = {p['preshared_key']}")
        lines.append(f"AllowedIPs = {p['address']}/32")
    return "\n".join(lines) + "\n"


def client_allowed_ips(settings: ServerSettings) -> list[str]:
    return [f"{settings.server_ip}/32"] + (settings.lan_subnets if settings.lan_access else [])


def render_client_config(settings: ServerSettings, server_public_key: str, peer: dict[str, Any],
                         private_key: str | None, preshared_key: str | None) -> str:
    """Configuration for one device. With a device-generated key the private key stays on the device:
    the file then carries a placeholder the WireGuard app fills in."""
    if not settings.endpoint_host:
        raise WireGuardConfigError("set the public endpoint (endpoint_host) before creating device configurations")
    port = settings.endpoint_port or settings.listen_port
    host = settings.endpoint_host
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    lines = [f"# NEXUS WireGuard configuration for {_comment(peer['name'])}", "[Interface]"]
    lines.append(f"PrivateKey = {private_key}" if private_key else
                 "# PrivateKey: generated on the device (keep the key the WireGuard app created)")
    lines.append(f"Address = {peer['address']}/32")
    if settings.dns:
        lines.append(f"DNS = {', '.join(settings.dns)}")
    lines += ["", "[Peer]", f"PublicKey = {server_public_key}"]
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines += [f"Endpoint = {endpoint}", f"AllowedIPs = {', '.join(client_allowed_ips(settings))}"]
    if settings.keepalive:
        lines.append(f"PersistentKeepalive = {settings.keepalive}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- parsing (validation of installed files)
def parse_config(text: str) -> dict[str, Any]:
    """Parse a wg-quick file into {'interface': {...}, 'peers': [{...}]} (keys lower-cased).
    Private and preshared keys are dropped: callers only need public facts."""
    out: dict[str, Any] = {"interface": {}, "peers": []}
    section: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower() == "[interface]":
            section = out["interface"]
            continue
        if line.lower() == "[peer]":
            section = {}
            out["peers"].append(section)
            continue
        if "=" not in line or section is None:
            raise WireGuardConfigError(f"unparseable line: {raw.strip()[:60]}")
        key, value = (x.strip() for x in line.split("=", 1))
        key = key.lower()
        if key in ("privatekey", "presharedkey"):
            section[f"has_{key}"] = True
            continue
        section.setdefault(key, [])
        section[key].append(value)
    return out
