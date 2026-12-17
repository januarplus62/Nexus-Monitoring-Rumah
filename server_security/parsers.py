"""Pure parsers for Server Security data (ss, sshd journal, UFW, Fail2ban, auditd, AIDE).

Everything here is side-effect free and works on text the root helper (or a local command) returned, so it can be
tested with fixtures. Values from logs are untrusted: they are length-capped and IP addresses are validated.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import time
from typing import Any


# --------------------------------------------------------------------------- addresses
def norm_ip(value: str | None) -> str | None:
    """Validated IP text (IPv4-mapped IPv6 shown as IPv4), or None."""
    if not value:
        return None
    v = value.strip().strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def split_addr(text: str) -> tuple[str | None, int | None]:
    """ss address column -> (ip or '*', port). Handles 0.0.0.0:22, [::]:22, *:22, 1.2.3.4%eth0:68, [fe80::1]%eth0:546."""
    host, _, port = text.rpartition(":")
    if not _:
        return None, None
    host = re.sub(r"%[^\]]*$", "", host)            # 1.2.3.4%eth0 / [fe80::1]%eth0
    host = host.strip("[]")
    host = re.sub(r"%.*$", "", host)                 # [fe80::1%eth0]
    p = int(port) if port.isdigit() else None
    if host in ("*", "0.0.0.0", "::"):
        return ("*" if host == "*" else host), p
    return norm_ip(host) or host[:64], p


def is_public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def is_loopback(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def in_networks(ip: str | None, nets: list[Any]) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def parse_networks(values: list[str]) -> list[Any]:
    out = []
    for v in values or []:
        try:
            out.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return out


# --------------------------------------------------------------------------- ss
_USERS_RE = re.compile(r'\("([^"]{1,64})",pid=(\d+)')


def parse_ss(text: str) -> list[dict[str, Any]]:
    """`ss -H -tuna[p]` lines -> sockets. Process names only when ss could see them (root helper)."""
    out = []
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) < 6 or f[0] not in ("tcp", "udp"):
            continue
        proto, state = f[0], f[1]
        lip, lport = split_addr(f[4])
        pip, pport = split_addr(f[5])
        rest = " ".join(f[6:])
        procs = _USERS_RE.findall(rest)
        if pport is None or pip in ("*", "0.0.0.0", "::"):      # "0.0.0.0:*" / "[::]:*" / "*:*": no peer
            pip, pport = None, None
        out.append({"proto": proto, "state": state, "local_ip": lip, "local_port": lport,
                    "peer_ip": pip, "peer_port": pport,
                    "process": ",".join(sorted({n for n, _ in procs}))[:120] or None,
                    "pids": sorted({int(p) for _, p in procs})[:20]})
    return out


def listening(sockets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """TCP LISTEN and bound UDP sockets (UNCONN without a peer)."""
    return [s for s in sockets if s["local_port"] and (
        (s["proto"] == "tcp" and s["state"] == "LISTEN") or
        (s["proto"] == "udp" and s["state"] == "UNCONN" and not s["peer_ip"]))]


def connections(sockets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Connected sockets with a real peer (TCP ESTAB, connected UDP)."""
    return [s for s in sockets if s["peer_ip"] and s["peer_ip"] not in ("0.0.0.0", "::") and s["peer_port"]
            and ((s["proto"] == "tcp" and s["state"] == "ESTAB") or (s["proto"] == "udp" and s["state"] in ("ESTAB", "UNCONN")))]


WELL_KNOWN = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp-client",
    69: "tftp", 80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 137: "netbios-ns", 138: "netbios-dgm",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    514: "syslog", 546: "dhcpv6-client", 547: "dhcpv6", 554: "rtsp", 587: "submission", 631: "ipp/cups",
    853: "dns-over-tls", 993: "imaps", 995: "pop3s", 1194: "openvpn", 1883: "mqtt", 1900: "ssdp",
    2049: "nfs", 3306: "mysql", 3389: "rdp", 3702: "ws-discovery", 5353: "mdns", 5355: "llmnr",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt (NEXUS)", 8080: "http-alt", 8443: "https-alt",
    9993: "zerotier", 27017: "mongodb", 41641: "tailscale", 51820: "wireguard",
}
COMMON_OUTBOUND = {53, 80, 123, 443, 853, 993, 995, 465, 587, 3478, 41641, 5228, 8443, 9993, 51820, 7844}


def service_name(port: int | None, process: str | None) -> str:
    if process:
        return process
    return WELL_KNOWN.get(port or -1, "tidak diketahui")


# --------------------------------------------------------------------------- sshd journal
_SSH_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("success", re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
                           r"(?: ssh2)?(?:: (?P<key_type>[A-Z0-9-]+) (?P<fp>SHA256:\S+))?")),
    ("failed", re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>\S+) "
                          r"port (?P<port>\d+)")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")),
    ("not_allowed", re.compile(r"^User (?P<user>\S+) from (?P<ip>\S+) not allowed because")),
    ("preauth_closed", re.compile(r"^(?:Connection closed|Disconnected) by (?:(?P<invalid>invalid)|authenticating) user "
                                  r"(?P<user>\S*) (?P<ip>\S+) port (?P<port>\d+) \[preauth\]")),
    ("max_auth", re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?"
                            r"(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("probe", re.compile(r"^(?:error: )?(?:kex_exchange_identification|banner exchange: Connection from (?P<ip>\S+) "
                         r"port (?P<port>\d+))")),
    ("probe", re.compile(r"^Unable to negotiate with (?P<ip>\S+) port (?P<port>\d+)")),
    ("connection", re.compile(r"^Connection from (?P<ip>\S+) port (?P<port>\d+) on ")),
    ("penalty", re.compile(r"^srclimit_penalise: ipv[46]: new (?P<ip>[^/\s]+)/")),
]
FAILURE_KINDS = {"failed", "invalid_user", "not_allowed", "preauth_closed", "max_auth"}


def parse_ssh(msg: str, ts: float) -> dict[str, Any] | None:
    msg = (msg or "").strip()
    for kind, rx in _SSH_PATTERNS:
        m = rx.search(msg)
        if not m:
            continue
        g = m.groupdict()
        ip = norm_ip(g.get("ip"))
        if kind != "probe" and kind != "penalty" and not ip:
            return None
        user = (g.get("user") or "")[:64] or None
        ev = {"ts": ts, "kind": kind, "username": user, "ip": ip,
              "port": int(g["port"]) if g.get("port") else None,
              "method": (g.get("method") or None), "key_type": g.get("key_type"), "fingerprint": g.get("fp"),
              "invalid_user": bool(g.get("invalid")) or kind == "invalid_user", "message": msg[:300]}
        return ev
    return None


def failure_attempts(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Failed SSH connection attempts per source IP. One TCP connection (ip, source port) counts once, however many
    log lines it produced ("Invalid user" + "Connection closed by invalid user" ...)."""
    out: dict[str, dict[str, Any]] = {}
    seen: set[tuple[str, int | None, str]] = set()
    for e in events:
        if e["kind"] not in FAILURE_KINDS or not e["ip"]:
            continue
        key = (e["ip"], e["port"], e["kind"] if e["port"] is None else "")
        if key in seen:
            continue
        seen.add(key)
        a = out.setdefault(e["ip"], {"ip": e["ip"], "count": 0, "users": set(), "root": False, "invalid": False,
                                     "first": e["ts"], "last": e["ts"]})
        a["count"] += 1
        if e["username"]:
            a["users"].add(e["username"])
        a["root"] = a["root"] or e["username"] == "root"
        a["invalid"] = a["invalid"] or e["invalid_user"]
        a["first"], a["last"] = min(a["first"], e["ts"]), max(a["last"], e["ts"])
    return out


# --------------------------------------------------------------------------- UFW
def parse_ufw_block(msg: str, ts: float) -> dict[str, Any] | None:
    if "[UFW BLOCK]" not in (msg or ""):
        return None
    kv = dict(re.findall(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|TTL|HOPLIMIT)=(\S*)", msg))
    src, dst = norm_ip(kv.get("SRC")), norm_ip(kv.get("DST"))
    if not src or not dst:
        return None
    return {"ts": ts, "in": kv.get("IN") or None, "src": src, "dst": dst, "proto": (kv.get("PROTO") or "").lower()[:8],
            "spt": int(kv["SPT"]) if kv.get("SPT", "").isdigit() else None,
            "dpt": int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None}


def unicast_to(block: dict[str, Any], own_ips: set[str]) -> bool:
    """A block that targeted this server itself (not broadcast/multicast LAN chatter)."""
    try:
        dst = ipaddress.ip_address(block["dst"])
    except ValueError:
        return False
    if dst.is_multicast or dst.is_unspecified or str(dst).endswith(".255"):
        return False
    return not own_ips or block["dst"] in own_ips


def port_scans(blocks: list[dict[str, Any]], own_ips: set[str], min_ports: int, window_s: float,
               ignore: list[Any] | None = None) -> list[dict[str, Any]]:
    """Sources that hit at least `min_ports` different destination ports of this server inside `window_s`."""
    by_src: dict[str, list[dict[str, Any]]] = {}
    for b in blocks:
        if b["dpt"] is None or not unicast_to(b, own_ips) or in_networks(b["src"], ignore or []):
            continue
        by_src.setdefault(b["src"], []).append(b)
    out = []
    for src, items in by_src.items():
        items.sort(key=lambda b: b["ts"])
        lo = 0
        best: tuple[int, float, float, set[int]] = (0, 0.0, 0.0, set())
        for hi in range(len(items)):
            while items[hi]["ts"] - items[lo]["ts"] > window_s:
                lo += 1
            ports = {b["dpt"] for b in items[lo:hi + 1]}
            if len(ports) > best[0]:
                best = (len(ports), items[lo]["ts"], items[hi]["ts"], ports)
        if best[0] >= min_ports:
            out.append({"ip": src, "ports": best[0], "first": best[1], "last": best[2],
                        "sample_ports": sorted(best[3])[:20], "packets": len(items)})
    return sorted(out, key=lambda x: -x["ports"])


def parse_ufw_status(verbose: str, numbered: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"active": None, "logging": None, "default": None, "rules": []}
    m = re.search(r"^Status:\s*(\S+)", verbose or "", re.MULTILINE)
    if m:
        out["active"] = m.group(1).lower() == "active"
    m = re.search(r"^Logging:\s*(.+)$", verbose or "", re.MULTILINE)
    out["logging"] = m.group(1).strip()[:60] if m else None
    m = re.search(r"^Default:\s*(.+)$", verbose or "", re.MULTILINE)
    out["default"] = m.group(1).strip()[:200] if m else None
    for line in (numbered or "").splitlines():
        r = re.match(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))?\s+(.+?)\s*$", line)
        if r:
            out["rules"].append({"num": int(r.group(1)), "to": r.group(2).strip()[:120], "action": r.group(3),
                                 "direction": r.group(4) or "IN", "from": r.group(5).strip()[:120],
                                 "v6": "(v6)" in line})
    return out


def ufw_allows(rules: list[dict[str, Any]], port: int, proto: str) -> bool | None:
    """Does an ALLOW/LIMIT rule admit traffic to `port`/`proto`? None when no rule mentions the port."""
    hit = None
    for r in rules:
        if r["direction"] != "IN":
            continue
        to = r["to"].replace(" (v6)", "")
        m = re.match(r"^(?:(?P<addr>\S+) )?(?P<ports>[\d,:]+)(?:/(?P<proto>tcp|udp))?(?: on \S+)?$", to)
        if not m:
            if to.startswith("Anywhere") and r["action"] in ("ALLOW", "LIMIT"):
                return True
            continue
        if m.group("proto") and m.group("proto") != proto:
            continue
        if any(_port_in(port, p) for p in m.group("ports").split(",")):
            if r["action"] in ("ALLOW", "LIMIT"):
                return True
            hit = False
    return hit


def _port_in(port: int, spec: str) -> bool:
    if ":" in spec:
        a, _, b = spec.partition(":")
        return a.isdigit() and b.isdigit() and int(a) <= port <= int(b)
    return spec.isdigit() and int(spec) == port


# --------------------------------------------------------------------------- Fail2ban
_F2B_RE = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[,.]?\d*\s+fail2ban\.\S+\s+\[\d+\]:\s+\S+\s+"
                     r"\[(?P<jail>[^\]]{1,64})\]\s+(?P<action>Restore Ban|Increase Ban|Unban|Ban|Found)\s+(?P<ip>\S+)")


def parse_fail2ban_line(line: str) -> dict[str, Any] | None:
    m = _F2B_RE.match(line or "")
    if not m:
        return None
    ip = norm_ip(m.group("ip"))
    if not ip:
        return None
    try:
        ts = time.mktime(time.strptime(m.group("date"), "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None
    action = {"Restore Ban": "ban", "Increase Ban": "ban", "Ban": "ban", "Unban": "unban", "Found": "found"}[m.group("action")]
    return {"ts": ts, "jail": m.group("jail"), "action": action, "ip": ip}


def parse_fail2ban_jail(text: str) -> dict[str, Any]:
    def num(label: str) -> int | None:
        m = re.search(rf"{label}:\s*(\d+)", text or "")
        return int(m.group(1)) if m else None
    m = re.search(r"Banned IP list:\s*(.*)$", text or "", re.MULTILINE)
    banned = [ip for ip in (norm_ip(x) for x in (m.group(1).split() if m else [])) if ip]
    return {"currently_failed": num("Currently failed"), "total_failed": num("Total failed"),
            "currently_banned": num("Currently banned"), "total_banned": num("Total banned"), "banned": banned}


def parse_ignoreip(text: str) -> list[str]:
    out = []
    for line in (text or "").splitlines():
        v = line.strip().lstrip("|`- ").strip()
        if v and not v.lower().startswith("these") and re.fullmatch(r"[0-9A-Fa-f:./]{2,64}", v):
            out.append(v)
    return out


# --------------------------------------------------------------------------- auditd / AIDE
def parse_ausearch_csv(text: str, limit: int = 200) -> list[dict[str, str]]:
    if not text or not isinstance(text, str):
        return []
    rows = list(csv.DictReader(io.StringIO(text)))
    out = []
    for r in rows[-limit:]:
        out.append({k.lower(): (v or "")[:200] for k, v in r.items() if k})
    return out


def parse_aide(text: str) -> dict[str, Any]:
    """Summary of an `aide --check` report: counts and the changed paths (first 100)."""
    text = text or ""
    def num(label: str) -> int:
        m = re.search(rf"{label} entries:\s*(\d+)", text)
        return int(m.group(1)) if m else 0
    clean = "All files match AIDE database" in text or "AIDE found NO differences" in text
    # 0.17+: "f++++++++++++++++: /etc/new", "f-----------------: /etc/gone", "f   ...    C.. : /etc/x";
    # older: "added: /etc/new", "changed: /etc/x"
    paths = re.findall(r"^(?:[fdlbcps!][^:\n]{0,40}|added|removed|changed)\s*:\s+(/\S+)", text, re.MULTILINE | re.IGNORECASE)
    return {"clean": clean, "added": num("Added"), "removed": num("Removed"), "changed": num("Changed"),
            "paths": list(dict.fromkeys(paths))[:100]}


# --------------------------------------------------------------------------- local system facts
def parse_passwd(text: str) -> dict[str, dict[str, Any]]:
    users = {}
    for line in (text or "").splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[0] and f[2].lstrip("-").isdigit():
            users[f[0]] = {"uid": int(f[2]), "gid": int(f[3]) if f[3].isdigit() else None, "home": f[5][:120],
                           "shell": f[6][:60]}
    return users


def parse_group_members(text: str, groups: tuple[str, ...] = ("sudo", "admin", "wheel", "root")) -> dict[str, list[str]]:
    out = {}
    for line in (text or "").splitlines():
        f = line.split(":")
        if len(f) >= 4 and f[0] in groups:
            out[f[0]] = sorted(m for m in f[3].split(",") if m)
    return out


def login_shell(shell: str) -> bool:
    return not any(shell.endswith(x) for x in ("nologin", "false", "sync", "shutdown", "halt"))
