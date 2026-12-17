#!/usr/bin/python3
"""nexus-fw: the only part of NEXUS that runs as root.

It owns exactly one nftables table, ``inet nexus_fw``, and nothing else: UFW, other tables, SSH configuration and
routing are never touched. NEXUS (user ``nexus``) talks to it over a unix socket with small JSON requests; the
daemon never accepts nftables text, it builds the ruleset itself from validated addresses.

Safety, enforced here and not in the web application:
- blocks of the server's own addresses/MACs, the default gateways, loopback, current SSH peers and the addresses
  NEXUS marks as protected (the administrator's own connection) are refused; a refused rule refuses the whole change;
- every change waits for confirmation: without ``confirm`` within the timeout the previous ruleset comes back
  (also when NEXUS crashed meanwhile);
- only confirmed rules are stored (/var/lib/nexus-fw/active.json) and restored when the daemon starts (boot).

Blocks in direction ``in`` drop connections the device starts towards the server (``ct direction original``):
replies to the server's own monitoring (ping, RTSP, ONVIF) still pass. Direction ``both`` isolates the device from
the server completely, monitoring included.

Python standard library only (runs with /usr/bin/python3, outside the NEXUS virtualenv).
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import pwd
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

TABLE = "nexus_fw"
MAX_RULES = 500
MIN_PREFIX = {4: 16, 6: 48}
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
TIMEOUT_RANGE = (15, 300)

log = logging.getLogger("nexus-fw")


class Refused(Exception):
    pass


# ------------------------------------------------------------------ validation
def norm_mac(value: str) -> str:
    mac = str(value).strip().lower().replace("-", ":")
    if not MAC_RE.fullmatch(mac):
        raise Refused(f"invalid MAC address: {value!r}")
    first = int(mac[:2], 16)
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or first & 1:
        raise Refused(f"broadcast/multicast/zero MAC cannot be a target: {mac}")
    return mac


def norm_net(value: str, kind: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False) if kind == "cidr" \
            else ipaddress.ip_network(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise Refused(f"invalid {'network' if kind == 'cidr' else 'IP address'}: {value!r}") from None
    addr = net.network_address
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or (kind == "cidr" and net.prefixlen == 0):
        raise Refused(f"{net} cannot be a target (loopback/unspecified/multicast/everything)")
    if kind == "cidr" and net.prefixlen < MIN_PREFIX[net.version]:
        raise Refused(f"{net} is too broad (minimum /{MIN_PREFIX[net.version]})")
    return net


def parse_rules(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise Refused("rules must be a list")
    if len(raw) > MAX_RULES:
        raise Refused(f"at most {MAX_RULES} rules")
    out = []
    for r in raw:
        if not isinstance(r, dict):
            raise Refused("each rule must be an object")
        action, kind, direction = r.get("action"), r.get("target_type"), r.get("direction", "in")
        if action not in ("block", "allow"):
            raise Refused(f"unknown action {action!r}")
        if kind not in ("mac", "ip", "cidr"):
            raise Refused(f"unknown target type {kind!r}")
        if direction not in ("in", "both"):
            raise Refused(f"unknown direction {direction!r}")
        target = norm_mac(r.get("target", "")) if kind == "mac" else norm_net(r.get("target", ""), kind)
        out_ips = []
        for ip in r.get("out_ips") or []:
            out_ips.append(norm_net(ip, "ip"))
        out.append({"id": r.get("id"), "action": action, "target_type": kind, "target": target,
                    "direction": direction, "out_ips": out_ips})
    return out


# ------------------------------------------------------------------ host facts
def _run(cmd: list[str], stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=20, check=check)


class Host:
    """Reads facts from the running system (replaceable in tests)."""

    def __init__(self, nft: str = "/usr/sbin/nft", ip: str = "/usr/sbin/ip") -> None:
        self.nft, self.ip = nft, ip

    def _json(self, *args: str) -> list[dict[str, Any]]:
        try:
            return json.loads(_run([self.ip, "-j", *args]).stdout or "[]")
        except (subprocess.SubprocessError, ValueError, OSError):
            return []

    def own(self) -> tuple[set[str], set[str]]:
        ips, macs = set(), set()
        for link in self._json("addr"):
            if link.get("address") and MAC_RE.fullmatch(str(link["address"]).lower()):
                macs.add(link["address"].lower())
            for a in link.get("addr_info", []):
                if a.get("local"):
                    ips.add(a["local"].split("%")[0])
        return ips, macs

    def gateways(self) -> set[str]:
        gws = set()
        for fam in ("-4", "-6"):
            for r in self._json(fam, "route", "show", "default"):
                if r.get("gateway"):
                    gws.add(r["gateway"].split("%")[0])
        return gws

    def neighbours(self) -> dict[str, str]:
        """ip -> mac of the neighbour table."""
        return {n["dst"].split("%")[0]: n["lladdr"].lower() for n in self._json("neigh")
                if n.get("dst") and n.get("lladdr")}

    def ssh_peers(self) -> set[str]:
        """Remote addresses of established TCP connections to local port 22 (from /proc/net/tcp*)."""
        peers = set()
        for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            try:
                lines = Path(path).read_text().splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                f = line.split()
                if len(f) < 4 or f[3] != "01":                    # 01 = ESTABLISHED
                    continue
                lport = int(f[1].split(":")[1], 16)
                if lport != 22:
                    continue
                peers.add(_proc_addr(f[2].split(":")[0], v6))
        return {p for p in peers if p}

    def apply_text(self, text: str) -> None:
        r = _run([self.nft, "-f", "-"], stdin=text, check=False)
        if r.returncode != 0:
            raise Refused(f"nft rejected the ruleset: {r.stderr.strip()[:400]}")

    def table_text(self) -> str | None:
        r = _run([self.nft, "list", "table", "inet", TABLE], check=False)
        return r.stdout if r.returncode == 0 else None

    def table_json(self) -> list[dict[str, Any]]:
        r = _run([self.nft, "-j", "list", "table", "inet", TABLE], check=False)
        if r.returncode != 0:
            return []
        try:
            return json.loads(r.stdout).get("nftables", [])
        except ValueError:
            return []

    def version(self) -> str:
        try:
            return _run([self.nft, "--version"]).stdout.strip()
        except (subprocess.SubprocessError, OSError):
            return "unknown"

    def ufw_active(self) -> bool | None:
        try:
            return _run(["systemctl", "is-active", "ufw"], check=False).stdout.strip() == "active"
        except (subprocess.SubprocessError, OSError):
            return None


def _proc_addr(hexaddr: str, v6: bool) -> str | None:
    try:
        raw = bytes.fromhex(hexaddr)
        if not v6:
            return str(ipaddress.IPv4Address(raw[::-1]))
        words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        addr = ipaddress.IPv6Address(words)
        return str(addr.ipv4_mapped) if addr.ipv4_mapped else str(addr)
    except ValueError:
        return None


# ------------------------------------------------------------------ protection + rendering
def protected_set(host: Host, extra_ips: list[str]) -> dict[str, dict[str, str]]:
    """{"ips": {ip: reason}, "macs": {mac: reason}}"""
    ips: dict[str, str] = {}
    macs: dict[str, str] = {}
    own_ips, own_macs = host.own()
    for ip in own_ips:
        ips[ip] = "alamat server ini"
    for mac in own_macs:
        macs[mac] = "MAC server ini"
    for gw in host.gateways():
        ips[gw] = "gateway/router"
    for peer in host.ssh_peers():
        ips.setdefault(peer, "sedang tersambung SSH ke server")
    for ip in extra_ips or []:
        try:
            ips.setdefault(str(ipaddress.ip_address(str(ip).split("%")[0])), "koneksi administrator yang sedang mengubah aturan")
        except ValueError:
            continue
    neigh = host.neighbours()
    for ip, reason in list(ips.items()):
        if ip in neigh:
            macs.setdefault(neigh[ip], f"{reason} ({ip})")
    return {"ips": ips, "macs": macs}


def check_protected(rules: list[dict[str, Any]], prot: dict[str, dict[str, str]]) -> list[dict[str, str]]:
    refused = []
    nets = [(ipaddress.ip_address(ip), why) for ip, why in prot["ips"].items()]
    for r in rules:
        if r["action"] != "block":
            continue
        if r["target_type"] == "mac":
            if r["target"] in prot["macs"]:
                refused.append({"target": r["target"], "reason": prot["macs"][r["target"]]})
        targets = [r["target"]] if r["target_type"] != "mac" else []
        targets += r["out_ips"]
        for net in targets:
            for addr, why in nets:
                if addr.version == net.version and addr in net:
                    refused.append({"target": str(net), "reason": f"{why} ({addr})"})
    return refused


def _elements(values: list[str]) -> str:
    return f" elements = {{ {', '.join(sorted(set(values)))} }}" if values else ""


def render(rules: list[dict[str, Any]]) -> str:
    sets: dict[str, list[str]] = {k: [] for k in ("allow_mac", "allow_v4", "allow_v6", "in_mac", "in_v4", "in_v6",
                                                    "iso_mac", "iso_v4", "iso_v6", "iso_out_v4", "iso_out_v6")}
    for r in rules:
        if r["action"] == "allow":
            pre = "allow"
        else:
            pre = "in" if r["direction"] == "in" else "iso"
        if r["target_type"] == "mac":
            sets[f"{pre}_mac"].append(r["target"])
        else:
            sets[f"{pre}_v{r['target'].version}"].append(str(r["target"]))
        if r["action"] == "block" and r["direction"] == "both":
            for ip in r["out_ips"]:
                sets[f"iso_out_v{ip.version}"].append(str(ip))
    decl = []
    for name, values in sets.items():
        if name.endswith("_mac"):
            decl.append(f"  set {name} {{ type ether_addr;{_elements(values)} }}")
        else:
            typ = "ipv4_addr" if name.endswith("v4") else "ipv6_addr"
            decl.append(f"  set {name} {{ type {typ}; flags interval; auto-merge;{_elements(values)} }}")
    return "\n".join([
        f"table inet {TABLE} {{",
        *decl,
        "  chain input {",
        "    type filter hook input priority -10; policy accept;",
        '    iifname "lo" accept',
        "    ether saddr @allow_mac accept",
        "    ip saddr @allow_v4 accept",
        "    ip6 saddr @allow_v6 accept",
        "    ether saddr @iso_mac counter drop comment \"nexus: isolated (both)\"",
        "    ip saddr @iso_v4 counter drop comment \"nexus: isolated (both)\"",
        "    ip6 saddr @iso_v6 counter drop comment \"nexus: isolated (both)\"",
        "    ether saddr @in_mac ct direction original counter drop comment \"nexus: device-initiated\"",
        "    ip saddr @in_v4 ct direction original counter drop comment \"nexus: device-initiated\"",
        "    ip6 saddr @in_v6 ct direction original counter drop comment \"nexus: device-initiated\"",
        "  }",
        "  chain output {",
        "    type filter hook output priority -10; policy accept;",
        '    oifname "lo" accept',
        "    ip daddr @allow_v4 accept",
        "    ip6 daddr @allow_v6 accept",
        "    ip daddr @iso_v4 counter drop comment \"nexus: isolated (both)\"",
        "    ip6 daddr @iso_v6 counter drop comment \"nexus: isolated (both)\"",
        "    ip daddr @iso_out_v4 counter drop comment \"nexus: isolated (both)\"",
        "    ip6 daddr @iso_out_v6 counter drop comment \"nexus: isolated (both)\"",
        "  }",
        "}",
    ]) + "\n"


def replace_script(new_table: str | None) -> str:
    """One nft transaction: create-if-missing, delete, define. Applied atomically or not at all."""
    head = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
    return head + (new_table or "")


def counters(table_json: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in table_json:
        rule = item.get("rule")
        if not rule:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                key = rule.get("comment", "") + "|" + rule.get("chain", "")
                out[key] = out.get(key, 0) + int(expr["counter"].get("packets", 0))
    return out


def rules_json(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**r, "target": str(r["target"]), "out_ips": [str(i) for i in r["out_ips"]]} for r in rules]


# ------------------------------------------------------------------ daemon
class FirewallDaemon:
    def __init__(self, host: Host, state_dir: Path, allowed_uids: set[int], clock=time.time) -> None:
        self.host = host
        self.state_dir = Path(state_dir)
        self.allowed_uids = allowed_uids
        self.clock = clock
        self.pending: dict[str, Any] | None = None
        self._timer: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    @property
    def active_file(self) -> Path:
        return self.state_dir / "active.json"

    def _load_active(self) -> list[dict[str, Any]]:
        try:
            return json.loads(self.active_file.read_text()).get("rules", [])
        except (OSError, ValueError):
            return []

    def _save_active(self, rules: list[dict[str, Any]]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.active_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"saved": self.clock(), "rules": rules}, indent=1))
        os.chmod(tmp, 0o600)
        tmp.replace(self.active_file)

    async def restore(self) -> dict[str, Any]:
        """At start: re-apply the last confirmed rules (skipping any that became protected, e.g. a new gateway)."""
        raw = self._load_active()
        if not raw:
            return {"restored": 0}
        try:
            rules = parse_rules(raw)
        except Refused as exc:
            log.error("stored rules are invalid, not restored: %s", exc)
            return {"restored": 0, "error": str(exc)}
        prot = protected_set(self.host, [])
        bad = {x["target"] for x in check_protected(rules, prot)}
        keep = [r for r in rules if str(r["target"]) not in bad and not any(str(i) in bad for i in r["out_ips"])]
        self.host.apply_text(replace_script(render(keep)))
        if bad:
            log.warning("not restored because now protected: %s", ", ".join(sorted(bad)))
        log.info("restored %d confirmed rule(s)", len(keep))
        return {"restored": len(keep), "skipped": sorted(bad)}

    async def handle(self, req: dict[str, Any]) -> dict[str, Any]:
        op = req.get("op")
        async with self._lock:
            if op == "status":
                return self._status()
            if op == "apply":
                return await self._apply(req)
            if op == "confirm":
                return self._confirm(str(req.get("token", "")))
            if op == "rollback":
                return self._rollback("requested")
            if op == "check":
                return self._check(req)
        return {"ok": False, "error": f"unknown op {op!r}"}

    def _check(self, req: dict[str, Any]) -> dict[str, Any]:
        """Validation only (the UI shows refused targets before anything is applied)."""
        try:
            rules = parse_rules(req.get("rules"))
        except Refused as exc:
            return {"ok": False, "error": str(exc)}
        refused = check_protected(rules, protected_set(self.host, req.get("protect_ips") or []))
        return {"ok": not refused, "refused": refused}

    async def _apply(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.pending:
            return {"ok": False, "error": "a previous change is still waiting for confirmation"}
        try:
            rules = parse_rules(req.get("rules"))
        except Refused as exc:
            return {"ok": False, "error": str(exc)}
        refused = check_protected(rules, protected_set(self.host, req.get("protect_ips") or []))
        if refused:
            return {"ok": False, "error": "refused: protected targets", "refused": refused}
        try:
            timeout = int(req.get("timeout") or 60)
        except (TypeError, ValueError):
            timeout = -1
        if not TIMEOUT_RANGE[0] <= timeout <= TIMEOUT_RANGE[1]:
            return {"ok": False, "error": f"timeout must be {TIMEOUT_RANGE[0]}-{TIMEOUT_RANGE[1]} s"}
        previous = self.host.table_text()
        try:
            self.host.apply_text(replace_script(render(rules)))
        except Refused as exc:
            return {"ok": False, "error": str(exc)}
        token = secrets.token_urlsafe(16)
        deadline = self.clock() + timeout
        self.pending = {"token": token, "deadline": deadline, "previous": previous, "rules": rules_json(rules)}
        self._timer = asyncio.create_task(self._expire(token, timeout))
        log.info("applied %d rule(s); waiting %d s for confirmation", len(rules), timeout)
        return {"ok": True, "token": token, "deadline": deadline, "rules": len(rules)}

    async def _expire(self, token: str, timeout: float) -> None:
        await asyncio.sleep(timeout)
        async with self._lock:
            if self.pending and self.pending["token"] == token:
                self._rollback("not confirmed in time")

    def _confirm(self, token: str) -> dict[str, Any]:
        if not self.pending:
            return {"ok": False, "error": "nothing is waiting for confirmation"}
        if not secrets.compare_digest(token, self.pending["token"]):
            return {"ok": False, "error": "wrong confirmation token"}
        self._save_active(self.pending["rules"])
        rules = len(self.pending["rules"])
        self.pending = None
        if self._timer:
            self._timer.cancel()
        log.info("change confirmed (%d rule(s) stored)", rules)
        return {"ok": True, "confirmed": rules}

    def _rollback(self, why: str) -> dict[str, Any]:
        if not self.pending:
            return {"ok": False, "error": "nothing to roll back"}
        previous = self.pending["previous"]
        try:
            self.host.apply_text(replace_script(None) if previous is None else replace_script(None) + previous)
        except Refused as exc:
            # the previous ruleset could not be loaded again: fail open by removing the NEXUS table completely
            # (never keep an unconfirmed change), and clear the pending change so later changes are not blocked
            log.error("rollback to the previous ruleset failed: %s; removing table inet %s", exc, TABLE)
            try:
                self.host.apply_text(replace_script(None))
            except Refused as exc2:
                log.error("removing table inet %s failed too: %s", TABLE, exc2)
            self.pending = None
            if self._timer and self._timer is not asyncio.current_task():
                self._timer.cancel()
            return {"ok": False, "error": f"rollback failed: {exc}; NEXUS firewall rules were removed instead"}
        self.pending = None
        if self._timer and self._timer is not asyncio.current_task():
            self._timer.cancel()
        log.warning("change rolled back (%s)", why)
        return {"ok": True, "rolled_back": True, "reason": why}

    def _status(self) -> dict[str, Any]:
        table = self.host.table_json()
        return {"ok": True, "table": bool(table), "active": self._load_active(),
                "pending": {"deadline": self.pending["deadline"], "rules": self.pending["rules"]} if self.pending else None,
                "counters": counters(table), "protected": protected_set(self.host, []),
                "nft": self.host.version(), "ufw_active": self.host.ufw_active(), "time": self.clock()}

    # ------------------------------------------------------------ socket
    async def serve_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
            if uid not in self.allowed_uids:
                # read (and ignore) the request first: closing a socket with unread data sends a reset,
                # which can make the client lose this answer
                try:
                    await asyncio.wait_for(reader.readline(), 2)
                except (asyncio.TimeoutError, ValueError):
                    pass
                writer.write(b'{"ok": false, "error": "not allowed"}\n')
                await writer.drain()
                return
            try:
                line = await asyncio.wait_for(reader.readline(), 10)
            except ValueError:               # longer than the stream limit (asyncio.LimitOverrunError)
                line = None
            if line is None or len(line) > 256 * 1024:
                resp = {"ok": False, "error": "request too large"}
            else:
                try:
                    req = json.loads(line or b"{}")
                    resp = await self.handle(req) if isinstance(req, dict) else {"ok": False, "error": "bad request"}
                except ValueError:
                    resp = {"ok": False, "error": "request is not JSON"}
            writer.write(json.dumps(resp, default=str).encode() + b"\n")
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def main_async(args) -> None:
    uids = {0}
    for name in args.allow_user:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            log.warning("user %s does not exist", name)
    daemon = FirewallDaemon(Host(), Path(args.state_dir), uids)
    try:
        await daemon.restore()
    except Refused as exc:
        log.error("restore failed: %s", exc)
    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    server = await asyncio.start_unix_server(daemon.serve_client, path=str(sock_path), limit=256 * 1024 + 2)
    os.chmod(sock_path, 0o660)
    if args.group:
        import grp
        try:
            gid = grp.getgrnam(args.group).gr_gid
            os.chown(sock_path, 0, gid)
            os.chown(sock_path.parent, 0, gid)          # NEXUS (group nexus) may enter the directory, nobody else
            os.chmod(sock_path.parent, 0o750)
        except KeyError:
            log.warning("group %s does not exist", args.group)
    log.info("listening on %s", sock_path)
    async with server:
        await server.serve_forever()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="NEXUS firewall helper (root)")
    ap.add_argument("--socket", default="/run/nexus-fw/nexus-fw.sock")
    ap.add_argument("--state-dir", default="/var/lib/nexus-fw")
    # default None: with action="append" a list default would be extended, so "nexus" would always stay allowed
    ap.add_argument("--allow-user", action="append", default=None, help="may be repeated (default: nexus)")
    ap.add_argument("--group", default="nexus")
    args = ap.parse_args(argv)
    args.allow_user = args.allow_user or ["nexus"]
    return args


def main() -> None:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    asyncio.run(main_async(args))

if __name__ == "__main__":
    main()
