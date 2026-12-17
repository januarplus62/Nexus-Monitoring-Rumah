"""Firewall Management (spec section 7) on the NEXUS side.

Rules live in the `firewall_rules` table as drafts; nothing reaches the kernel until an administrator presses
"apply". The privileged work is done by the separate root helper (firewall/fw_daemon.py, nexus-fw.service), which
validates again, refuses protected targets and rolls the change back unless NEXUS confirms it in time.

Scope (honest): this server is not the network gateway, so a block only affects traffic between a device and this
server. It does not cut a device's internet access (that is the router's MAC filter).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("nexus.firewall")

DEFAULT_SOCKET = "/run/nexus-fw/nexus-fw.sock"
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
FIELDS = ("id", "name", "action", "target_type", "target", "direction", "enabled", "applied", "comment",
          "created_by", "created_at", "updated_at")


class FirewallError(Exception):
    def __init__(self, message: str, status: int = 400, refused: list | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.refused = refused or []


class HelperUnavailable(FirewallError):
    def __init__(self, message: str) -> None:
        super().__init__(message, 503)


def normalize_target(target_type: str, target: str) -> str:
    t = (target or "").strip()
    if target_type == "mac":
        mac = t.lower().replace("-", ":")
        if not MAC_RE.fullmatch(mac):
            raise FirewallError("MAC address must look like aa:bb:cc:dd:ee:ff")
        if int(mac[:2], 16) & 1 or mac in ("00:00:00:00:00:00",):
            raise FirewallError("broadcast/multicast/zero MAC cannot be a target")
        return mac
    try:
        if target_type == "ip":
            addr = ipaddress.ip_address(t)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                raise FirewallError("loopback/unspecified/multicast address cannot be a target")
            return str(addr)
        if target_type == "cidr":
            net = ipaddress.ip_network(t, strict=False)
            if net.prefixlen < (16 if net.version == 4 else 48):
                raise FirewallError("network is too broad (minimum /16 for IPv4, /48 for IPv6)")
            return str(net)
    except ValueError:
        raise FirewallError(f"invalid {'IP address' if target_type == 'ip' else 'network'}") from None
    raise FirewallError("target_type must be mac, ip or cidr")


class HelperClient:
    def __init__(self, socket_path: str = DEFAULT_SOCKET, timeout: float = 30.0,
                 label: str = "firewall helper (nexus-fw.service)", limit: int = 4 * 1024 * 1024) -> None:
        self.socket_path = socket_path
        self.timeout = timeout
        self.label = label
        self.limit = limit

    def installed(self) -> bool:
        return Path(self.socket_path).exists()

    async def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.installed():
            raise HelperUnavailable(f"{self.label} is not installed or not running")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(self.socket_path, limit=self.limit),
                                                    self.timeout)
        except (OSError, asyncio.TimeoutError) as exc:
            raise HelperUnavailable(f"cannot reach the {self.label}: {type(exc).__name__}: {exc}") from None
        try:
            writer.write(json.dumps(payload).encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), self.timeout)
        except (OSError, asyncio.TimeoutError, ValueError) as exc:   # ValueError: answer over the limit
            raise HelperUnavailable(f"{self.label} did not answer: {type(exc).__name__}") from None
        finally:
            writer.close()
        try:
            return json.loads(line)
        except ValueError:
            raise HelperUnavailable(f"{self.label} sent an invalid answer") from None


class FirewallManager:
    name = "firewall"

    def __init__(self, db, client: HelperClient, confirm_timeout: int = 60, clock=time.time) -> None:
        self.db = db
        self.client = client
        self.confirm_timeout = confirm_timeout
        self.clock = clock
        self._pending: dict[str, Any] | None = None       # token stays on the server; the browser never sees it
        self._lock = asyncio.Lock()

    async def start(self, engine) -> None:
        return None

    async def stop(self) -> None:
        return None

    # ------------------------------------------------------------ rules (drafts)
    def list_rules(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM firewall_rules ORDER BY id")
        return [{k: r[k] for k in FIELDS} | {"enabled": bool(r["enabled"]), "applied": bool(r["applied"])} for r in rows]

    def get(self, rule_id: int) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,))
        if not row:
            raise FirewallError("rule not found", 404)
        return {k: row[k] for k in FIELDS} | {"enabled": bool(row["enabled"]), "applied": bool(row["applied"])}

    def create(self, data: dict[str, Any], user_id: int | None) -> dict[str, Any]:
        action = data.get("action", "block")
        if action not in ("block", "allow"):
            raise FirewallError("action must be block or allow")
        direction = data.get("direction", "in")
        if direction not in ("in", "both"):
            raise FirewallError("direction must be in or both")
        ttype = data.get("target_type")
        target = normalize_target(ttype, data.get("target", ""))
        name = " ".join(str(data.get("name") or "").split())[:80] or self._default_name(ttype, target)
        comment = str(data.get("comment") or "")[:300]
        now = self.clock()
        if self.db.query_one("SELECT 1 FROM firewall_rules WHERE action=? AND target_type=? AND target=? AND direction=?",
                             (action, ttype, target, direction)):
            raise FirewallError("the same rule already exists", 409)
        rid = self.db.execute(
            "INSERT INTO firewall_rules(name, action, target_type, target, direction, enabled, applied, comment,"
            " created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,0,?,?,?,?)",
            (name, action, ttype, target, direction, 1 if data.get("enabled", True) else 0, comment, user_id, now, now))
        return self.get(rid)

    def _default_name(self, ttype: str, target: str) -> str:
        col = "mac" if ttype == "mac" else "ip"
        row = self.db.query_one(f"SELECT custom_name, hostname, vendor FROM devices WHERE {col} = ?", (target,))
        if row:
            return (row["custom_name"] or row["hostname"] or row["vendor"] or target)[:80]
        return target

    def update(self, rule_id: int, data: dict[str, Any]) -> dict[str, Any]:
        cur = self.get(rule_id)
        sets, params = [], []
        if "enabled" in data:
            sets.append("enabled = ?")
            params.append(1 if data["enabled"] else 0)
        if "name" in data:
            sets.append("name = ?")
            params.append(" ".join(str(data["name"] or "").split())[:80] or cur["target"])
        if "comment" in data:
            sets.append("comment = ?")
            params.append(str(data["comment"] or "")[:300])
        if "direction" in data:
            if data["direction"] not in ("in", "both"):
                raise FirewallError("direction must be in or both")
            sets.append("direction = ?")
            params.append(data["direction"])
        if not sets:
            return cur
        sets.append("updated_at = ?")
        params.append(self.clock())
        self.db.execute(f"UPDATE firewall_rules SET {', '.join(sets)} WHERE id = ?", (*params, rule_id))
        return self.get(rule_id)

    def delete(self, rule_id: int) -> dict[str, Any]:
        cur = self.get(rule_id)
        self.db.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
        return cur

    # ------------------------------------------------------------ what would be applied
    def desired(self) -> list[dict[str, Any]]:
        out = []
        for r in self.list_rules():
            if not r["enabled"]:
                continue
            item = {"id": r["id"], "action": r["action"], "target_type": r["target_type"], "target": r["target"],
                    "direction": r["direction"], "out_ips": []}
            if r["target_type"] == "mac" and r["action"] == "block" and r["direction"] == "both":
                # outgoing packets carry no source MAC of the device: use the addresses NEXUS currently knows for it
                dev = self.db.query_one("SELECT ip, ipv6 FROM devices WHERE mac = ?", (r["target"],))
                if dev:
                    item["out_ips"] = [a for a in (dev["ip"], dev["ipv6"]) if a]
            out.append(item)
        return out

    def warnings(self, rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Blocks that hit cameras (used by NEXUS live view and by any other local recorder)."""
        cams = self.db.query("SELECT name, ip FROM cameras")
        cam_ips = {c["ip"]: c["name"] for c in cams}
        out = []
        for r in rules if rules is not None else self.desired():
            if r["action"] != "block":
                continue
            ips = set(r.get("out_ips") or [])
            if r["target_type"] == "mac":
                dev = self.db.query_one("SELECT ip FROM devices WHERE mac = ?", (r["target"],))
                if dev and dev["ip"]:
                    ips.add(dev["ip"])
            elif r["target_type"] == "ip":
                ips.add(r["target"])
            else:
                net = ipaddress.ip_network(r["target"])
                ips |= {ip for ip in cam_ips if ipaddress.ip_address(ip).version == net.version
                        and ipaddress.ip_address(ip) in net}
            hit = sorted({cam_ips[ip] for ip in ips if ip in cam_ips})
            if hit:
                effect = ("live view NEXUS dan perekaman kamera akan terputus" if r["direction"] == "both" else
                          "kamera tidak bisa memulai koneksi ke server; live view dan rekaman yang dimulai server tetap jalan")
                out.append({"rule_id": r.get("id"), "target": r["target"], "cameras": hit, "effect": effect})
        return out

    # ------------------------------------------------------------ helper operations
    async def status(self) -> dict[str, Any]:
        base = {"installed": self.client.installed(), "socket": self.client.socket_path}
        if not base["installed"]:
            return base | {"available": False, "error": "firewall helper (nexus-fw.service) is not installed"}
        try:
            st = await self.client.request({"op": "status"})
        except HelperUnavailable as exc:
            return base | {"available": False, "error": str(exc)}
        active_ids = {r.get("id") for r in st.get("active", [])}
        return base | {"available": bool(st.get("ok")), "table": st.get("table"), "nft": st.get("nft"),
                       "ufw_active": st.get("ufw_active"), "counters": st.get("counters", {}),
                       "protected": st.get("protected", {}), "active_rule_ids": sorted(i for i in active_ids if i),
                       "pending": ({"deadline": self._pending["deadline"], "rule_ids": self._pending["rule_ids"]}
                                   if self._pending else (st.get("pending") and {"deadline": st["pending"]["deadline"],
                                                                                 "rule_ids": []}))}

    async def check(self, protect_ips: list[str]) -> dict[str, Any]:
        rules = await asyncio.to_thread(self.desired)
        res = await self.client.request({"op": "check", "rules": rules, "protect_ips": protect_ips})
        return {"ok": bool(res.get("ok")), "refused": res.get("refused", []), "error": res.get("error"),
                "rules": len(rules), "warnings": await asyncio.to_thread(self.warnings, rules)}

    async def apply(self, protect_ips: list[str]) -> dict[str, Any]:
        async with self._lock:
            if self._pending:
                raise FirewallError("a change is already waiting for confirmation", 409)
            rules = await asyncio.to_thread(self.desired)
            res = await self.client.request({"op": "apply", "rules": rules, "protect_ips": protect_ips,
                                             "timeout": self.confirm_timeout})
            if not res.get("ok"):
                raise FirewallError(res.get("error") or "the firewall helper refused the change", 422,
                                    res.get("refused"))
            self._pending = {"token": res["token"], "deadline": res["deadline"], "rule_ids": [r["id"] for r in rules]}
            asyncio.get_running_loop().call_later(self.confirm_timeout + 1, self._forget_pending, res["token"])
            return {"applied": len(rules), "deadline": res["deadline"], "timeout": self.confirm_timeout}

    def _forget_pending(self, token: str) -> None:
        if self._pending and self._pending["token"] == token:
            log.warning("firewall change was not confirmed in time; the helper rolled it back")
            self._pending = None

    async def confirm(self) -> dict[str, Any]:
        async with self._lock:
            if not self._pending:
                raise FirewallError("nothing is waiting for confirmation (it may have been rolled back)", 409)
            res = await self.client.request({"op": "confirm", "token": self._pending["token"]})
            if not res.get("ok"):
                self._pending = None
                raise FirewallError(res.get("error") or "confirmation failed", 409)
            ids = self._pending["rule_ids"]
            self._pending = None

            def mark() -> None:
                self.db.execute("UPDATE firewall_rules SET applied = 0")
                if ids:
                    self.db.execute(f"UPDATE firewall_rules SET applied = 1 WHERE id IN ({','.join('?' * len(ids))})", ids)
                self.sync_blocked_devices()
            await asyncio.to_thread(mark)
            return {"confirmed": len(ids)}

    def sync_blocked_devices(self) -> None:
        """devices.is_blocked = the device is hit by a block rule that is applied in the kernel."""
        rules = self.db.query("SELECT target_type, target FROM firewall_rules WHERE applied = 1 AND enabled = 1"
                              " AND action = 'block'")
        macs = {r["target"] for r in rules if r["target_type"] == "mac"}
        nets = [ipaddress.ip_network(r["target"]) for r in rules if r["target_type"] != "mac"]
        for dev in self.db.query("SELECT id, mac, ip, is_blocked FROM devices"):
            hit = dev["mac"] in macs if dev["mac"] else False
            if not hit and dev["ip"]:
                try:
                    addr = ipaddress.ip_address(dev["ip"])
                    hit = any(addr.version == n.version and addr in n for n in nets)
                except ValueError:
                    pass
            if bool(dev["is_blocked"]) != hit:
                self.db.execute("UPDATE devices SET is_blocked = ? WHERE id = ?", (int(hit), dev["id"]))

    async def rollback(self) -> dict[str, Any]:
        async with self._lock:
            res = await self.client.request({"op": "rollback"})
            self._pending = None
            if not res.get("ok"):
                raise FirewallError(res.get("error") or "rollback failed", 409)
            return {"rolled_back": True}

    def history(self, limit: int = 200) -> list[dict[str, Any]]:
        return self.db.query("SELECT id, ts, username, action, target, detail, client_ip, success FROM audit_logs"
                             " WHERE action LIKE 'firewall.%' ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
