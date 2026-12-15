"""Device inventory: applies scan observations, tracks history and lets the
administrator rename, recategorize, annotate, unmonitor or delete devices.

All methods are synchronous (sqlite3); call them via asyncio.to_thread.
"""
from __future__ import annotations

import json
import math
import time
from typing import Any

from database.database import Database

MAX_NAME = 64
MAX_NOTES = 2000
DEFAULT_KNOWN_AFTER = 3 * 86400       # uninterrupted online time after which a device becomes known automatically
SORT_COLUMNS = {"ip": "ip_sort", "name": "display_name", "last_seen": "d.last_seen",
                "first_seen": "d.first_seen", "status": "d.status", "category": "c.name",
                "latency": "d.last_response_ms"}

_LIST_SQL = """
SELECT d.*, c.name AS category,
       COALESCE(d.custom_name, d.hostname, d.ip, d.mac) AS display_name,
       (SELECT group_concat(k.name, ', ') FROM cameras k
         WHERE k.device_id = d.id OR (k.device_id IS NULL AND k.ip = d.ip AND d.status != 'offline')) AS camera_names
FROM devices d LEFT JOIN device_categories c ON c.id = d.category_id
"""


class DeviceError(ValueError):
    pass


class NotFound(LookupError):
    pass


def _ip_sort_key(ip: str | None) -> int:
    if not ip or ip.count(".") != 3:
        return 2**32
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def _row(r: dict[str, Any]) -> dict[str, Any]:
    r = dict(r)
    r["open_ports"] = json.loads(r["open_ports"]) if r.get("open_ports") else None
    for k in ("mac_random", "is_monitored", "is_blocked", "is_self", "category_manual", "is_known"):
        if k in r:
            r[k] = bool(r[k])
    r.pop("ip_sort", None)
    return r


class DeviceManager:
    def __init__(self, db: Database) -> None:
        self.db = db
        self._cat_cache: dict[str, int] | None = None

    # ------------------------------------------------------------ categories
    def categories(self) -> list[dict[str, Any]]:
        return self.db.query("SELECT id, name, is_builtin FROM device_categories ORDER BY id")

    def category_id(self, name: str) -> int:
        if self._cat_cache is None or name not in self._cat_cache:
            self._cat_cache = {c["name"]: c["id"] for c in self.categories()}
        if name not in self._cat_cache:
            raise DeviceError(f"unknown category: {name}")
        return self._cat_cache[name]

    # ------------------------------------------------------------ interfaces
    def upsert_interfaces(self, interfaces: list[dict[str, Any]]) -> None:
        now = time.time()
        with self.db.transaction() as conn:
            for i in interfaces:
                conn.execute(
                    "INSERT INTO network_interfaces(name, mac, ipv4, ipv6, kind, is_up, speed_mbps, mtu, updated_at)"
                    " VALUES (:name,:mac,:ipv4,:ipv6,:kind,:is_up,:speed_mbps,:mtu,:now)"
                    " ON CONFLICT(name) DO UPDATE SET mac=excluded.mac, ipv4=excluded.ipv4, ipv6=excluded.ipv6,"
                    " kind=excluded.kind, is_up=excluded.is_up, speed_mbps=excluded.speed_mbps, mtu=excluded.mtu,"
                    " updated_at=excluded.updated_at", {**i, "now": now})
            names = [i["name"] for i in interfaces]
            conn.execute(f"DELETE FROM network_interfaces WHERE name NOT IN ({','.join('?' * len(names))})", names)

    def interfaces(self) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM network_interfaces ORDER BY name")

    # ------------------------------------------------------------ scanning
    def monitored_targets(self) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, mac, ip, interface, is_self, ports_checked_at, hostname_checked_at"
            " FROM devices WHERE is_monitored = 1")

    def apply_scan(self, observations: list[dict[str, Any]], now: float, offline_after: int = 2,
                   known_after: float | None = DEFAULT_KNOWN_AFTER) -> dict[str, Any]:
        """Merge one scan into the inventory. Returns counts and events to publish.

        `known_after` (seconds, None/0 = off): a device online without a single disconnect for that long becomes
        known automatically, unless an administrator already decided (known_source = 'manual')."""
        events: list[tuple[str, dict[str, Any]]] = []
        new = online = offline = 0
        seen_macs = set()
        with self.db.transaction() as conn:
            for o in observations:
                mac = o["mac"]
                seen_macs.add(mac)
                cur = conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
                cat_id = self.category_id(o["category"])
                ports_json = json.dumps(o["open_ports"]) if o.get("open_ports") is not None else None
                if cur is None:
                    if not o["alive"]:
                        continue  # no evidence it exists right now; do not invent devices
                    dev_id = conn.execute(
                        "INSERT INTO devices(mac, ip, ipv6, interface, hostname, vendor, category_id, category_reason,"
                        " os_guess, ttl, status, detection_method, last_response_ms, mac_random, open_ports,"
                        " ports_checked_at, hostname_checked_at, is_self, first_seen, last_seen, updated_at, online_since)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,'online',?,?,?,?,?,?,?,?,?,?,?)",
                        (mac, o["ip"], o.get("ipv6"), o.get("interface"), o.get("hostname"), o.get("vendor"),
                         cat_id, o["category_reason"], o.get("os_guess"), o.get("ttl"), ",".join(o["methods"]),
                         o.get("rtt_ms"), int(o["mac_random"]), ports_json,
                         now if o.get("open_ports") is not None else None,
                         now if o.get("hostname_checked") else None, int(o["is_self"]), now, now, now, now)).lastrowid
                    conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, response_ms, detail)"
                                 " VALUES (?,?,'new',?,'online',?,?)",
                                 (dev_id, now, o["ip"], o.get("rtt_ms"), ",".join(o["methods"])))
                    new += 1
                    events.append(("device.new", {"id": dev_id, "mac": mac, "ip": o["ip"], "vendor": o.get("vendor"),
                                                  "category": o["category"], "hostname": o.get("hostname")}))
                    continue

                dev = dict(cur)
                if not dev["is_monitored"]:
                    continue
                updates: dict[str, Any] = {"updated_at": now}
                if o["alive"]:
                    updates.update(last_seen=now, miss_count=0, detection_method=",".join(o["methods"]),
                                   last_response_ms=o.get("rtt_ms"))
                    if o.get("ttl") is not None:
                        updates.update(ttl=o["ttl"], os_guess=o.get("os_guess"))
                    if o["ip"] and o["ip"] != dev["ip"]:
                        updates["ip"] = o["ip"]
                        conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                                     " VALUES (?,?,'ip_change',?,?,?)",
                                     (dev["id"], now, o["ip"], "online", f"{dev['ip']} -> {o['ip']}"))
                        events.append(("device.ip_changed", {"id": dev["id"], "mac": mac, "old": dev["ip"], "new": o["ip"]}))
                    if dev["status"] == "online" and dev["online_since"] is None:
                        updates["online_since"] = now          # e.g. monitoring re-enabled: count from now
                    if dev["status"] != "online":
                        updates.update(status="online", online_since=now)
                        online += 1
                        conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, response_ms, detail)"
                                     " VALUES (?,?,'online',?,'online',?,?)",
                                     (dev["id"], now, o["ip"], o.get("rtt_ms"), ",".join(o["methods"])))
                        events.append(("device.online", {"id": dev["id"], "mac": mac, "ip": o["ip"] or dev["ip"],
                                                         "name": dev["custom_name"] or dev["hostname"]}))
                    if o.get("ipv6"):
                        updates["ipv6"] = o["ipv6"]
                    if o.get("interface"):
                        updates["interface"] = o["interface"]
                else:
                    miss = dev["miss_count"] + 1
                    updates["miss_count"] = miss
                    if miss >= offline_after and dev["status"] != "offline":
                        updates.update(status="offline", online_since=None)
                        offline += 1
                        conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                                     " VALUES (?,?,'offline',?,'offline',?)",
                                     (dev["id"], now, dev["ip"], f"no response to ARP/ICMP/TCP in {miss} scans"))
                        events.append(("device.offline", {"id": dev["id"], "mac": mac, "ip": dev["ip"],
                                                          "name": dev["custom_name"] or dev["hostname"]}))
                if o.get("vendor"):
                    updates["vendor"] = o["vendor"]
                if o.get("hostname_checked"):
                    updates["hostname_checked_at"] = now
                    if o.get("hostname"):
                        updates["hostname"] = o["hostname"]
                if o.get("open_ports") is not None:
                    updates.update(open_ports=ports_json, ports_checked_at=now)
                if not dev["category_manual"]:
                    # keep a port-derived category if this scan had no port data
                    if o.get("open_ports") is not None or dev["category_id"] is None or o["is_self"] or o["is_gateway"] \
                            or not dev["open_ports"]:
                        updates.update(category_id=cat_id, category_reason=o["category_reason"])
                sets = ", ".join(f"{k} = :{k}" for k in updates)
                conn.execute(f"UPDATE devices SET {sets} WHERE id = :id", {**updates, "id": dev["id"]})

            # monitored devices with no observation at all this scan
            rows = conn.execute("SELECT * FROM devices WHERE is_monitored = 1 AND is_self = 0").fetchall()
            for r in rows:
                if r["mac"] in seen_macs or r["mac"] is None:
                    continue
                miss = r["miss_count"] + 1
                status = r["status"]
                if miss >= offline_after and status != "offline":
                    status = "offline"
                    offline += 1
                    conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                                 " VALUES (?,?,'offline',?,'offline','not present in neighbor table')",
                                 (r["id"], now, r["ip"]))
                    events.append(("device.offline", {"id": r["id"], "mac": r["mac"], "ip": r["ip"],
                                                      "name": r["custom_name"] or r["hostname"]}))
                conn.execute("UPDATE devices SET miss_count = ?, status = ?, updated_at = ?,"
                             " online_since = CASE WHEN ? = 'offline' THEN NULL ELSE online_since END WHERE id = ?",
                             (miss, status, now, status, r["id"]))

            # uninterrupted online long enough -> known (administrator decisions are never overridden)
            if known_after:
                due = conn.execute(
                    "SELECT id, mac, ip, hostname, custom_name, online_since FROM devices"
                    " WHERE is_known = 0 AND is_self = 0 AND is_monitored = 1 AND known_source IS NULL"
                    " AND status = 'online' AND online_since IS NOT NULL AND online_since <= ?",
                    (now - known_after,)).fetchall()
                for r in due:
                    conn.execute("UPDATE devices SET is_known = 1, known_at = ?, known_source = 'auto', updated_at = ?"
                                 " WHERE id = ?", (now, now, r["id"]))
                    conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                                 " VALUES (?,?,'known',?,'online',?)",
                                 (r["id"], now, r["ip"], json.dumps({"is_known": 1, "source": "auto",
                                                                     "online_since": r["online_since"]})))
                    events.append(("device.known", {"id": r["id"], "mac": r["mac"], "ip": r["ip"], "auto": True,
                                                    "name": r["custom_name"] or r["hostname"],
                                                    "online_since": r["online_since"]}))
        return {"new": new, "online": online, "offline": offline, "events": events}

    # ------------------------------------------------------------ queries
    def list_devices(self, *, search: str | None = None, category: str | None = None, status: str | None = None,
                     new_since: float | None = None, monitored: bool | None = None, known: bool | None = None,
                     named: bool | None = None, page: int = 1,
                     per_page: int = 50, sort: str = "ip", order: str = "asc") -> dict[str, Any]:
        if sort not in SORT_COLUMNS:
            raise DeviceError(f"invalid sort column: {sort}")
        if order not in ("asc", "desc"):
            raise DeviceError("order must be asc or desc")
        if status and status not in ("online", "offline", "unknown"):
            raise DeviceError(f"invalid status: {status}")
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 500))
        where, params = [], []
        if search:
            like = f"%{search.strip()[:64]}%"
            where.append("(d.ip LIKE ? OR d.mac LIKE ? OR d.hostname LIKE ? OR d.custom_name LIKE ?"
                         " OR d.vendor LIKE ? OR d.notes LIKE ?)")
            params += [like] * 6
        if category:
            where.append("c.name = ?")
            params.append(category)
        if status:
            where.append("d.status = ?")
            params.append(status)
        if new_since is not None:
            where.append("d.first_seen >= ?")
            params.append(new_since)
        if monitored is not None:
            where.append("d.is_monitored = ?")
            params.append(int(monitored))
        if known is not None:
            where.append("d.is_known = ?")
            params.append(int(known))
        if named is not None:
            where.append("d.custom_name IS NOT NULL" if named else "d.custom_name IS NULL")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.db.connection() as conn:
            conn.create_function("ip_sort_key", 1, _ip_sort_key, deterministic=True)
            total = conn.execute(f"SELECT COUNT(*) FROM devices d LEFT JOIN device_categories c ON c.id = d.category_id"
                                 f"{clause}", params).fetchone()[0]
            sql = (_LIST_SQL.replace("SELECT d.*,", "SELECT d.*, ip_sort_key(d.ip) AS ip_sort,") + clause +
                   f" ORDER BY {SORT_COLUMNS[sort]} {order.upper()}, d.id"
                   " LIMIT ? OFFSET ?")
            rows = conn.execute(sql, params + [per_page, (page - 1) * per_page]).fetchall()
        return {"items": [_row(dict(r)) for r in rows], "total": total, "page": page, "per_page": per_page,
                "pages": max(1, math.ceil(total / per_page))}

    def get_device(self, device_id: int) -> dict[str, Any]:
        row = self.db.query_one(_LIST_SQL + " WHERE d.id = ?", (device_id,))
        if not row:
            raise NotFound(f"device {device_id} not found")
        return _row(row)

    def history(self, device_id: int, limit: int = 100, before: float | None = None) -> list[dict[str, Any]]:
        self.get_device(device_id)
        limit = max(1, min(int(limit), 1000))
        if before:
            return self.db.query("SELECT * FROM device_history WHERE device_id = ? AND ts < ? ORDER BY ts DESC, id DESC LIMIT ?",
                                 (device_id, before, limit))
        return self.db.query("SELECT * FROM device_history WHERE device_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
                             (device_id, limit))

    def summary(self) -> dict[str, Any]:
        rows = self.db.query("SELECT d.status, c.name AS category, COUNT(*) n FROM devices d"
                             " LEFT JOIN device_categories c ON c.id = d.category_id"
                             " WHERE d.is_monitored = 1 GROUP BY d.status, c.name")
        by_status: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for r in rows:
            by_status[r["status"]] = by_status.get(r["status"], 0) + r["n"]
            by_category[r["category"] or "Unknown Device"] = by_category.get(r["category"] or "Unknown Device", 0) + r["n"]
        new24 = self.db.query_one("SELECT COUNT(*) n FROM devices WHERE first_seen >= ?", (time.time() - 86400,))["n"]
        unknown = self.db.query_one("SELECT COUNT(*) n FROM devices WHERE is_known = 0 AND is_self = 0")["n"]
        return {"total": sum(by_status.values()), "by_status": by_status, "by_category": by_category,
                "new_24h": new24, "unknown": unknown}

    def mark_known(self, device_ids: list[int], known: bool = True) -> list[int]:
        """Bulk confirm (or un-confirm) devices as known. Returns the ids actually changed."""
        ids = sorted({int(i) for i in device_ids})[:1000]
        if not ids:
            return []
        now = time.time()
        marks = ",".join("?" * len(ids))
        with self.db.transaction() as conn:
            changed = [r[0] for r in conn.execute(
                f"SELECT id FROM devices WHERE id IN ({marks}) AND is_known != ?", (*ids, int(known)))]
            for dev_id in changed:
                conn.execute("UPDATE devices SET is_known = ?, known_at = ?, known_source = 'manual', updated_at = ?"
                             " WHERE id = ?", (int(known), now if known else None, now, dev_id))
                conn.execute("INSERT INTO device_history(device_id, ts, event, status, detail)"
                             " SELECT id, ?, 'updated', status, ? FROM devices WHERE id = ?",
                             (now, json.dumps({"is_known": int(known)}), dev_id))
        return changed

    # ------------------------------------------------------------ admin edits
    def update_device(self, device_id: int, *, custom_name: str | None = None, category: str | None = None,
                      notes: str | None = None, is_monitored: bool | None = None,
                      is_known: bool | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        """Returns (new_device, changes) where changes maps field -> [old, new]."""
        dev = self.get_device(device_id)
        updates: dict[str, Any] = {}
        if custom_name is not None:
            name = " ".join(custom_name.split())
            if len(name) > MAX_NAME:
                raise DeviceError(f"name longer than {MAX_NAME} characters")
            updates["custom_name"] = name or None
        if category is not None:
            if category == "auto":
                updates["category_manual"] = 0
            else:
                updates["category_id"] = self.category_id(category)
                updates["category_manual"] = 1
                updates["category_reason"] = "set manually by administrator"
        if notes is not None:
            if len(notes) > MAX_NOTES:
                raise DeviceError(f"notes longer than {MAX_NOTES} characters")
            updates["notes"] = notes
        if is_monitored is not None:
            updates["is_monitored"] = int(bool(is_monitored))
            if not is_monitored:
                updates["online_since"] = None          # not observed any more: the online period restarts later
        if is_known is not None and bool(is_known) != dev["is_known"]:
            updates["is_known"] = int(bool(is_known))
            updates["known_at"] = time.time() if is_known else None
            updates["known_source"] = "manual"
        if not updates:
            raise DeviceError("no changes supplied")
        updates["updated_at"] = time.time()
        history = {k: v for k, v in updates.items() if k not in ("updated_at", "known_at", "known_source", "online_since")}
        sets = ", ".join(f"{k} = :{k}" for k in updates)
        with self.db.transaction() as conn:
            conn.execute(f"UPDATE devices SET {sets} WHERE id = :id", {**updates, "id": device_id})
            conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail) VALUES (?,?,'updated',?,?,?)",
                         (device_id, updates["updated_at"], dev["ip"], dev["status"],
                          json.dumps(history)))
        new = self.get_device(device_id)
        changes = {k: [dev.get(k), new.get(k)] for k in ("custom_name", "category", "notes", "is_monitored", "is_known")
                   if dev.get(k) != new.get(k)}
        return new, changes

    def delete_device(self, device_id: int) -> dict[str, Any]:
        dev = self.get_device(device_id)
        if dev["is_self"]:
            raise DeviceError("the NEXUS server itself cannot be removed")
        self.db.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        return dev

    # ------------------------------------------------------------ bulk edits
    MAX_BULK = 1000

    @classmethod
    def _ids(cls, device_ids: list[int]) -> list[int]:
        ids = sorted({int(i) for i in device_ids})
        if not ids:
            raise DeviceError("no devices selected")
        if len(ids) > cls.MAX_BULK:
            raise DeviceError(f"at most {cls.MAX_BULK} devices at once")
        return ids

    def bulk_update(self, device_ids: list[int], *, category: str | None = None, is_monitored: bool | None = None,
                    is_known: bool | None = None) -> list[int]:
        """Apply the same category / monitoring / known flag to many devices. Returns ids actually changed."""
        ids = self._ids(device_ids)
        if category is None and is_monitored is None and is_known is None:
            raise DeviceError("no changes supplied")
        cat_id = self.category_id(category) if category not in (None, "auto") else None
        now = time.time()
        marks = ",".join("?" * len(ids))
        changed: list[int] = []
        with self.db.transaction() as conn:
            rows = conn.execute(f"SELECT * FROM devices WHERE id IN ({marks})", ids).fetchall()
            for r in rows:
                upd: dict[str, Any] = {}
                if category == "auto" and r["category_manual"]:
                    upd["category_manual"] = 0
                elif cat_id is not None and (r["category_id"] != cat_id or not r["category_manual"]):
                    upd.update(category_id=cat_id, category_manual=1, category_reason="set manually by administrator")
                if is_monitored is not None and bool(r["is_monitored"]) != is_monitored:
                    upd["is_monitored"] = int(is_monitored)
                    if not is_monitored:
                        upd["online_since"] = None
                if is_known is not None and not r["is_self"] and bool(r["is_known"]) != is_known:
                    upd.update(is_known=int(is_known), known_at=now if is_known else None, known_source="manual")
                if not upd:
                    continue
                history = {k: v for k, v in upd.items() if k not in ("known_at", "known_source", "online_since")}
                upd["updated_at"] = now
                conn.execute(f"UPDATE devices SET {', '.join(f'{k} = :{k}' for k in upd)} WHERE id = :id",
                             {**upd, "id": r["id"]})
                conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                             " VALUES (?,?,'updated',?,?,?)", (r["id"], now, r["ip"], r["status"], json.dumps(history)))
                changed.append(r["id"])
        return changed

    def bulk_rename(self, names: dict[int, str]) -> list[dict[str, Any]]:
        """Set custom names for many devices at once ({id: name}; empty name clears it).
        Returns [{id, old, new}] for the devices whose name changed."""
        if not names:
            raise DeviceError("no names supplied")
        if len(names) > self.MAX_BULK:
            raise DeviceError(f"at most {self.MAX_BULK} devices at once")
        clean: dict[int, str | None] = {}
        for dev_id, raw in names.items():
            name = " ".join(str(raw or "").split())
            if len(name) > MAX_NAME:
                raise DeviceError(f"name longer than {MAX_NAME} characters")
            clean[int(dev_id)] = name or None
        now = time.time()
        out = []
        with self.db.transaction() as conn:
            for dev_id, name in clean.items():
                r = conn.execute("SELECT id, ip, status, custom_name FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if r is None:
                    raise NotFound(f"device {dev_id} not found")
                if r["custom_name"] == name:
                    continue
                conn.execute("UPDATE devices SET custom_name = ?, updated_at = ? WHERE id = ?", (name, now, dev_id))
                conn.execute("INSERT INTO device_history(device_id, ts, event, ip, status, detail)"
                             " VALUES (?,?,'updated',?,?,?)",
                             (dev_id, now, r["ip"], r["status"], json.dumps({"custom_name": name})))
                out.append({"id": dev_id, "old": r["custom_name"], "new": name})
        return out

    def bulk_delete(self, device_ids: list[int]) -> list[dict[str, Any]]:
        """Delete many devices (with their history). The NEXUS server itself is skipped.
        Returns the deleted rows (id, mac, ip, display_name)."""
        ids = self._ids(device_ids)
        marks = ",".join("?" * len(ids))
        with self.db.transaction() as conn:
            rows = [dict(r) for r in conn.execute(
                f"SELECT id, mac, ip, COALESCE(custom_name, hostname, ip, mac) AS display_name FROM devices"
                f" WHERE id IN ({marks}) AND is_self = 0", ids)]
            if rows:
                conn.execute(f"DELETE FROM devices WHERE id IN ({','.join('?' * len(rows))})", [r["id"] for r in rows])
        return rows
