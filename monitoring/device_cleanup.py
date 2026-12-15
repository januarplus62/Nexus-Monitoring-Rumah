"""Device list tidy-up: finds stale entries, suggests readable names and (optionally) prunes
old offline entries automatically.

Why entries go stale on a real LAN: phones with private ("random") MAC addresses show up as a
new device every time their MAC changes, and DHCP then hands their old IP to someone else. The
old entry stays offline forever. Nothing here invents data: every reason is derived from the
inventory (status, last_seen, IP reuse, MAC type) and from the camera list.

Synchronous helpers (sqlite3) are called via asyncio.to_thread; DeviceJanitor is an engine module.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from typing import Any, Callable

log = logging.getLogger("nexus.devices.cleanup")

SETTINGS_KEY = "devices.auto_cleanup"
STATE_KEY = "devices.auto_cleanup.state"
DEFAULTS = {"enabled": False, "offline_days": 30, "random_mac_only": True}
OFFLINE_DAYS = (1, 3, 7, 14, 30, 60, 90, 180, 365)
DAY = 86400.0

_DEVICE_SQL = """
SELECT d.id, d.mac, d.ip, d.hostname, d.vendor, d.custom_name, d.notes, d.category_manual, d.status,
       d.mac_random, d.is_self, d.is_known, d.first_seen, d.last_seen, c.name AS category,
       COALESCE(d.custom_name, d.hostname, d.ip, d.mac) AS display_name
FROM devices d LEFT JOIN device_categories c ON c.id = d.category_id
"""


class CleanupError(ValueError):
    pass


def validate_settings(raw: Any, current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CleanupError("settings must be an object")
    out = dict(current or DEFAULTS)
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise CleanupError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    if "enabled" in raw:
        if not isinstance(raw["enabled"], bool):
            raise CleanupError("enabled must be true or false")
        out["enabled"] = raw["enabled"]
    if "random_mac_only" in raw:
        if not isinstance(raw["random_mac_only"], bool):
            raise CleanupError("random_mac_only must be true or false")
        out["random_mac_only"] = raw["random_mac_only"]
    if "offline_days" in raw:
        d = raw["offline_days"]
        if isinstance(d, bool) or not isinstance(d, int) or d not in OFFLINE_DAYS:
            raise CleanupError(f"offline_days must be one of {', '.join(map(str, OFFLINE_DAYS))}")
        out["offline_days"] = d
    return out


def _cameras(conn) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute("SELECT id, name, ip, device_id, channel FROM cameras ORDER BY channel, id")]


def _camera_links(devices: list[dict[str, Any]], cameras: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    """Map device id -> cameras. An explicit cameras.device_id wins; otherwise a camera belongs to the
    device that holds its IP now (online first, then the most recently seen)."""
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for d in devices:
        if d["ip"]:
            by_ip.setdefault(d["ip"], []).append(d)
    for lst in by_ip.values():
        lst.sort(key=lambda d: (d["status"] != "online", -(d["last_seen"] or 0)))
    ids = {d["id"] for d in devices}
    links: dict[int, list[dict[str, Any]]] = {}
    for cam in cameras:
        owner = cam["device_id"] if cam["device_id"] in ids else None
        if owner is None and cam["ip"] in by_ip:
            owner = by_ip[cam["ip"]][0]["id"]
        if owner is not None:
            links.setdefault(owner, []).append(cam)
    return links


def candidates(db, offline_days: int = 7, now: float | None = None) -> dict[str, Any]:
    """Offline devices that look abandoned, each with the reasons and with what protects it.

    reasons:     stale (offline longer than offline_days), replaced (its IP is now used by another
                 online device), random_mac (private MAC: the phone/laptop now uses a different one)
    protections: named, notes, manual_category, camera (linked to a camera), known_fixed (confirmed
                 as known and has a fixed, vendor MAC)
    recommended = (stale or replaced) and no protection.
    """
    if offline_days not in OFFLINE_DAYS:
        raise CleanupError(f"offline_days must be one of {', '.join(map(str, OFFLINE_DAYS))}")
    now = time.time() if now is None else now
    cutoff = now - offline_days * DAY
    with db.connection() as conn:
        devices = [dict(r) for r in conn.execute(_DEVICE_SQL)]
        cams = _cameras(conn)
    links = _camera_links(devices, cams)
    online_ips: dict[str, list[dict[str, Any]]] = {}
    for d in devices:
        if d["status"] == "online" and d["ip"]:
            online_ips.setdefault(d["ip"], []).append(d)

    items = []
    for d in devices:
        if d["is_self"] or d["status"] == "online":
            continue
        seen = d["last_seen"] or d["first_seen"]
        reasons = []
        if seen < cutoff:
            reasons.append("stale")
        others = [o for o in online_ips.get(d["ip"] or "", []) if o["id"] != d["id"]]
        if others:
            reasons.append("replaced")
        if not reasons:
            continue
        if d["mac_random"]:
            reasons.append("random_mac")
        protections = []
        if d["custom_name"]:
            protections.append("named")
        if (d["notes"] or "").strip():
            protections.append("notes")
        if d["category_manual"]:
            protections.append("manual_category")
        if d["id"] in links:
            protections.append("camera")
        if d["is_known"] and not d["mac_random"]:
            protections.append("known_fixed")
        items.append({
            "id": d["id"], "display_name": d["display_name"], "ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"],
            "category": d["category"], "status": d["status"], "mac_random": bool(d["mac_random"]),
            "is_known": bool(d["is_known"]), "last_seen": seen,
            "offline_days": round((now - seen) / DAY, 1),
            "replaced_by": [{"id": o["id"], "display_name": o["display_name"], "mac": o["mac"]} for o in others],
            "reasons": reasons, "protections": protections, "recommended": not protections,
        })
    items.sort(key=lambda x: (not x["recommended"], x["last_seen"]))
    return {"offline_days": offline_days, "items": items, "total": len(items),
            "recommended": sum(1 for x in items if x["recommended"])}


_TRAILING = re.compile(r"[\s,.]*(co|corp|corporation|corporate|inc|ltd|limited|llc|gmbh|technologies|technology|"
                       r"electronics|communications|computer|international|pvt|tech|company)\.?$", re.I)


def short_vendor(vendor: str | None) -> str | None:
    """'Tiandy Technologies' -> 'Tiandy', 'Samsung Electronics' -> 'Samsung', 'zte' -> 'ZTE'."""
    if not vendor:
        return None
    v = " ".join(vendor.replace(",", " ").split())
    for _ in range(3):
        nv = _TRAILING.sub("", v).strip()
        if nv == v:
            break
        v = nv
    words = v.split()[:2] or vendor.split()[:1]
    if not words:
        return None
    out = " ".join(words)
    return out.upper() if len(out) <= 4 and out.isalpha() else out


def _octet(ip: str | None) -> str:
    try:
        return "." + str(ipaddress.ip_address(ip)).rsplit(".", 1)[1] if ip and ":" not in ip else ""
    except ValueError:
        return ""


def _is_ip_like(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[0-9a-f:.\-]+", name.lower()))


def suggest_name(d: dict[str, Any], cams: list[dict[str, Any]]) -> tuple[str, str]:
    """Return (suggestion, source). source: camera | hostname | router | vendor | category."""
    octet = _octet(d["ip"])
    if cams:
        names = [c["name"] for c in cams]
        if len(cams) == 1 and cams[0]["channel"] is None:
            return f"CCTV {names[0]}"[:64], "camera"
        return f"DVR/NVR ({len(cams)} kanal: {', '.join(names)})"[:64], "camera"
    host = (d["hostname"] or "").strip().rstrip(".")
    if d["category"] == "Router":
        return f"Router {short_vendor(d['vendor']) or ''}{(' ' + octet) if octet else ''}".replace("  ", " ")[:64], \
            "router"
    host = re.sub(r"\.(lan|local|home|localdomain)$", "", host, flags=re.I)
    if host and not _is_ip_like(host):
        return host[:64], "hostname"
    cat = d["category"] if d["category"] and d["category"] != "Unknown Device" else "Perangkat"
    vend = short_vendor(d["vendor"])
    if vend and not d["mac_random"]:
        return f"{cat} {vend} {octet}".strip()[:64], "vendor"
    return f"{cat} {octet}".strip()[:64], "category"


def name_suggestions(db, include_offline: bool = False) -> list[dict[str, Any]]:
    """Suggested names for every device that has no custom name yet (server itself excluded)."""
    with db.connection() as conn:
        devices = [dict(r) for r in conn.execute(_DEVICE_SQL)]
        cams = _cameras(conn)
    links = _camera_links(devices, cams)
    out, used = [], {(d["custom_name"] or "").lower() for d in devices if d["custom_name"]}
    rows = [d for d in devices if not d["custom_name"] and not d["is_self"]
            and (include_offline or d["status"] != "offline")]
    rows.sort(key=lambda d: (d["status"] != "online", d["id"] not in links, d["ip"] or ""))
    for d in rows:
        name, source = suggest_name(d, links.get(d["id"], []))
        base, n = name, 2
        while name.lower() in used:
            suffix = f" #{n}"
            name = base[:64 - len(suffix)] + suffix
            n += 1
        used.add(name.lower())
        out.append({"id": d["id"], "ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"], "hostname": d["hostname"],
                    "category": d["category"], "status": d["status"], "mac_random": bool(d["mac_random"]),
                    "cameras": [c["name"] for c in links.get(d["id"], [])],
                    "suggestion": name, "source": source})
    return out


def auto_prune_ids(db, settings: dict[str, Any], now: float | None = None) -> list[int]:
    """Ids the automatic cleanup would delete: recommended *stale* candidates (offline longer than the
    configured days), only random-MAC ones unless random_mac_only is off. Never named, annotated,
    manually categorised, camera-linked or confirmed fixed-MAC devices."""
    c = candidates(db, settings["offline_days"], now)
    return [x["id"] for x in c["items"] if x["recommended"] and "stale" in x["reasons"]
            and (x["mac_random"] or not settings["random_mac_only"])]


class DeviceJanitor:
    """Engine module: once an hour, if enabled, removes abandoned device entries (see auto_prune_ids)."""
    name = "device_cleanup"

    def __init__(self, db, settings_repo, device_manager, audit: Callable[..., Any] | None = None,
                 interval: float = 3600.0, clock: Callable[[], float] = time.time) -> None:
        self.db = db
        self.repo = settings_repo
        self.dm = device_manager
        self.audit = audit
        self.interval = interval
        self.clock = clock
        self.engine = None
        self._lock = asyncio.Lock()

    def settings(self) -> dict[str, Any]:
        try:
            return validate_settings(self.repo.get(SETTINGS_KEY) or {}, DEFAULTS)
        except CleanupError:
            log.warning("stored device auto-cleanup settings are invalid; using defaults (disabled)")
            return dict(DEFAULTS)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        new = validate_settings(raw, self.settings())
        self.repo.set(SETTINGS_KEY, new)
        return new

    def state(self) -> dict[str, Any]:
        return self.repo.get(STATE_KEY) or {"last_run": None, "last_deleted": 0, "total_deleted": 0}

    def status(self) -> dict[str, Any]:
        s = self.settings()
        return {"settings": s, "state": self.state(),
                "would_delete": len(auto_prune_ids(self.db, s, self.clock())), "offline_days_options": OFFLINE_DAYS}

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("device_cleanup"):
            engine.scheduler.add_job("device_cleanup", self.run, self.interval, timeout=120)

    async def stop(self) -> None:
        self.engine = None

    async def run(self, force: bool = False) -> dict[str, Any]:
        """One pass. Without force it does nothing while auto-cleanup is disabled."""
        async with self._lock:
            s = await asyncio.to_thread(self.settings)
            if not s["enabled"] and not force:
                return {"enabled": False, "deleted": []}
            now = self.clock()
            ids = await asyncio.to_thread(auto_prune_ids, self.db, s, now)
            deleted = await asyncio.to_thread(self.dm.bulk_delete, ids) if ids else []
            st = await asyncio.to_thread(self.state)
            st = {"last_run": now, "last_deleted": len(deleted),
                  "total_deleted": int(st.get("total_deleted") or 0) + len(deleted)}
            await asyncio.to_thread(self.repo.set, STATE_KEY, st)
            if deleted:
                log.info("device auto-cleanup removed %d stale entr%s", len(deleted), "y" if len(deleted) == 1 else "ies")
                if self.audit:
                    await asyncio.to_thread(
                        self.audit, "device.auto_cleanup", target=f"{len(deleted)} device(s)", username="system",
                        detail={"offline_days": s["offline_days"], "random_mac_only": s["random_mac_only"],
                                "devices": [{"mac": d["mac"], "ip": d["ip"]} for d in deleted[:100]]})
                if self.engine:
                    for d in deleted:
                        await self.engine.events.publish("device.deleted", {"id": d["id"], "mac": d["mac"]})
            return {"enabled": s["enabled"], "deleted": deleted}
