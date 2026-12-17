"""Alert rules: turn engine events into notifications.

`rule_for(event, lookup)` is a pure mapping from one real engine event to an Alert (or None).
Stateful checks that need several samples (server load, repeated failed logins) live in
notification_manager.py. Nothing here invents data: every alert quotes values carried by the event.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

SEVERITIES = ("info", "warning", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# category -> (label shown in settings, default cool-down seconds or None for the global value)
CATEGORIES: dict[str, tuple[str, int | None]] = {
    "device.new": ("Perangkat baru terdeteksi", None),
    "device.unknown": ("Perangkat tidak dikenal aktif", 86400),
    "camera.offline": ("CCTV offline / bermasalah", None),
    "camera.online": ("CCTV online kembali", None),
    "camera.auth": ("CCTV: autentikasi gagal", 3600),
    "camera.person": ("CCTV: orang terdeteksi (alarm)", 60),
    "network.router": ("Router tidak terjangkau / kembali", None),
    "network.target": ("Target ping tidak terjangkau / kembali", None),
    "remote.tailscale": ("Tailscale terputus / tersambung", None),
    "remote.zerotier": ("ZeroTier terputus / tersambung", None),
    "remote.wireguard": ("WireGuard terputus / tersambung", None),
    "remote.cloudflare": ("Cloudflare Tunnel gagal / pulih", None),
    "remote.https": ("Direct HTTPS gagal / pulih", None),
    "remote.device": ("Perangkat remote baru", None),
    "server.health": ("Server: disk / memori / beban", None),
    "server.recovery": ("Server: gangguan & pemulihan otomatis", None),
    "security.login": ("Login mencurigakan", None),
    "security.ssh": ("Server: brute-force, login root / login SSH baru", None),
    "security.ports": ("Server: port baru terbuka / port scan", None),
    "security.firewall": ("Server: firewall (UFW) / Fail2ban", None),
    "security.integrity": ("Server: perubahan konfigurasi SSH, file sistem, user, sudo, service", None),
    "security.network": ("Server: koneksi mencurigakan / lonjakan koneksi / proses berat", None),
    "weather.alert": ("Peringatan dini cuaca BMKG di lokasi NEXUS", None),
}

REMOTE_NAMES = {"tailscale": "Tailscale", "zerotier": "ZeroTier", "wireguard": "WireGuard",
                "cloudflare": "Cloudflare Tunnel", "https": "Direct HTTPS"}
UP_STATES = ("CONNECTED", "DEGRADED")
DOWN_STATES = ("DISCONNECTED", "ERROR")


@dataclass
class Alert:
    category: str
    severity: str
    title: str
    message: str
    source: str
    dedup_key: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    # False: stored and shown in NEXUS only, not queued for Telegram/webhook/email (e.g. an SSH event the separate
    # /opt/nexus-security monitor already sends to Telegram itself)
    external: bool = True

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown notification category: {self.category}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity}")
        self.title = self.title[:200]
        self.message = self.message[:2000]


def _txt(value: Any, limit: int = 120) -> str:
    """Event values are untrusted text (hostnames, camera names): flatten and cap them."""
    return " ".join(str(value).split())[:limit] if value not in (None, "") else ""


def _who(p: dict[str, Any]) -> str:
    name = _txt(p.get("name") or p.get("hostname"))
    addr = _txt(p.get("ip") or p.get("mac"))
    if name and addr and name != addr:
        return f"{name} ({addr})"
    return name or addr or "tanpa alamat"


DeviceLookup = Callable[[int], dict[str, Any] | None]


def rule_for(topic: str, p: dict[str, Any], device_lookup: DeviceLookup | None = None) -> Alert | None:
    # ---------------------------------------------------------------- LAN devices
    if topic == "device.new":
        vendor = _txt(p.get("vendor")) or "vendor tidak diketahui"
        return Alert("device.new", "warning", "Perangkat baru terdeteksi",
                     f"{_who(p)} · MAC {_txt(p.get('mac')) or '-'} · {vendor} · kategori {_txt(p.get('category')) or '-'}."
                     " Perangkat ini belum ditandai dikenal.",
                     "network", f"device:{p.get('mac') or p.get('ip')}:new",
                     {"device_id": p.get("id"), "mac": p.get("mac"), "ip": p.get("ip")})
    if topic == "device.online" and device_lookup and p.get("id") is not None:
        dev = device_lookup(int(p["id"]))
        if not dev or dev.get("is_known") or dev.get("is_self"):
            return None
        name = _txt(dev.get("custom_name") or dev.get("hostname"))
        who = f"{name} ({_txt(p.get('ip'))})" if name else (_txt(p.get("ip")) or _txt(p.get("mac")))
        return Alert("device.unknown", "warning", "Perangkat tidak dikenal aktif",
                     f"{who} · MAC {_txt(p.get('mac')) or '-'} online kembali dan belum ditandai dikenal.",
                     "network", f"device:{p.get('mac') or p.get('id')}:unknown",
                     {"device_id": p.get("id"), "mac": p.get("mac"), "ip": p.get("ip")})

    # ---------------------------------------------------------------- CCTV
    if topic in ("camera.offline", "camera.degraded"):
        err = _txt(p.get("error"), 300)
        sev = "critical" if topic == "camera.offline" else "warning"
        title = "CCTV offline" if topic == "camera.offline" else "CCTV bermasalah (degraded)"
        return Alert("camera.offline", sev, title, f"{_who(p)}" + (f": {err}" if err else "."),
                     "cctv", f"camera:{p.get('id')}:{topic.split('.')[1]}",
                     {"camera_id": p.get("id"), "ip": p.get("ip"), "previous": p.get("previous")})
    if topic == "camera.online":
        if p.get("previous") not in ("offline", "degraded"):
            return None                       # first successful check of a new camera is not a recovery
        return Alert("camera.online", "info", "CCTV online kembali",
                     f"{_who(p)} kembali online (sebelumnya {p.get('previous')}).",
                     "cctv", f"camera:{p.get('id')}:online", {"camera_id": p.get("id"), "ip": p.get("ip")})
    if topic == "camera.auth_failed":
        return Alert("camera.auth", "warning", "CCTV: autentikasi gagal",
                     f"{_who(p)} menolak kredensial yang tersimpan. Periksa username/password kamera.",
                     "cctv", f"camera:{p.get('id')}:auth", {"camera_id": p.get("id"), "ip": p.get("ip")})

    # ---------------------------------------------------------------- router / ping targets
    if topic.startswith("network.") and topic.endswith(("_down", "_up")):
        role, _, state = topic[len("network."):].rpartition("_")
        if role not in ("gateway", "target"):
            return None
        ip = _txt(p.get("ip"))
        cat = "network.router" if role == "gateway" else "network.target"
        thing = "Router (gateway)" if role == "gateway" else "Target ping"
        if state == "down":
            return Alert(cat, "critical" if role == "gateway" else "warning",
                         "Router tidak terjangkau" if role == "gateway" else "Target ping tidak terjangkau",
                         f"{thing} {ip} tidak membalas ping beberapa kali berturut-turut.",
                         "network", f"{role}:{ip}:down", {"ip": ip})
        return Alert(cat, "info", "Router kembali terjangkau" if role == "gateway" else "Target ping kembali terjangkau",
                     f"{thing} {ip} membalas ping lagi.", "network", f"{role}:{ip}:up", {"ip": ip})

    # ---------------------------------------------------------------- remote access
    if topic in ("remote.connected", "remote.degraded", "remote.disconnected"):
        method = str(p.get("method") or "")
        if method not in REMOTE_NAMES:
            return None
        name, prev, now = REMOTE_NAMES[method], p.get("from"), p.get("status")
        err = _txt(p.get("error"), 300)
        cat = f"remote.{method}"
        if now in DOWN_STATES and prev != "NOT CONFIGURED":
            verb = "gagal" if method in ("cloudflare", "https") else "terputus"
            return Alert(cat, "critical", f"{name} {verb}", f"Status {prev} → {now}" + (f": {err}" if err else "."),
                         "remote", f"remote:{method}:down", {"method": method, "from": prev, "to": now})
        if now == "DEGRADED" and prev in ("CONNECTED", "DISCONNECTED", "ERROR"):
            return Alert(cat, "warning", f"{name} terganggu (degraded)", f"Status {prev} → {now}" + (f": {err}" if err else "."),
                         "remote", f"remote:{method}:degraded", {"method": method, "from": prev, "to": now})
        if now == "CONNECTED" and prev in ("DEGRADED", "DISCONNECTED", "ERROR"):
            return Alert(cat, "info", f"{name} tersambung kembali", f"Status {prev} → {now}.",
                         "remote", f"remote:{method}:up", {"method": method, "from": prev, "to": now})
        return None
    if topic == "remote.device_new":
        method = REMOTE_NAMES.get(str(p.get("method")), _txt(p.get("method")))
        return Alert("remote.device", "info", "Perangkat remote baru",
                     f"{_who(p)} terlihat di {method}" + (f" · {_txt(p.get('os'))}" if p.get("os") else "") + ".",
                     "remote", f"remote-device:{p.get('method')}:{p.get('node_id') or p.get('ip')}",
                     {"method": p.get("method"), "ip": p.get("ip")})

    # ---------------------------------------------------------------- security
    if topic == "security.account_locked":
        return Alert("security.login", "critical", "Akun NEXUS dikunci",
                     f"Akun '{_txt(p.get('username'), 64)}' dikunci setelah percobaan login gagal berulang"
                     f" (terakhir dari {_txt(p.get('ip')) or 'IP tidak diketahui'}).",
                     "security", f"locked:{p.get('username')}", {"username": p.get("username"), "ip": p.get("ip")})
    if topic == "security.new_login_location":
        return Alert("security.login", "warning", "Login dari lokasi baru",
                     f"Akun '{_txt(p.get('username'), 64)}' berhasil login dari IP {_txt(p.get('ip'))} yang belum pernah dipakai.",
                     "security", f"newloc:{p.get('username')}:{p.get('ip')}",
                     {"username": p.get("username"), "ip": p.get("ip")})

    if topic == "security.recovery_code_used":
        return Alert("security.login", "warning", "Login memakai kode cadangan 2FA",
                     f"Akun '{_txt(p.get('username'), 64)}' login dengan kode cadangan dari IP {_txt(p.get('ip'))}"
                     f" (sisa {int(p.get('left') or 0)} kode). Bila bukan Anda, segera ganti password dan atur ulang 2FA.",
                     "security", f"recovery:{p.get('username')}:{p.get('left')}",
                     {"username": p.get("username"), "ip": p.get("ip"), "left": p.get("left")})

    # ---------------------------------------------------------------- auto recovery (core/recovery.py)
    if topic.startswith("recovery."):
        return _recovery_rule(topic, p)
    return None


def _recovery_rule(topic: str, p: dict[str, Any]) -> Alert | None:
    target = _txt(p.get("target"), 64)
    err = _txt(p.get("error"), 300)
    tail = f": {err}" if err else "."
    table: dict[str, tuple[str, str, str]] = {
        "recovery.module_failed": ("critical", f"Modul {target} gagal", f"Modul {target} berhenti/gagal start{tail}"
                                   " NEXUS mencoba menjalankannya ulang otomatis."),
        "recovery.module_restarted": ("info", f"Modul {target} pulih", f"Modul {target} berhasil dijalankan ulang"
                                      f" (percobaan ke-{p.get('attempt')})."),
        "recovery.gave_up": ("critical", f"Pemulihan {target} dihentikan",
                             f"{target} tetap gagal setelah {p.get('attempt')} percobaan{tail} Perlu tindakan administrator."),
        "recovery.job_failing": ("warning", f"Tugas {target} gagal berulang",
                                 f"Tugas berkala {target} gagal {p.get('failures')} kali berturut-turut{tail}"),
        "recovery.job_recovered": ("info", f"Tugas {target} pulih", f"Tugas berkala {target} kembali berhasil."),
        "recovery.api_unreachable": ("critical", "API NEXUS tidak merespons",
                                     f"Health check HTTP ke {target} gagal {p.get('failures')} kali{tail}"),
        "recovery.api_recovered": ("info", "API NEXUS merespons kembali", f"Health check HTTP ke {target} kembali OK."),
        "recovery.loop_lag": ("warning", "Server NEXUS lambat",
                              f"Event loop tertunda {p.get('lag_s')} detik (beban berat atau operasi yang memblokir)."),
        "recovery.database_error": ("critical", "Database NEXUS bermasalah", f"Pemeriksaan database gagal{tail}"),
        "recovery.database_recovered": ("info", "Database NEXUS pulih", "Pemeriksaan database kembali berhasil."),
        "recovery.sync": ("info", "Sinkronisasi setelah koneksi kembali",
                          f"{target} kembali: pemindaian {', '.join(p.get('jobs') or []) or '-'} dijalankan ulang."),
    }
    if topic not in table:
        return None
    sev, title, msg = table[topic]
    return Alert("server.recovery", sev, title, msg, "recovery", f"{topic}:{target}",
                 {k: v for k, v in p.items() if k in ("target", "attempt", "failures", "lag_s", "jobs")})
