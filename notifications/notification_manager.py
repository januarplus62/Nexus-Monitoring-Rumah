"""Notification engine (engine module "notifications").

* Listens to every engine event and turns real events into notifications (notifications/rules.py).
* Stateful checks: server disk/memory/load over several health samples, and repeated failed logins.
* Repeats of the same alert inside the cool-down are folded into one row (repeat_count, last_ts).
* Read/unread state, history, severity filters for the dashboard.
* External delivery (Telegram / webhook / e-mail) through a persistent queue with retries, a per-channel
  rate limit and digests when many alerts are due at once. Secrets come from the SecretStore at send
  time and are never stored in settings, logs or API output.
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import socket
import time
from collections import deque
from typing import Any, Callable

import httpx

from core.event_manager import Event
from database.database import Database
from database.models import SettingsRepo
from notifications.channels import (CHANNELS, SECRET_NAMES, ChannelError, EmailChannel, SendResult, TelegramChannel,
                                    WebhookChannel, format_digest, format_text, valid_chat_id,
                                    validate_email_settings)
from notifications.rules import CATEGORIES, SEVERITIES, SEVERITY_RANK, Alert, rule_for

log = logging.getLogger("nexus.notifications")

SETTINGS_KEY = "notifications.settings"
DELIVERY_INTERVAL = 5
MAX_ATTEMPTS = 6
BASE_BACKOFF = 30
MAX_BACKOFF = 3600
RATE_PER_MINUTE = 20
DIGEST_FROM = 3                    # this many due alerts for one channel are sent as one message
HEALTH_SAMPLES = 3                 # consecutive samples needed before a health level changes

DEFAULTS: dict[str, Any] = {
    "rules": {c: True for c in CATEGORIES},
    "cooldown_s": 900,
    "health": {"disk_warn": 90, "disk_crit": 95, "memory_warn": 90, "memory_crit": 97, "load_per_cpu": 2.0},
    "login_burst": {"count": 5, "window_s": 600},
    "channels": {
        "telegram": {"enabled": False, "chat_id": "", "min_severity": "warning", "categories": []},
        "webhook": {"enabled": False, "min_severity": "warning", "categories": []},
        "email": {"enabled": False, "min_severity": "warning", "categories": [], "smtp_host": "", "smtp_port": 587,
                  "security": "starttls", "username": "", "from_addr": "", "to": []},
    },
}
LIMITS = {
    "cooldown_s": (60, 86400),
    "disk_warn": (50, 99), "disk_crit": (50, 100), "memory_warn": (50, 99), "memory_crit": (50, 100),
    "load_per_cpu": (0.5, 20.0), "count": (2, 100), "window_s": (60, 86400),
}


class NotificationError(ValueError):
    pass


def _num(section: str, key: str, value: Any, as_float: bool = False) -> float | int:
    lo, hi = LIMITS[key]
    try:
        v = float(value) if as_float else int(value)
    except (TypeError, ValueError):
        raise NotificationError(f"{section}.{key} must be a number") from None
    if isinstance(value, bool) or not lo <= v <= hi:
        raise NotificationError(f"{section}.{key} must be between {lo} and {hi}")
    return v


def validate_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge a partial update into the current settings and validate everything."""
    if not isinstance(raw, dict):
        raise NotificationError("settings must be an object")
    out = copy.deepcopy(current or DEFAULTS)
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise NotificationError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    if "rules" in raw:
        if not isinstance(raw["rules"], dict):
            raise NotificationError("rules must be an object")
        for cat, on in raw["rules"].items():
            if cat not in CATEGORIES or not isinstance(on, bool):
                raise NotificationError(f"rules.{cat}: unknown category or not true/false")
            out["rules"][cat] = on
    if "cooldown_s" in raw:
        out["cooldown_s"] = _num("", "cooldown_s", raw["cooldown_s"])
    for section in ("health", "login_burst"):
        if section in raw:
            if not isinstance(raw[section], dict) or set(raw[section]) - set(DEFAULTS[section]):
                raise NotificationError(f"{section}: unknown option")
            for k, v in raw[section].items():
                out[section][k] = _num(section, k, v, as_float=(k == "load_per_cpu"))
    h = out["health"]
    if h["disk_crit"] < h["disk_warn"] or h["memory_crit"] < h["memory_warn"]:
        raise NotificationError("critical thresholds must not be lower than warning thresholds")
    if "channels" in raw:
        if not isinstance(raw["channels"], dict):
            raise NotificationError("channels must be an object")
        for name, cfg in raw["channels"].items():
            if name not in CHANNELS or not isinstance(cfg, dict) or set(cfg) - set(DEFAULTS["channels"][name]):
                raise NotificationError(f"channels.{name}: unknown channel or option")
            ch = out["channels"][name]
            if "enabled" in cfg:
                if not isinstance(cfg["enabled"], bool):
                    raise NotificationError(f"channels.{name}.enabled must be true/false")
                ch["enabled"] = cfg["enabled"]
            if "min_severity" in cfg:
                if cfg["min_severity"] not in SEVERITIES:
                    raise NotificationError(f"channels.{name}.min_severity must be one of {', '.join(SEVERITIES)}")
                ch["min_severity"] = cfg["min_severity"]
            if "categories" in cfg:
                cats = cfg["categories"]
                if not isinstance(cats, list) or any(c not in CATEGORIES for c in cats):
                    raise NotificationError(f"channels.{name}.categories: unknown category")
                ch["categories"] = sorted(set(cats))
            if "chat_id" in cfg:
                chat = str(cfg["chat_id"]).strip()
                if chat and not valid_chat_id(chat):
                    raise NotificationError("channels.telegram.chat_id must be a number or @channelname")
                ch["chat_id"] = chat
            if name == "email":
                _email_fields(ch, cfg)
    return out


def _email_fields(ch: dict[str, Any], cfg: dict[str, Any]) -> None:
    for key in ("smtp_host", "security", "username", "from_addr"):
        if key in cfg:
            if not isinstance(cfg[key], str):
                raise NotificationError(f"channels.email.{key} must be text")
            ch[key] = cfg[key].strip()
    if "smtp_port" in cfg:
        ch["smtp_port"] = cfg["smtp_port"]
    if "to" in cfg:
        to = cfg["to"]
        if isinstance(to, str):
            to = [t for t in (x.strip() for x in to.replace(";", ",").split(",")) if t]
        if not isinstance(to, list) or not all(isinstance(t, str) for t in to):
            raise NotificationError("channels.email.to must be a list of e-mail addresses")
        ch["to"] = [t.strip() for t in to]
    # an unconfigured (empty) e-mail section is allowed; once a host is given everything must be valid
    if ch["smtp_host"] or ch["enabled"]:
        try:
            validate_email_settings(ch["smtp_host"], ch["smtp_port"], ch["security"], ch["username"],
                                    ch["from_addr"], ch["to"])
        except ValueError as exc:
            raise NotificationError(f"channels.email: {exc}") from None


def _row(r: dict[str, Any]) -> dict[str, Any]:
    out = dict(r)
    out["is_read"] = bool(out.get("is_read"))
    try:
        out["detail"] = json.loads(out.get("detail") or "{}")
    except ValueError:
        out["detail"] = {}
    return out


class NotificationManager:
    name = "notifications"

    def __init__(self, db: Database, secrets, hostname: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.db = db
        self.secrets = secrets
        self.settings_repo = SettingsRepo(db)
        self.hostname = hostname or socket.gethostname()
        self.transport = transport              # tests inject httpx.MockTransport
        self.smtp_factory = None                # tests inject a fake SMTP connection
        self.photo_resolver: Callable[[str], Any] | None = None   # person alarm photos (set by the app)
        self.clock = clock
        self.engine = None
        self._unsubscribe: Callable[[], None] | None = None
        self._health_level: dict[str, str] = {}
        self._health_pending: dict[str, tuple[str, int]] = {}
        self._login_fail: dict[str, deque[tuple[float, str]]] = {}
        self._sent: dict[str, deque[float]] = {c: deque() for c in CHANNELS}
        self._deliver_lock = asyncio.Lock()
        self.stats = {"created": 0, "folded": 0, "suppressed": 0, "handler_errors": 0}

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.engine = engine
        if self._unsubscribe is None:
            self._unsubscribe = engine.events.subscribe("*", self.on_event)
        if not engine.scheduler.has_job("notification_delivery"):
            engine.scheduler.add_job("notification_delivery", self.deliver_due, DELIVERY_INTERVAL, timeout=120)

    async def stop(self) -> None:
        if self._unsubscribe:
            self._unsubscribe()
            self._unsubscribe = None
        self.engine = None

    # ------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        stored = self.settings_repo.get(SETTINGS_KEY) or {}
        try:
            return validate_settings(stored, DEFAULTS)
        except NotificationError as exc:            # corrupt stored settings: defaults, loudly
            log.error("stored notification settings invalid (%s); using defaults", exc)
            return copy.deepcopy(DEFAULTS)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        new = validate_settings(raw, self.settings())
        self.settings_repo.set(SETTINGS_KEY, new)
        return self.public_settings()

    def public_settings(self) -> dict[str, Any]:
        s = self.settings()
        s["categories"] = {k: v[0] for k, v in CATEGORIES.items()}
        names = set(self.secrets.names())
        s["channels"]["telegram"]["token_set"] = SECRET_NAMES["telegram"] in names
        s["channels"]["webhook"]["url_set"] = SECRET_NAMES["webhook"] in names
        s["channels"]["webhook"]["signing_secret_set"] = SECRET_NAMES["webhook_signing"] in names
        hint = self.settings_repo.get("notifications.webhook_hint")
        s["channels"]["webhook"]["url_hint"] = hint if s["channels"]["webhook"]["url_set"] else None
        s["channels"]["email"]["password_set"] = SECRET_NAMES["email"] in names
        return s

    # ------------------------------------------------------------ event intake
    async def on_event(self, event: Event) -> None:
        topic = event.topic
        if topic.startswith("notification.") or topic in ("traffic.realtime", "wifi.sample"):
            return
        try:
            if topic == "system.health":
                alerts = self._health_alerts(event.payload)
            elif topic == "security.login_failed":
                alerts = [a for a in [self._login_burst(event.payload)] if a]
            else:
                alert = rule_for(topic, event.payload, self._device_lookup)
                alerts = [alert] if alert else []
            for alert in alerts:
                await self.notify(alert)
        except Exception:
            self.stats["handler_errors"] += 1
            log.exception("notification rule failed", extra={"ctx": {"topic": topic}})

    def _device_lookup(self, device_id: int) -> dict[str, Any] | None:
        return self.db.query_one("SELECT id, mac, ip, hostname, custom_name, is_known, is_self FROM devices WHERE id = ?",
                                 (device_id,))

    async def notify(self, alert: Alert) -> dict[str, Any] | None:
        """Store an alert (or fold it into a recent identical one) and queue external delivery."""
        row, is_new = await asyncio.to_thread(self._store, alert)
        if row is None:
            return None
        if self.engine:
            await self.engine.events.publish("notification.new" if is_new else "notification.repeat", row)
        return row

    def _store(self, alert: Alert) -> tuple[dict[str, Any] | None, bool]:
        s = self.settings()
        if not s["rules"].get(alert.category, True):
            self.stats["suppressed"] += 1
            return None, False
        now = self.clock()
        cooldown = CATEGORIES[alert.category][1] or s["cooldown_s"]
        with self.db.transaction() as conn:
            if alert.dedup_key:
                prev = conn.execute("SELECT id, last_ts FROM notifications WHERE dedup_key = ? ORDER BY id DESC LIMIT 1",
                                    (alert.dedup_key,)).fetchone()
                if prev and now - (prev["last_ts"] or 0) < cooldown:
                    conn.execute("UPDATE notifications SET repeat_count = repeat_count + 1, last_ts = ?, message = ?,"
                                 " is_read = 0, read_at = NULL, read_by = NULL WHERE id = ?",
                                 (now, alert.message, prev["id"]))
                    self.stats["folded"] += 1
                    return _row(conn.execute("SELECT * FROM notifications WHERE id = ?", (prev["id"],)).fetchone()), False
            nid = conn.execute(
                "INSERT INTO notifications (ts, category, severity, title, message, source, dedup_key, detail, last_ts)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (now, alert.category, alert.severity, alert.title, alert.message, alert.source, alert.dedup_key,
                 json.dumps(alert.detail, default=str), now)).lastrowid
            for ch in CHANNELS if alert.external else ():
                cfg = s["channels"][ch]
                if (cfg["enabled"] and self._configured(ch, cfg) and SEVERITY_RANK[alert.severity] >= SEVERITY_RANK[cfg["min_severity"]]
                        and (not cfg["categories"] or alert.category in cfg["categories"])):
                    conn.execute("INSERT INTO notification_deliveries (notification_id, channel, next_attempt, created_at)"
                                 " VALUES (?,?,?,?)", (nid, ch, now, now))
            row = _row(conn.execute("SELECT * FROM notifications WHERE id = ?", (nid,)).fetchone())
        self.stats["created"] += 1
        log.info("notification: [%s] %s", alert.severity, alert.title, extra={"ctx": {"category": alert.category}})
        return row, True

    # ------------------------------------------------------------ stateful checks
    def _health_alerts(self, snap: dict[str, Any]) -> list[Alert]:
        h = self.settings()["health"]
        cpu = snap.get("cpu_count") or 1
        metrics: dict[str, tuple[float | None, str]] = {
            "disk": ((snap.get("disk") or {}).get("percent"), "Disk"),
            "memory": ((snap.get("memory") or {}).get("percent"), "Memori"),
            "load": ((snap.get("load") or {}).get("5m"), "Beban CPU (load 5 menit)"),
        }
        alerts = []
        for key, (value, label) in metrics.items():
            if value is None:
                continue
            if key == "load":
                level = "warning" if value / cpu >= h["load_per_cpu"] else "ok"
                shown = f"{value} untuk {cpu} core (batas {h['load_per_cpu']}/core)"
            else:
                level = ("critical" if value >= h[f"{key}_crit"] else "warning" if value >= h[f"{key}_warn"] else "ok")
                shown = f"{value}% terpakai (batas {h[f'{key}_warn']}% / {h[f'{key}_crit']}%)"
            current = self._health_level.get(key, "ok")
            if level == current:
                self._health_pending.pop(key, None)
                continue
            pending, count = self._health_pending.get(key, (level, 0))
            count = count + 1 if pending == level else 1
            self._health_pending[key] = (level, count)
            if count < HEALTH_SAMPLES:
                continue
            self._health_level[key] = level
            self._health_pending.pop(key, None)
            if level == "ok":
                alerts.append(Alert("server.health", "info", f"{label} server normal kembali", f"{label}: {shown}.",
                                    "system", f"health:{key}:ok", {"metric": key, "value": value}))
            else:
                alerts.append(Alert("server.health", level, f"{label} server tinggi", f"{label}: {shown}.",
                                    "system", f"health:{key}:{level}", {"metric": key, "value": value}))
        return alerts

    def _login_burst(self, p: dict[str, Any]) -> Alert | None:
        cfg = self.settings()["login_burst"]
        ip = str(p.get("ip") or "unknown")[:64]
        now = self.clock()
        q = self._login_fail.setdefault(ip, deque())
        q.append((now, str(p.get("username") or "")[:64]))
        while q and now - q[0][0] > cfg["window_s"]:
            q.popleft()
        if len(self._login_fail) > 10000:                  # bound memory under a distributed attack
            for k in [k for k, v in self._login_fail.items() if not v or now - v[-1][0] > cfg["window_s"]]:
                self._login_fail.pop(k, None)
        if len(q) < cfg["count"]:
            return None
        users = sorted({u for _, u in q if u})[:5]
        return Alert("security.login", "warning", "Percobaan login gagal berulang",
                     f"{len(q)} login gagal dari IP {ip} dalam {cfg['window_s'] // 60} menit"
                     + (f" (akun: {', '.join(users)})" if users else "") + ".",
                     "security", f"loginburst:{ip}", {"ip": ip, "failures": len(q), "usernames": users})

    # ------------------------------------------------------------ queries
    def list(self, *, can_security: bool, unread: bool | None = None, severity: str | None = None,
             category: str | None = None, before_id: int | None = None, limit: int = 50) -> dict[str, Any]:
        where, params = ["1=1"], []
        if not can_security:
            where.append("category NOT LIKE 'security.%'")
        if unread is not None:
            where.append("is_read = ?")
            params.append(0 if unread else 1)
        if severity:
            if severity not in SEVERITIES:
                raise NotificationError("invalid severity")
            where.append("severity = ?")
            params.append(severity)
        if category:
            if category not in CATEGORIES and category not in {c.split(".")[0] for c in CATEGORIES}:
                raise NotificationError("invalid category")
            where.append("(category = ? OR category LIKE ?)")
            params += [category, f"{category}.%"]
        if before_id:
            where.append("id < ?")
            params.append(before_id)
        limit = max(1, min(int(limit), 200))
        rows = self.db.query(f"SELECT * FROM notifications WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?",
                             (*params, limit + 1))
        items = [_row(r) for r in rows[:limit]]
        return {"items": items, "more": len(rows) > limit, "next_before_id": items[-1]["id"] if len(rows) > limit else None}

    def summary(self, *, can_security: bool) -> dict[str, Any]:
        vis = "" if can_security else " AND category NOT LIKE 'security.%'"
        rows = self.db.query(f"SELECT severity, COUNT(*) n FROM notifications WHERE is_read = 0{vis} GROUP BY severity")
        by = {s: 0 for s in SEVERITIES}
        for r in rows:
            by[r["severity"]] = r["n"]
        latest = self.db.query_one(f"SELECT * FROM notifications WHERE is_read = 0{vis} ORDER BY id DESC LIMIT 1")
        return {"unread": sum(by.values()), "unread_by_severity": by, "latest_unread": _row(latest) if latest else None}

    def set_read(self, ids: list[int] | None, read: bool, *, user_id: int | None, can_security: bool) -> int:
        """ids=None marks every visible notification. Returns the number of rows changed."""
        vis = "" if can_security else " AND category NOT LIKE 'security.%'"
        now = self.clock()
        values = (1, now, user_id) if read else (0, None, None)
        if ids is None:
            sql = f"UPDATE notifications SET is_read = ?, read_at = ?, read_by = ? WHERE is_read = ?{vis}"
            with self.db.transaction() as conn:
                return conn.execute(sql, (*values, 0 if read else 1)).rowcount
        ids = sorted({int(i) for i in ids})[:500]
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        sql = f"UPDATE notifications SET is_read = ?, read_at = ?, read_by = ? WHERE id IN ({marks}) AND is_read = ?{vis}"
        with self.db.transaction() as conn:
            return conn.execute(sql, (*values, *ids, 0 if read else 1)).rowcount

    def deliveries(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT d.id, d.notification_id, d.channel, d.status, d.attempts, d.next_attempt, d.last_error,"
            " d.created_at, d.sent_at, n.title, n.severity FROM notification_deliveries d"
            " JOIN notifications n ON n.id = d.notification_id ORDER BY d.id DESC LIMIT ?", (max(1, min(limit, 500)),))

    def delivery_summary(self) -> dict[str, Any]:
        rows = self.db.query("SELECT channel, status, COUNT(*) n, MAX(sent_at) last_sent FROM notification_deliveries"
                             " GROUP BY channel, status")
        out: dict[str, Any] = {c: {"pending": 0, "sent": 0, "failed": 0, "last_sent": None} for c in CHANNELS}
        for r in rows:
            if r["channel"] in out:
                out[r["channel"]][r["status"]] = r["n"]
                if r["last_sent"]:
                    out[r["channel"]]["last_sent"] = r["last_sent"]
        return out

    # ------------------------------------------------------------ external channels
    def _configured(self, name: str, cfg: dict[str, Any]) -> bool:
        """An enabled channel without its secret (or chat id) is not queued: nothing could ever be delivered."""
        if name == "telegram":
            return bool(cfg.get("chat_id")) and self.secrets.get(SECRET_NAMES["telegram"]) is not None
        if name == "email":
            return bool(cfg.get("smtp_host") and cfg.get("from_addr") and cfg.get("to"))
        return self.secrets.get(SECRET_NAMES["webhook"]) is not None

    def channel(self, name: str):
        """Build a channel from current settings + secrets. Raises ChannelError(retry=False) if not configured."""
        cfg = self.settings()["channels"][name]
        if name == "telegram":
            token = self.secrets.get(SECRET_NAMES["telegram"])
            if not token or not cfg["chat_id"]:
                raise ChannelError("Telegram is not configured (bot token and chat id are required)", retry=False)
            try:
                return TelegramChannel(token, cfg["chat_id"], transport=self.transport)
            except ValueError as exc:
                raise ChannelError(str(exc), retry=False) from None
        if name == "webhook":
            url = self.secrets.get(SECRET_NAMES["webhook"])
            if not url:
                raise ChannelError("webhook URL is not configured", retry=False)
            try:
                return WebhookChannel(url, self.secrets.get(SECRET_NAMES["webhook_signing"]), transport=self.transport)
            except ValueError as exc:
                raise ChannelError(str(exc), retry=False) from None
        if name == "email":
            if not cfg["smtp_host"] or not cfg["from_addr"] or not cfg["to"]:
                raise ChannelError("e-mail is not configured (SMTP host, sender and recipients are required)",
                                   retry=False)
            password = self.secrets.get(SECRET_NAMES["email"])
            if cfg["username"] and not password:
                raise ChannelError("e-mail: SMTP password is not set", retry=False)
            try:
                return EmailChannel(cfg["smtp_host"], cfg["smtp_port"], cfg["security"], cfg["username"], password,
                                    cfg["from_addr"], cfg["to"], smtp_factory=self.smtp_factory)
            except ValueError as exc:
                raise ChannelError(str(exc), retry=False) from None
        raise ChannelError(f"unknown channel {name}", retry=False)

    def _photo(self, item: dict[str, Any]) -> bytes | None:
        """The alarm photo of a notification, when it still exists (person alarm)."""
        detail = item.get("detail")
        if isinstance(detail, str):
            try:
                detail = json.loads(detail or "{}")
            except ValueError:
                detail = {}
        if not isinstance(detail, dict) or not detail.get("photo") or self.photo_resolver is None:
            return None
        path = self.photo_resolver(detail["photo"])
        try:
            return path.read_bytes() if path else None
        except OSError:
            return None

    async def _send(self, name: str, items: list[dict[str, Any]]) -> SendResult:
        ch = await asyncio.to_thread(self.channel, name)
        text = format_text(items[0], self.hostname) if len(items) == 1 else format_digest(items, self.hostname)
        if name == "telegram" and len(items) == 1:
            photo = await asyncio.to_thread(self._photo, items[0])
            if photo:
                return await ch.send_photo(photo, text)
        if name in ("webhook", "email"):
            return await ch.send(text, items, self.hostname)
        return await ch.send(text)

    async def send_test(self, name: str) -> dict[str, Any]:
        now = self.clock()
        item = {"id": None, "ts": now, "category": "server.recovery", "severity": "info", "source": "nexus",
                "title": "Tes notifikasi NEXUS", "message": "Pesan uji dari Notification Center. Kanal ini berfungsi."}
        try:
            res = await self._send(name, [item])
            return {"ok": True, "detail": res.detail}
        except ChannelError as exc:
            return {"ok": False, "detail": str(exc)}

    def _rate_ok(self, name: str, now: float) -> bool:
        q = self._sent[name]
        while q and now - q[0] > 60:
            q.popleft()
        return len(q) < RATE_PER_MINUTE

    async def deliver_due(self) -> dict[str, int]:
        """One pass of the delivery queue (scheduler job)."""
        async with self._deliver_lock:
            now = self.clock()
            rows = await asyncio.to_thread(self.db.query,
                "SELECT d.id AS delivery_id, d.channel, d.attempts, n.* FROM notification_deliveries d"
                " JOIN notifications n ON n.id = d.notification_id"
                " WHERE d.status = 'pending' AND d.next_attempt <= ? ORDER BY d.id LIMIT 100", (now,))
            result = {"sent": 0, "failed": 0, "retry": 0}
            by_channel: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                by_channel.setdefault(r["channel"], []).append(r)
            for name, items in by_channel.items():
                if name not in CHANNELS:
                    await asyncio.to_thread(self._finish, [i["delivery_id"] for i in items], False,
                                            "unknown channel", now, final=True)
                    result["failed"] += len(items)
                    continue
                if not self._rate_ok(name, now):
                    continue                                   # stays pending; next pass
                photos = [i for i in items if name == "telegram" and '"photo": "' in (i.get("detail") or "")]
                rest = [i for i in items if i not in photos]
                batches = [[i] for i in photos] + ([rest] if len(rest) >= DIGEST_FROM else [[i] for i in rest])
                for batch in batches:
                    if not self._rate_ok(name, now):
                        break
                    ids = [i["delivery_id"] for i in batch]
                    try:
                        res = await self._send(name, batch)
                        self._sent[name].append(self.clock())
                        await asyncio.to_thread(self._finish, ids, True, res.detail, now)
                        result["sent"] += len(ids)
                    except ChannelError as exc:
                        attempts = max(i["attempts"] for i in batch) + 1
                        final = not exc.retry or attempts >= MAX_ATTEMPTS
                        delay = max(exc.retry_after or 0, min(BASE_BACKOFF * 2 ** (attempts - 1), MAX_BACKOFF))
                        await asyncio.to_thread(self._finish, ids, False, str(exc), now, final=final, delay=delay)
                        result["failed" if final else "retry"] += len(ids)
                        log.warning("notification delivery via %s failed (attempt %d%s): %s", name, attempts,
                                    ", giving up" if final else "", exc)
                        break                                   # channel is failing: leave the rest for later
            return result

    def _finish(self, ids: list[int], ok: bool, detail: str, now: float, final: bool = False,
                delay: float = 0) -> None:
        marks = ",".join("?" * len(ids))
        if ok:
            self.db.execute(f"UPDATE notification_deliveries SET status = 'sent', attempts = attempts + 1, sent_at = ?,"
                            f" last_error = NULL WHERE id IN ({marks})", (now, *ids))
        else:
            self.db.execute(f"UPDATE notification_deliveries SET status = ?, attempts = attempts + 1, last_error = ?,"
                            f" next_attempt = ? WHERE id IN ({marks})",
                            ("failed" if final else "pending", detail[:300], now + delay, *ids))
