"""Telegram Command Center: ask NEXUS for its state from anywhere, through the notification bot.

* Outbound only: NEXUS long-polls api.telegram.org (getUpdates). No port, domain or webhook is needed.
* Read-only except /alarm on|off|24jam|jadwal, which switches the person alarm (audited as alarm.settings),
  and /restart ya, which restarts NEXUS itself (confirmed, at most once per 10 minutes, audited as system.restart).
  No command changes the network, a camera or any other setting.
* Only authorised chats are answered: the notification chat id plus the extra chat ids the administrator lists.
  Other chats get no answer at all (they are only remembered so the administrator can find their chat id).
* Commands older than STALE_S (e.g. queued while NEXUS was down) are skipped, never executed late.
* Optional daily briefing at a fixed time to the notification chat.
* Every command and every refused chat is written to the audit log.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from notifications.channels import SECRET_NAMES, ChannelError, TelegramChannel, valid_chat_id

log = logging.getLogger("nexus.telegram_bot")

SETTINGS_KEY = "telegram_bot.settings"
STATE_KEY = "telegram_bot.state"
DEFAULTS: dict[str, Any] = {"enabled": False, "photos": True, "extra_chat_ids": [], "daily_summary": ""}
POLL_TIMEOUT = 25            # seconds Telegram holds a getUpdates request open
STALE_S = 180                # commands older than this are not executed
RATE_COMMANDS = (20, 60.0)   # per chat: at most 20 commands a minute
RATE_PHOTOS = (6, 60.0)      # per chat: at most 6 camera pictures a minute
RATE_ALBUM = (1, 120.0)      # per chat: one all-camera album run every 2 minutes
RATE_REPORT = (3, 600.0)     # per chat: at most 3 reports in 10 minutes
SPEEDTEST_GAP_S = 120        # one speed test at a time and at most one every 2 minutes (it fills the line ~20 s)
SPEEDTEST_KEY = "telegram_bot.speedtest"
SPEEDTEST_WORDS = {"speedtest", "speed", "kecepatan", "tes", "test", "cek"}
RESTART_CONFIRM_S = 60       # "/restart ya" must follow "/restart" within this time
RESTART_COOLDOWN_S = 600     # at most one restart from Telegram per 10 minutes (systemd: StartLimitBurst=5 per 600 s)
RESTART_YES = {"ya", "yes", "y", "ok", "lanjut", "konfirmasi"}
ALBUM_GAP_S = 1.5            # pause between albums (Telegram flood limits)
MAX_EXTRA = 10

COMMANDS: list[tuple[str, str]] = [
    ("status", "Ringkasan kondisi NEXUS sekarang"),
    ("kamera", "Daftar CCTV dan statusnya"),
    ("foto", "Foto terbaru dari kamera: /foto 3 atau /foto gudang"),
    ("album", "Foto semua kamera (album berisi 10 foto)"),
    ("alarm", "Alarm orang: /alarm on, /alarm off, /alarm 24jam, /alarm jadwal"),
    ("laporan", "Laporan harian (PDF): /laporan, /laporan hari ini, /laporan excel"),
    ("restart", "Restart NEXUS (perlu konfirmasi /restart ya)"),
    ("perangkat", "Perangkat jaringan & yang belum dikenal"),
    ("baru", "Perangkat yang baru muncul 24 jam terakhir"),
    ("internet", "Koneksi gateway & internet · /internet speedtest untuk tes kecepatan"),
    ("server", "CPU, RAM, disk, uptime server"),
    ("wifi", "Status Wi-Fi server · /wifi sekitar untuk jaringan di sekitar"),
    ("peringatan", "Peringatan terbaru yang belum dibaca"),
    ("remote", "Status akses jarak jauh"),
    ("bantuan", "Daftar perintah"),
]
ALIASES = {"start": "bantuan", "help": "bantuan", "menu": "bantuan", "camera": "kamera", "cctv": "kamera",
           "snapshot": "foto", "fotosemua": "album", "foto_semua": "album", "device": "perangkat", "devices": "perangkat", "alert": "peringatan",
           "alerts": "peringatan", "report": "laporan", "speedtest": "internet", "speed": "internet", "wlan": "wifi", "new": "baru", "net": "internet"}
KEYBOARD = {"keyboard": [[{"text": "/status"}, {"text": "/kamera"}, {"text": "/foto"}, {"text": "/album"}],
                         [{"text": "/perangkat"}, {"text": "/internet"}, {"text": "/peringatan"}]],
            "resize_keyboard": True, "is_persistent": True}
CMD_RE = re.compile(r"/([A-Za-z_]{1,32})(?:@([A-Za-z0-9_]{3,64}))?")
MAX_PER_MESSAGE = 5          # "/kamera, /internet, /perangkat" -> each one answered, at most 5


def parse_commands(text: str) -> list[tuple[str, str | None, str]]:
    """(command, @bot or None, argument) for every command in a message. Tolerates punctuation and several commands
    in one message; a message that is just a command word without '/' ("status", "Kamera") counts too."""
    text = text.strip()
    names = {c for c, _ in COMMANDS} | set(ALIASES)
    if not text.startswith("/"):
        word = text.rstrip(".!?").split(maxsplit=1)
        if word and word[0].lower() in names:
            return [(word[0].lower(), None, word[1].strip() if len(word) > 1 else "")]
        return []
    found = list(CMD_RE.finditer(text))
    out = []
    for i, m in enumerate(found[:MAX_PER_MESSAGE]):
        end = found[i + 1].start() if i + 1 < len(found) else len(text)
        arg = text[m.end():end].strip().strip(",;.!?").strip()
        out.append((m.group(1).lower(), m.group(2), arg))
    return out

OK, WARN, BAD, GREY = "🟢", "🟡", "🔴", "⚪"
ALARM_DAYS = ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"]
ALARM_ARGS: dict[str, dict[str, Any]] = {
    **{w: {"enabled": True} for w in ("on", "nyala", "nyalakan", "hidup", "aktif", "aktifkan")},
    **{w: {"enabled": False} for w in ("off", "mati", "matikan", "nonaktif", "stop")},
    **{w: {"enabled": True, "mode": "always"} for w in ("24jam", "24", "24/7", "selalu")},
    **{w: {"enabled": True, "mode": "schedule"} for w in ("jadwal", "terjadwal")},
}
ALARM_HELP = ("Perintah:\n/alarm on — nyalakan (pakai waktu aktif yang tersimpan)\n/alarm off — matikan\n"
              "/alarm 24jam — nyalakan sepanjang hari\n/alarm jadwal — nyalakan sesuai jadwal di NEXUS")


class BotError(ValueError):
    pass


def validate_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise BotError("settings must be an object")
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise BotError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    out = {**DEFAULTS, **(current or {}), **raw}
    for key in ("enabled", "photos"):
        if not isinstance(out[key], bool):
            raise BotError(f"{key} must be true or false")
    ids = out["extra_chat_ids"]
    if not isinstance(ids, list) or len(ids) > MAX_EXTRA:
        raise BotError(f"extra_chat_ids must be a list of at most {MAX_EXTRA} chat ids")
    clean = []
    for cid in ids:
        cid = str(cid).strip()
        if not valid_chat_id(cid) or cid.startswith("@"):
            raise BotError(f"invalid chat id: {cid[:40]!r} (use the numeric chat id)")
        if cid not in clean:
            clean.append(cid)
    out["extra_chat_ids"] = clean
    daily = out["daily_summary"]
    if not isinstance(daily, str) or (daily and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", daily)):
        raise BotError("daily_summary must be HH:MM or empty")
    return out


@dataclass
class Sources:
    """Read-only views of NEXUS state (sync callables run in a thread; photo is async)."""
    health: Callable[[], dict[str, Any] | None]
    ping: Callable[[], dict[str, Any]]
    ping_labels: Callable[[], dict[str, str]]
    cameras: Callable[[], list[dict[str, Any]]]
    device_summary: Callable[[], dict[str, Any]]
    devices: Callable[..., dict[str, Any]]
    remote: Callable[[], dict[str, Any]]
    alerts: Callable[[], list[dict[str, Any]]]
    photo: Callable[[dict[str, Any]], Awaitable[bytes]]
    album: Callable[[str, str], Awaitable[dict[str, Any]]] | None = None    # PersonAlarm.album(title, stamp)
    alarm_status: Callable[[], dict[str, Any]] | None = None                # PersonAlarm.status
    alarm_set: Callable[[dict[str, Any]], dict[str, Any]] | None = None     # PersonAlarm.update_settings (the one write)
    report: Callable[..., Awaitable[dict[str, Any]]] | None = None           # ReportScheduler.send_daily_to(ch, which, fmt, by)
    speedtest: Callable[[], Awaitable[dict[str, Any]]] | None = None        # monitoring.speedtest.run_speedtest
    wifi_status: Callable[[], dict[str, Any]] | None = None                 # WifiMonitor.status
    wifi_history: Callable[..., list[dict[str, Any]]] | None = None         # WifiMonitor.history(iface, since, bucket)
    wifi_nearby: Callable[[], Awaitable[dict[str, Any]]] | None = None      # WifiMonitor.nearby_networks()
    restart: Callable[[], bool] | None = None                                # app.request_restart: False if impossible


# ------------------------------------------------------------------ formatting helpers
def _pct(v: Any) -> str:
    return f"{v:.0f}%" if isinstance(v, (int, float)) else "?"


def _dur(sec: Any) -> str:
    if not isinstance(sec, (int, float)):
        return "?"
    sec = int(sec)
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return f"{d} hari {h} jam" if d else f"{h} jam {m} menit" if h else f"{m} menit"


def _ago(ts: Any, now: float) -> str:
    if not isinstance(ts, (int, float)):
        return "belum pernah"
    return f"{_dur(max(0, now - ts))} lalu"


def _level(pct: Any, warn: float, bad: float) -> str:
    if not isinstance(pct, (int, float)):
        return GREY
    return BAD if pct >= bad else WARN if pct >= warn else OK


def _internet_line(inet: dict[str, Any]) -> str:
    """remote_manager's internet TestResult: status PASS/FAIL, actual e.g. '3/3 reachable, best 12 ms'."""
    ok = inet.get("status") == "PASS"
    return f"{OK if ok else BAD} Internet: {'tersambung' if ok else 'TIDAK tersambung'} · {str(inet.get('actual') or '')[:120]}"


CAM_ICON = {"online": OK, "degraded": WARN, "offline": BAD}
SEV_ICON = {"critical": BAD, "warning": WARN, "info": "🔵"}


class TelegramBot:
    name = "telegram_bot"

    def __init__(self, settings_repo, notifications, sources: Sources, audit: Callable[..., Any] | None = None,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
                 poll_timeout: int = POLL_TIMEOUT) -> None:
        self.repo = settings_repo
        self.nm = notifications
        self.src = sources
        self.audit = audit
        self.clock = clock
        self.sleep = sleep
        self.poll_timeout = poll_timeout
        self._task: asyncio.Task | None = None
        self._rate: dict[tuple[str, str], deque[float]] = {}
        self._denied_logged: dict[str, float] = {}
        self._commands_set_for: str | None = None
        self.seen_chats: dict[str, dict[str, Any]] = {}
        self._album_task: asyncio.Task | None = None
        self._report_task: asyncio.Task | None = None
        self._restart_pending: dict[str, float] = {}
        self._speed_task: asyncio.Task | None = None
        self._speed_last = 0.0
        self.state: dict[str, Any] = {"polling": False, "last_poll": None, "last_error": None, "last_error_at": None,
                                      "last_command": None, "last_command_at": None, "handled": 0, "denied": 0,
                                      "stale": 0, "bot": None}

    # ------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        try:
            return validate_settings(self.repo.get(SETTINGS_KEY) or {})
        except BotError as exc:
            log.error("stored telegram bot settings invalid (%s); bot disabled", exc)
            return dict(DEFAULTS)

    def update_settings(self, raw: dict[str, Any]) -> dict[str, Any]:
        new = validate_settings(raw, self.settings())
        self.repo.set(SETTINGS_KEY, new)
        return new

    def status(self) -> dict[str, Any]:
        s = self.settings()
        token, chat = self._credentials()
        return {**self.state, "settings": s, "configured": bool(token and chat), "notification_chat_id": chat,
                "running": self._task is not None and not self._task.done(),
                "commands": [{"command": c, "description": d} for c, d in COMMANDS]}

    def recent_chats(self) -> list[dict[str, Any]]:
        """Chats seen by the poller (Telegram allows only one getUpdates consumer at a time)."""
        return sorted(self.seen_chats.values(), key=lambda c: c.get("date") or 0, reverse=True)

    @property
    def active(self) -> bool:
        return self.state["polling"]

    def _credentials(self) -> tuple[str | None, str | None]:
        token = self.nm.secrets.get(SECRET_NAMES["telegram"])
        chat = self.nm.settings()["channels"]["telegram"]["chat_id"] or None
        return token, chat

    def _allowed(self, chat_id: str, s: dict[str, Any], notify_chat: str | None) -> bool:
        return chat_id == notify_chat or chat_id in s["extra_chat_ids"]

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="telegram-bot")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        for job in (self._album_task, self._report_task, self._speed_task):
            if job and not job.done():
                job.cancel()
                await asyncio.gather(job, return_exceptions=True)
        self.state["polling"] = False

    def _error(self, text: str) -> None:
        self.state.update(last_error=text[:300], last_error_at=self.clock())

    async def _run(self) -> None:
        backoff = 5.0
        while True:
            try:
                worked = await self.cycle()
                backoff = 5.0
                if not worked:
                    await self.sleep(15)
            except asyncio.CancelledError:
                raise
            except ChannelError as exc:
                self.state["polling"] = False
                self._error(str(exc))
                log.warning("telegram bot: %s", exc)
                await self.sleep(backoff)
                backoff = min(backoff * 2, 300.0)
            except Exception as exc:                     # never let the poller die silently
                self.state["polling"] = False
                self._error(f"{type(exc).__name__}: {exc}")
                log.exception("telegram bot cycle failed")
                await self.sleep(backoff)
                backoff = min(backoff * 2, 300.0)

    async def cycle(self) -> bool:
        """One poll (+ daily briefing). Returns False when the bot is off / not configured."""
        s = await asyncio.to_thread(self.settings)
        token, chat = await asyncio.to_thread(self._credentials)
        if not s["enabled"] or not token or not chat:
            self.state["polling"] = False
            return False
        ch = TelegramChannel(token, chat, timeout=self.poll_timeout + 15, transport=self.nm.transport)
        if self._commands_set_for != token[-8:]:
            try:
                self.state["bot"] = await ch.verify()
                await ch.set_commands(COMMANDS)
                self._commands_set_for = token[-8:]
            except ChannelError as exc:
                log.info("telegram bot: setMyCommands failed: %s", exc)
        await self._after_restart(ch)
        await self._daily(ch, s, chat)
        st = await asyncio.to_thread(self.repo.get, STATE_KEY) or {}
        updates = await ch.get_updates(st.get("offset"), self.poll_timeout)
        self.state.update(polling=True, last_poll=self.clock())
        if self.state["last_error"] and self.clock() - (self.state["last_error_at"] or 0) > 60:
            self.state["last_error"] = None
        if updates:
            offset = max(int(u.get("update_id", 0)) for u in updates) + 1
            await asyncio.to_thread(self.repo.set, STATE_KEY, {**st, "offset": offset})
            for u in updates:
                await self.handle_update(ch, u, s, chat)
        return True

    # ------------------------------------------------------------ daily briefing
    async def _daily(self, ch: TelegramChannel, s: dict[str, Any], chat: str) -> None:
        if not s["daily_summary"]:
            return
        now = self.clock()
        lt = time.localtime(now)
        hh, mm = (int(x) for x in s["daily_summary"].split(":"))
        if (lt.tm_hour, lt.tm_min) < (hh, mm):
            return
        today = time.strftime("%Y-%m-%d", lt)
        st = await asyncio.to_thread(self.repo.get, STATE_KEY) or {}
        if st.get("daily_sent") == today:
            return
        await asyncio.to_thread(self.repo.set, STATE_KEY, {**st, "daily_sent": today})   # once, even if sending fails
        text = "☀️ Laporan harian NEXUS\n\n" + await self.cmd_status("")
        try:
            await ch.send_to(chat, text)
        except ChannelError as exc:
            self._error(f"daily briefing: {exc}")

    # ------------------------------------------------------------ incoming messages
    def _rate_ok(self, chat_id: str, kind: str, limit: tuple[int, float]) -> bool:
        now = self.clock()
        q = self._rate.setdefault((chat_id, kind), deque())
        while q and now - q[0] > limit[1]:
            q.popleft()
        if len(q) >= limit[0]:
            return False
        q.append(now)
        return True

    def _audit(self, action: str, chat_id: str, target: str | None, detail: Any = None, success: bool = True) -> None:
        if self.audit:
            try:
                self.audit(action, target=target, detail=detail, username=f"telegram:{chat_id}", success=success)
            except Exception:                            # auditing must not break the bot
                log.exception("audit failed")

    async def handle_update(self, ch: TelegramChannel, u: dict[str, Any], s: dict[str, Any], notify_chat: str) -> None:
        msg = u.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict):
            return
        c = msg["chat"]
        chat_id = str(c.get("id"))
        if not valid_chat_id(chat_id):
            return
        name = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x) or ""
        self.seen_chats[chat_id] = {"chat_id": chat_id, "type": c.get("type") or "?", "name": name[:80],
                                    "username": ("@" + c["username"]) if c.get("username") else None,
                                    "date": msg.get("date")}
        if len(self.seen_chats) > 50:
            oldest = min(self.seen_chats.values(), key=lambda x: x.get("date") or 0)
            self.seen_chats.pop(oldest["chat_id"], None)
        text = msg.get("text")
        if not isinstance(text, str):
            return
        if not self._allowed(chat_id, s, notify_chat):
            self.state["denied"] += 1
            now = self.clock()
            if now - self._denied_logged.get(chat_id, 0) > 3600:     # audit each stranger at most once an hour
                self._denied_logged[chat_id] = now
                log.warning("telegram bot: ignored a message from chat %s (%s), which is not the notification "
                            "chat or an extra chat id", chat_id, c.get("type") or "?")
                await asyncio.to_thread(self._audit, "telegram.denied", chat_id, None,
                                        {"chat_type": c.get("type"), "name": name[:80]}, False)
            return                                                    # strangers get no answer at all
        private = c.get("type") == "private"
        if isinstance(msg.get("date"), (int, float)) and self.clock() - msg["date"] > STALE_S:
            self.state["stale"] += 1
            log.info("telegram bot: skipped a message from chat %s queued %.0f s ago", chat_id, self.clock() - msg["date"])
            return                                                    # queued while NEXUS was down: not run late
        bot = str(self.state.get("bot") or "").lower()
        parsed = parse_commands(text)
        commands = [(n, a) for n, at, a in parsed if not (at and bot and at.lower() != bot)]
        if parsed and not commands:
            return                                                    # /cmd@otherbot in a group
        if not commands:
            log.info("telegram bot: message from chat %s is not a command", chat_id)
            if private and self._rate_ok(chat_id, "cmd", RATE_COMMANDS):
                await self._reply(ch, chat_id, "Saya hanya mengerti perintah, mis. /status atau /kamera. "
                                               "Ketik /bantuan untuk daftar lengkap.", KEYBOARD)
            return
        for name, arg in commands:
            if name in ("speedtest", "speed"):                       # /speedtest = /internet speedtest
                name, arg = "internet", "speedtest"
            cmd = ALIASES.get(name, name)
            arg = arg[:64]
            if not self._rate_ok(chat_id, "cmd", RATE_COMMANDS):
                log.info("telegram bot: rate limit for chat %s", chat_id)
                return
            self.state.update(last_command=cmd, last_command_at=self.clock(), handled=self.state["handled"] + 1)
            log.info("telegram bot: /%s from chat %s", cmd, chat_id)
            await asyncio.to_thread(self._audit, "telegram.command", chat_id, cmd, {"arg": arg} if arg else None)
            try:
                await self.execute(ch, chat_id, cmd, arg, s, private=private)
            except ChannelError as exc:                               # one failed reply must not drop the others
                log.warning("telegram bot: reply to /%s failed: %s", cmd, exc)
                self._error(f"/{cmd}: {exc}")
            except Exception as exc:
                log.exception("telegram command %s failed", cmd)
                await self._reply(ch, chat_id, f"⚠️ Perintah /{cmd} gagal: {type(exc).__name__}. Detail ada di log NEXUS.")

    async def _reply(self, ch: TelegramChannel, chat_id: str, text: str, markup: dict[str, Any] | None = None) -> None:
        try:
            await ch.send_to(chat_id, text, markup)
        except ChannelError as exc:
            log.warning("telegram bot: reply failed: %s", exc)
            self._error(str(exc))

    async def execute(self, ch: TelegramChannel, chat_id: str, cmd: str, arg: str, s: dict[str, Any],
                      private: bool = True) -> None:
        markup = KEYBOARD if private else None
        if cmd == "foto":
            await self.cmd_foto(ch, chat_id, arg, s)
            return
        if cmd == "album":
            await self.cmd_album(ch, chat_id, s, markup)
            return
        if cmd == "internet" and arg.strip().lower().split()[:1] and arg.strip().lower().split()[0] in SPEEDTEST_WORDS:
            await self.cmd_speedtest(ch, chat_id, markup)
            return
        if cmd == "restart":
            await self.cmd_restart(ch, chat_id, arg, markup)
            return
        if cmd == "laporan":
            await self.cmd_laporan(ch, chat_id, arg, markup)
            return
        if cmd == "alarm":
            await ch.send_to(chat_id, await self.cmd_alarm(chat_id, arg), markup)
            return
        handler = {"wifi": self.cmd_wifi, "status": self.cmd_status, "kamera": self.cmd_kamera, "perangkat": self.cmd_perangkat,
                   "baru": self.cmd_baru, "internet": self.cmd_internet, "server": self.cmd_server,
                   "peringatan": self.cmd_peringatan, "remote": self.cmd_remote, "bantuan": self.cmd_bantuan}.get(cmd)
        if handler is None:
            await ch.send_to(chat_id, f"Perintah /{cmd} tidak dikenal. Ketik /bantuan untuk daftar perintah.", markup)
            return
        await ch.send_to(chat_id, await handler(arg), markup)

    # ------------------------------------------------------------ commands
    async def cmd_bantuan(self, arg: str = "") -> str:
        lines = ["🤖 NEXUS Command Center", "Semua perintah hanya membaca data, kecuali /alarm on/off (alarm orang) dan /restart ya (restart NEXUS).", ""]
        lines += [f"/{c} — {d}" for c, d in COMMANDS]
        return "\n".join(lines)

    async def cmd_status(self, arg: str = "") -> str:
        now = self.clock()
        health = await asyncio.to_thread(self.src.health) or {}
        cams = await asyncio.to_thread(self.src.cameras)
        dev = await asyncio.to_thread(self.src.device_summary)
        unknown_online = await self._unknown_online()
        ping = await asyncio.to_thread(self.src.ping)
        labels = await asyncio.to_thread(self.src.ping_labels)
        remote = await asyncio.to_thread(self.src.remote)
        alerts = await asyncio.to_thread(self.src.alerts)

        cams = [c for c in cams if c.get("enabled", 1)]
        by = {k: [c for c in cams if c.get("status") == k] for k in ("online", "degraded", "offline", "unknown")}
        mem = (health.get("memory") or {}).get("percent")
        disk = (health.get("disk") or {}).get("percent")
        cpu = health.get("cpu_percent")
        gw = next((ip for ip, lab in labels.items() if lab == "gateway"), None)
        gws = ping.get(gw) if gw else None
        crit = sum(1 for a in alerts if a.get("severity") == "critical")
        warn = sum(1 for a in alerts if a.get("severity") == "warning")

        problems = len(by["offline"]) + (1 if gws and gws.get("state") == "offline" else 0) + crit
        head = f"{OK} Semua normal" if not problems and not by["degraded"] else \
               f"{BAD} Ada {problems} masalah" if problems else f"{WARN} Ada yang perlu dicek"
        lines = [f"🛰 NEXUS · {health.get('hostname') or '?'} · {time.strftime('%d/%m %H:%M', time.localtime(now))}",
                 head, ""]
        lines.append(f"{_level(max([x for x in (cpu, mem, disk) if isinstance(x, (int, float))] or [0]), 80, 92)} "
                     f"Server: CPU {_pct(cpu)} · RAM {_pct(mem)} · Disk {_pct(disk)} · hidup {_dur(health.get('host_uptime'))}")
        if gws:
            icon = OK if gws.get("state") == "online" else BAD if gws.get("state") == "offline" else WARN
            lines.append(f"{icon} Gateway {gw}: {gws.get('state')} · {gws.get('avg_rtt_ms') or '?'} ms · "
                         f"loss {gws.get('loss_percent') if gws.get('loss_percent') is not None else '?'}%")
        inet = (remote or {}).get("internet") or {}
        if inet:
            lines.append(_internet_line(inet))
        cam_icon = BAD if by["offline"] else WARN if by["degraded"] else OK
        lines.append(f"{cam_icon} CCTV: {len(by['online'])} online · {len(by['degraded'])} degraded · "
                     f"{len(by['offline'])} offline (dari {len(cams)})")
        for c in by["offline"][:5]:
            lines.append(f"   {BAD} {c.get('name')} ({c.get('ip')}) — offline {_ago(c.get('last_online'), now).replace(' lalu', '')}")
        bs = dev.get("by_status") or {}
        n_unknown = len(unknown_online)
        lines.append(f"{WARN if n_unknown else OK} Perangkat: {bs.get('online', 0)} online · {bs.get('offline', 0)} offline · "
                     f"{n_unknown} belum dikenal online · {dev.get('new_24h', 0)} baru 24 jam")
        if remote and remote.get("method"):
            st = str(remote.get("status") or "?").upper()
            lines.append(f"{OK if st == 'CONNECTED' else WARN} Remote: {remote.get('title') or remote['method']} {st}")
        else:
            lines.append(f"{GREY} Remote: tidak ada metode tersambung")
        lines.append(f"{BAD if crit else WARN if warn else OK} Peringatan belum dibaca: {crit} kritis · {warn} peringatan")
        lines += ["", "Detail: /kamera /perangkat /internet /peringatan"]
        return "\n".join(lines)

    async def _camera_list(self) -> list[dict[str, Any]]:
        cams = [c for c in await asyncio.to_thread(self.src.cameras) if c.get("enabled", 1)]
        return sorted(cams, key=lambda c: (str(c.get("name") or "").lower(), c.get("id") or 0))

    async def cmd_kamera(self, arg: str = "") -> str:
        cams = await self._camera_list()
        if not cams:
            return "Belum ada kamera terdaftar di NEXUS."
        now = self.clock()
        order = {"offline": 0, "degraded": 1, "unknown": 2, "online": 3}
        lines = [f"📹 CCTV ({len(cams)} kamera) — nomor untuk /foto <nomor>", ""]
        numbered = list(enumerate(cams, 1))
        for i, c in sorted(numbered, key=lambda x: (order.get(x[1].get("status"), 2), x[0])):
            st = c.get("status") or "unknown"
            extra = "" if st == "online" else f" · terakhir online {_ago(c.get('last_online'), now)}"
            lines.append(f"{CAM_ICON.get(st, GREY)} {i}. {c.get('name')} ({c.get('ip')}){extra}")
        return "\n".join(lines)[:4000]

    async def cmd_foto(self, ch: TelegramChannel, chat_id: str, arg: str, s: dict[str, Any]) -> None:
        if not s["photos"]:
            await ch.send_to(chat_id, "Pengiriman foto kamera lewat Telegram dimatikan administrator.")
            return
        cams = await self._camera_list()
        if not arg:
            await ch.send_to(chat_id, "Kamera mana? Contoh: /foto 3 atau /foto gudang\n\n" + await self.cmd_kamera())
            return
        cam = None
        if arg.isdigit() and 1 <= int(arg) <= len(cams):
            cam = cams[int(arg) - 1]
        else:
            hits = [c for c in cams if arg.lower() in str(c.get("name") or "").lower() or arg == c.get("ip")]
            if len(hits) == 1:
                cam = hits[0]
            elif len(hits) > 1:
                await ch.send_to(chat_id, "Lebih dari satu kamera cocok:\n" +
                                 "\n".join(f"{cams.index(c) + 1}. {c.get('name')}" for c in hits[:20]) +
                                 "\nPakai nomornya, mis. /foto " + str(cams.index(hits[0]) + 1))
                return
        if cam is None:
            await ch.send_to(chat_id, f"Kamera '{arg}' tidak ditemukan. Lihat /kamera.")
            return
        if not self._rate_ok(chat_id, "photo", RATE_PHOTOS):
            await ch.send_to(chat_id, "Terlalu banyak permintaan foto. Coba lagi sebentar lagi.")
            return
        try:
            jpeg = await asyncio.wait_for(self.src.photo(cam), 25)
        except Exception as exc:
            await ch.send_to(chat_id, f"{BAD} Foto {cam.get('name')} tidak bisa diambil: "
                                      f"{type(exc).__name__}{': ' + str(exc)[:150] if str(exc) else ''}")
            return
        caption = f"📷 {cam.get('name')} ({cam.get('ip')}) · {time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(self.clock()))}"
        await TelegramChannel(self.nm.secrets.get(SECRET_NAMES["telegram"]), chat_id,
                              transport=self.nm.transport).send_photo(jpeg, caption)

    async def cmd_album(self, ch: TelegramChannel, chat_id: str, s: dict[str, Any],
                        markup: dict[str, Any] | None = None) -> None:
        """Every watched camera as albums of 10 photos, to the asking chat only. Runs in the background so the
        bot keeps answering other commands meanwhile (a run can take about a minute)."""
        if not s["photos"]:
            await ch.send_to(chat_id, "Pengiriman foto kamera lewat Telegram dimatikan administrator.", markup)
            return
        if self.src.album is None:
            await ch.send_to(chat_id, "Foto semua kamera tidak tersedia di server ini.", markup)
            return
        if self._album_task and not self._album_task.done():
            await ch.send_to(chat_id, "⏳ Album foto semua kamera sedang dibuat, tunggu sebentar.", markup)
            return
        if not self._rate_ok(chat_id, "album", RATE_ALBUM):
            await ch.send_to(chat_id, "/album bisa dipakai lagi 2 menit setelah permintaan terakhir.", markup)
            return
        await ch.send_to(chat_id, "⏳ Mengambil foto semua kamera… album dikirim dalam ±1 menit.", markup)
        self._album_task = asyncio.create_task(self._album_job(ch.for_chat(chat_id), chat_id), name="telegram-album")

    async def _album_job(self, target: TelegramChannel, chat_id: str) -> None:
        try:
            a = await self.src.album("📷 Foto semua kamera NEXUS", "NEXUS")
            if not a["albums"]:
                fails = [r for r in a["results"] if not r["ok"]]
                await self._reply(target, chat_id, f"{BAD} Tidak ada kamera yang bisa diambil gambarnya:\n" +
                                  "\n".join(f"• {r['camera']}: {r['error']}" for r in fails[:20]))
                return
            sent, err = await target.send_albums(a["albums"], gap=ALBUM_GAP_S)
            log.info("telegram bot: album %d/%d sent to chat %s (%d photos)", sent, len(a["albums"]), chat_id, a["photos"])
            if err:
                self._error(err)
                await self._reply(target, chat_id, f"{WARN} {sent} dari {len(a['albums'])} album terkirim: {err}")
            if a["skipped_over_max"]:
                await self._reply(target, chat_id, f"{a['skipped_over_max']} kamera lain tidak ikut (batas 100 kamera).")
        except asyncio.CancelledError:
            raise
        except Exception as exc:                       # AlarmError (no detector / no camera) or anything else
            log.warning("telegram bot: album failed: %s", exc)
            await self._reply(target, chat_id, f"{BAD} Album gagal dibuat: {str(exc)[:200] or type(exc).__name__}")

    async def cmd_speedtest(self, ch: TelegramChannel, chat_id: str, markup: dict[str, Any] | None = None) -> None:
        """Internet speed test of the NEXUS server, in the background; the result goes to the asking chat."""
        if self.src.speedtest is None:
            await ch.send_to(chat_id, "Speedtest tidak tersedia di server ini.", markup)
            return
        if self._speed_task and not self._speed_task.done():
            await ch.send_to(chat_id, "⏳ Speedtest sedang berjalan, hasilnya segera dikirim.", markup)
            return
        wait = SPEEDTEST_GAP_S - (self.clock() - self._speed_last)
        if wait > 0:
            await ch.send_to(chat_id, f"Speedtest baru saja dijalankan. Coba lagi dalam ±{int(wait) + 1} detik.", markup)
            return
        self._speed_last = self.clock()
        await ch.send_to(chat_id, "⏳ Mengukur kecepatan internet server NEXUS (±20 detik)…\n"
                                  "Selama tes, jalur internet penuh; video CCTV jarak jauh bisa tersendat sebentar.", markup)
        self._speed_task = asyncio.create_task(self._speed_job(ch.for_chat(chat_id), chat_id), name="telegram-speedtest")

    async def _speed_job(self, target: TelegramChannel, chat_id: str) -> None:
        try:
            r = await self.src.speedtest()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("telegram bot: speedtest failed: %s", exc)
            await self._reply(target, chat_id, f"{BAD} Speedtest gagal: {str(exc)[:200] or type(exc).__name__}")
            return
        self._speed_last = self.clock()
        await asyncio.to_thread(self.repo.set, SPEEDTEST_KEY, r)
        log.info("telegram bot: speedtest for chat %s: down %s up %s Mbps ping %s ms", chat_id,
                 r.get("download_mbps"), r.get("upload_mbps"), r.get("ping_ms"))
        mb = 1000 * 1000
        await self._reply(target, chat_id, "\n".join([
            "🚀 Speedtest internet server NEXUS",
            f"⬇️ Download: {r['download_mbps']} Mbps",
            f"⬆️ Upload: {r['upload_mbps']} Mbps",
            f"📶 Ping: {r['ping_ms']} ms · jitter {r['jitter_ms']} ms",
            f"Server uji: {r.get('server') or 'Cloudflare'} · {r.get('seconds')} detik · "
            f"data terpakai ±{(r.get('download_bytes', 0) + r.get('upload_bytes', 0)) / mb:.0f} MB"]))

    async def cmd_restart(self, ch: TelegramChannel, chat_id: str, arg: str,
                          markup: dict[str, Any] | None = None) -> None:
        """/restart asks for confirmation; /restart ya (within 60 s) restarts NEXUS through systemd."""
        if self.src.restart is None:
            await ch.send_to(chat_id, "Restart dari Telegram tidak tersedia di server ini.", markup)
            return
        now = self.clock()
        word = arg.strip().lower()
        if word and word not in RESTART_YES:
            await ch.send_to(chat_id, "Ketik /restart lalu /restart ya untuk konfirmasi.", markup)
            return
        if not word:
            self._restart_pending[chat_id] = now
            await ch.send_to(chat_id, "⚠️ Restart NEXUS?\nSemua pemantauan, alarm orang dan dashboard berhenti ±30 detik, "
                                      "lalu berjalan lagi otomatis.\n\nKetik /restart ya dalam 60 detik untuk melanjutkan.",
                             markup)
            return
        asked = self._restart_pending.pop(chat_id, None)
        if asked is None or now - asked > RESTART_CONFIRM_S:
            await ch.send_to(chat_id, "Konfirmasi kedaluwarsa atau belum diminta. Ketik /restart dulu.", markup)
            return
        st = await asyncio.to_thread(self.repo.get, STATE_KEY) or {}
        last = st.get("last_restart")
        if isinstance(last, (int, float)) and now - last < RESTART_COOLDOWN_S:
            wait = int(RESTART_COOLDOWN_S - (now - last)) // 60 + 1
            await ch.send_to(chat_id, f"NEXUS baru saja direstart. Restart berikutnya bisa dalam ±{wait} menit "
                                      "(batas pengaman agar systemd tidak menghentikan NEXUS).", markup)
            return
        await asyncio.to_thread(self.repo.set, STATE_KEY,
                                {**st, "last_restart": now, "restart_notify": chat_id, "restart_at": now})
        if not self.src.restart():                       # cheap; must run on the event loop (schedules the stop)
            st = await asyncio.to_thread(self.repo.get, STATE_KEY) or {}
            st.pop("restart_notify", None)
            st["last_restart"] = last
            await asyncio.to_thread(self.repo.set, STATE_KEY, st)
            await asyncio.to_thread(self._audit, "system.restart", chat_id, "nexus", {"via": "telegram",
                                    "error": "not running under systemd"}, False)
            await ch.send_to(chat_id, f"{BAD} Restart tidak bisa dilakukan: NEXUS tidak berjalan sebagai service systemd.",
                             markup)
            return
        await asyncio.to_thread(self._audit, "system.restart", chat_id, "nexus", {"via": "telegram"})
        log.warning("telegram bot: NEXUS restart requested by chat %s", chat_id)
        await self._reply(ch, chat_id, "🔄 NEXUS sedang direstart… saya kabari lagi setelah berjalan kembali.")

    async def _after_restart(self, ch: TelegramChannel) -> None:
        """First poll after a restart asked from Telegram: tell that chat NEXUS is back."""
        st = await asyncio.to_thread(self.repo.get, STATE_KEY) or {}
        chat = st.get("restart_notify")
        if not chat:
            return
        st.pop("restart_notify", None)
        await asyncio.to_thread(self.repo.set, STATE_KEY, st)
        took = self.clock() - st["restart_at"] if isinstance(st.get("restart_at"), (int, float)) else None
        await self._reply(ch.for_chat(str(chat)), str(chat), "✅ NEXUS sudah berjalan lagi"
                          + (f" (restart {took:.0f} detik)" if took is not None and took < 3600 else "") + ".")

    async def cmd_laporan(self, ch: TelegramChannel, chat_id: str, arg: str,
                          markup: dict[str, Any] | None = None) -> None:
        """Daily report as a document to the asking chat: yesterday by default, 'hari ini' for today so far,
        'excel' for xlsx. Built in the background so the bot keeps answering."""
        if self.src.report is None:
            await ch.send_to(chat_id, "Laporan tidak tersedia di server ini.", markup)
            return
        words = arg.lower().replace(",", " ").split()
        which = "today" if ("hari" in words and "ini" in words) or {"hariini", "today", "sekarang"} & set(words) \
            else "yesterday"
        fmt = "xlsx" if {"excel", "xlsx"} & set(words) else "pdf" if "pdf" in words else None
        known = {"hari", "ini", "hariini", "today", "sekarang", "kemarin", "excel", "xlsx", "pdf"}
        if set(words) - known:
            await ch.send_to(chat_id, "Pilihan tidak dikenal. Contoh:\n/laporan — laporan kemarin (satu hari penuh)\n"
                                      "/laporan hari ini — hari ini sampai sekarang\n/laporan excel — format Excel", markup)
            return
        if self._report_task and not self._report_task.done():
            await ch.send_to(chat_id, "⏳ Laporan sedang disusun, tunggu sebentar.", markup)
            return
        if not self._rate_ok(chat_id, "report", RATE_REPORT):
            await ch.send_to(chat_id, "Terlalu banyak permintaan laporan. Coba lagi beberapa menit lagi.", markup)
            return
        label = "hari ini sampai sekarang" if which == "today" else "kemarin"
        await ch.send_to(chat_id, f"⏳ Menyusun laporan harian ({label})…", markup)
        self._report_task = asyncio.create_task(self._report_job(ch.for_chat(chat_id), chat_id, which, fmt),
                                                name="telegram-report")

    async def _report_job(self, target: TelegramChannel, chat_id: str, which: str, fmt: str | None) -> None:
        try:
            entry = await self.src.report(target, which, fmt, f"telegram:{chat_id}")
            if entry.get("ok"):
                log.info("telegram bot: report %s sent to chat %s (%s bytes)", entry.get("file"), chat_id, entry.get("bytes"))
            else:
                log.warning("telegram bot: report for chat %s failed: %s", chat_id, entry.get("detail"))
                await self._reply(target, chat_id, f"{BAD} Laporan gagal dibuat/dikirim: {str(entry.get('detail'))[:200]}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("telegram bot: report failed: %s", exc)
            await self._reply(target, chat_id, f"{BAD} Laporan gagal: {str(exc)[:200] or type(exc).__name__}")

    def _alarm_text(self, st: dict[str, Any]) -> str:
        a = st["settings"]
        n = len(a["cameras"]) if a["cameras"] else "semua"
        when = ("24 jam" if a["mode"] == "always" else
                f"jadwal {a['start']}–{a['end']}, " + ("setiap hari" if len(a["days"]) == 7
                                                      else ", ".join(ALARM_DAYS[d] for d in a["days"])))
        if not a["enabled"]:
            head = f"{GREY} Alarm orang: MATI"
        elif st["armed"]:
            head = f"{OK} Alarm orang: AKTIF sekarang — memantau {n} kamera"
        else:
            head = f"{WARN} Alarm orang: NYALA, menunggu jadwal (belum memantau)"
        lines = [head, f"Waktu aktif: {when}"]
        if not st.get("detector", True):
            lines.append(f"{BAD} Deteksi orang tidak tersedia di server ini: alarm tidak bisa berjalan.")
        return "\n".join(lines)

    async def cmd_alarm(self, chat_id: str, arg: str = "") -> str:
        """/alarm shows the person alarm; on/off/24jam/jadwal switch it. Only enabled and mode can change here."""
        if self.src.alarm_status is None or self.src.alarm_set is None:
            return "Alarm orang tidak tersedia di server ini."
        word = arg.strip().lower()
        change = ALARM_ARGS.get(word)
        if word and change is None:
            return f"Pilihan '{arg[:20]}' tidak dikenal.\n\n" + ALARM_HELP
        if change is None:
            st = await asyncio.to_thread(self.src.alarm_status)
            return self._alarm_text(st) + "\n\n" + ALARM_HELP
        before = (await asyncio.to_thread(self.src.alarm_status))["settings"]
        try:
            new = await asyncio.to_thread(self.src.alarm_set, change)
        except ValueError as exc:                     # AlarmError, e.g. a schedule without days
            await asyncio.to_thread(self._audit, "alarm.settings", chat_id, "person_alarm",
                                    {"via": "telegram", "change": change, "error": str(exc)}, False)
            return f"{BAD} Alarm tidak bisa diubah: {exc}"
        await asyncio.to_thread(self._audit, "alarm.settings", chat_id, "person_alarm",
                                {"via": "telegram", "change": change,
                                 "before": {k: before[k] for k in change}})
        log.info("telegram bot: person alarm %s by chat %s", change, chat_id)
        st = await asyncio.to_thread(self.src.alarm_status)
        verb = "dimatikan" if new["enabled"] is False else "dinyalakan"
        return f"✅ Alarm orang {verb}.\n\n" + self._alarm_text(st)

    async def _unknown_online(self) -> list[dict[str, Any]]:
        """Online devices not marked known; the NEXUS server's own interfaces are never 'unknown'."""
        r = await asyncio.to_thread(self.src.devices, known=False, status="online", per_page=500, sort="last_seen",
                                    order="desc")
        return [d for d in r.get("items", []) if not d.get("is_self")]

    async def cmd_perangkat(self, arg: str = "") -> str:
        dev = await asyncio.to_thread(self.src.device_summary)
        unk = await self._unknown_online()
        bs = dev.get("by_status") or {}
        cats = sorted((dev.get("by_category") or {}).items(), key=lambda x: -x[1])
        lines = [f"🖧 Perangkat jaringan: {dev.get('total', 0)} dipantau",
                 f"{OK} {bs.get('online', 0)} online · {BAD} {bs.get('offline', 0)} offline · "
                 f"{dev.get('new_24h', 0)} baru 24 jam", "",
                 "Kategori: " + ", ".join(f"{k} {v}" for k, v in cats[:8]), ""]
        if unk:
            lines.append(f"{WARN} Belum dikenal & online ({len(unk)}):")
            for d in unk[:15]:
                name = d.get("custom_name") or d.get("hostname") or d.get("vendor") or "tanpa nama"
                lines.append(f"   • {d.get('ip')} · {name} · {d.get('mac') or '-'}")
            lines.append("Dikenal otomatis setelah online 3 hari tanpa putus.")
        else:
            lines.append(f"{OK} Tidak ada perangkat belum dikenal yang online.")
        return "\n".join(lines)[:4000]

    async def cmd_baru(self, arg: str = "") -> str:
        r = await asyncio.to_thread(self.src.devices, new_since=self.clock() - 86400, per_page=20,
                                    sort="first_seen", order="desc")
        if not r.get("total"):
            return f"{OK} Tidak ada perangkat baru dalam 24 jam terakhir."
        now = self.clock()
        lines = [f"🆕 Perangkat baru 24 jam terakhir ({r['total']}):"]
        for d in r.get("items", []):
            name = d.get("custom_name") or d.get("hostname") or d.get("vendor") or "tanpa nama"
            lines.append(f"{CAM_ICON.get(d.get('status'), GREY)} {d.get('ip')} · {name} · {d.get('mac') or '-'} · "
                         f"muncul {_ago(d.get('first_seen'), now)}")
        return "\n".join(lines)[:4000]

    async def cmd_internet(self, arg: str = "") -> str:
        ping = await asyncio.to_thread(self.src.ping)
        labels = await asyncio.to_thread(self.src.ping_labels)
        remote = await asyncio.to_thread(self.src.remote)
        lines = ["🌐 Koneksi"]
        if not ping:
            lines.append(f"{GREY} Belum ada data ping.")
        for ip, p in ping.items():
            icon = OK if p.get("state") == "online" else BAD if p.get("state") == "offline" else WARN
            lines.append(f"{icon} {labels.get(ip) or 'target'} {ip}: {p.get('state')} · rata-rata "
                         f"{p.get('avg_rtt_ms') if p.get('avg_rtt_ms') is not None else '?'} ms · loss "
                         f"{p.get('loss_percent') if p.get('loss_percent') is not None else '?'}%")
        inet = (remote or {}).get("internet")
        if inet:
            lines.append(_internet_line(inet) + f" (dicek {_ago(inet.get('ts'), self.clock())})")
        else:
            lines.append(f"{GREY} Internet: belum dicek")
        last = await asyncio.to_thread(self.repo.get, SPEEDTEST_KEY)
        if isinstance(last, dict) and last.get("download_mbps") is not None:
            lines.append(f"🚀 Speedtest terakhir: ⬇️ {last['download_mbps']} Mbps · ⬆️ {last.get('upload_mbps')} Mbps · "
                         f"ping {last.get('ping_ms')} ms ({_ago(last.get('ts'), self.clock())})")
        lines.append("Ketik /internet speedtest untuk mengukur kecepatan sekarang.")
        return "\n".join(lines)

    async def cmd_wifi(self, arg: str = "") -> str:
        """The server's own Wi-Fi link (iw / NetworkManager) and its last 24 hours; 'sekitar' lists nearby networks."""
        if self.src.wifi_status is None:
            return "Wi-Fi monitor tidak tersedia di server ini."
        word = arg.strip().lower()
        if word in ("sekitar", "scan", "jaringan", "nearby", "daftar"):
            return await self._wifi_nearby()
        if word:
            return "Pilihan tidak dikenal. Pakai /wifi atau /wifi sekitar."
        st = await asyncio.to_thread(self.src.wifi_status)
        if st.get("status") != "AVAILABLE":
            return f"{GREY} Wi-Fi: tidak ada adaptor Wi-Fi di server ini ({st.get('reason') or '-'})."
        now = self.clock()
        lines = ["📶 Wi-Fi server NEXUS"]
        for w in st.get("interfaces") or []:
            iface = w.get("interface")
            status = w.get("status")
            if status == "connected":
                sig, q = w.get("signal_dbm"), w.get("link_quality")
                icon = BAD if sig is not None and sig < -80 else WARN if sig is not None and sig < -70 else OK
                lines += ["", f"{icon} {w.get('ssid') or '(SSID tersembunyi)'} — tersambung ({iface})",
                          f"Sinyal: {sig if sig is not None else '?'} dBm"
                          + (f" · kualitas {q:.0f}%" if isinstance(q, (int, float)) else "")
                          + (" · LEMAH" if icon != OK else ""),
                          f"Kanal {w.get('channel') or '?'} ({w.get('band') or '?'})"
                          + (f" · {w['security']}" if w.get("security") else ""),
                          f"Kecepatan link: ↓ {w.get('rx_bitrate') or '?'} / ↑ {w.get('tx_bitrate') or '?'} Mbit/s"]
                if w.get("bssid"):
                    lines.append(f"Access point: {w['bssid']}")
            elif status == "pending":
                lines += ["", f"{GREY} {iface}: belum ada data (menunggu pengukuran pertama)"]
            else:
                lines += ["", f"{BAD} {iface}: {'TIDAK tersambung' if status == 'disconnected' else status}"
                          + (f" — {w['error']}" if w.get("error") else "")]
            if self.src.wifi_history and iface:
                h = await asyncio.to_thread(self.src.wifi_history, iface, now - 86400, 10 ** 10)   # one bucket
                if h and h[0].get("samples"):
                    r = h[0]
                    lines.append(f"24 jam: tersambung {r.get('connected_percent') or 0:.1f}% · sinyal rata-rata "
                                 f"{r.get('signal_dbm') if r.get('signal_dbm') is not None else '?'} dBm"
                                 + (f" (terlemah {r['signal_min']})" if r.get("signal_min") is not None else ""))
        lines += ["", "Ketik /wifi sekitar untuk melihat jaringan Wi-Fi di sekitar server."]
        return "\n".join(lines)

    async def _wifi_nearby(self) -> str:
        if self.src.wifi_nearby is None:
            return "Daftar jaringan sekitar tidak tersedia."
        r = await self.src.wifi_nearby()
        if r.get("status") != "AVAILABLE":
            return f"{GREY} Jaringan sekitar tidak bisa dibaca: {r.get('reason') or r.get('status')}"
        nets = r.get("networks") or []
        if not nets:
            return "📡 Tidak ada jaringan Wi-Fi terdeteksi."
        lines = [f"📡 Jaringan Wi-Fi di sekitar server ({len(nets)})"]
        for n in nets[:15]:
            sigp = n.get("signal_percent")
            icon = OK if (sigp or 0) >= 60 else WARN if (sigp or 0) >= 35 else BAD
            lines.append(f"{'⭐ ' if n.get('in_use') else ''}{icon} {n.get('ssid') or '(tersembunyi)'} · "
                         f"{sigp if sigp is not None else '?'}% · kanal {n.get('channel') or '?'} ({n.get('band') or '?'})"
                         f" · {n.get('security') or 'open'}")
        if len(nets) > 15:
            lines.append(f"… dan {len(nets) - 15} lainnya")
        lines.append("⭐ = yang dipakai server. Jaringan 'open' tanpa sandi.")
        return "\n".join(lines)

    async def cmd_server(self, arg: str = "") -> str:
        h = await asyncio.to_thread(self.src.health) or {}
        mem, disk, load = h.get("memory") or {}, h.get("disk") or {}, h.get("load") or {}
        gb = 1024 ** 3
        return "\n".join([
            f"🖥 Server {h.get('hostname') or '?'}",
            f"{_level(h.get('cpu_percent'), 80, 95)} CPU {_pct(h.get('cpu_percent'))} ({h.get('cpu_count') or '?'} core) · "
            f"load {load.get('1m', '?')} / {load.get('5m', '?')} / {load.get('15m', '?')}",
            f"{_level(mem.get('percent'), 85, 95)} RAM {_pct(mem.get('percent'))} "
            f"({(mem.get('used') or 0) / gb:.1f} / {(mem.get('total') or 0) / gb:.1f} GB)",
            f"{_level(disk.get('percent'), 85, 95)} Disk {_pct(disk.get('percent'))} (sisa {(disk.get('free') or 0) / gb:.1f} GB)",
            f"⏱ Server hidup {_dur(h.get('host_uptime'))} · NEXUS hidup {_dur(h.get('nexus_uptime'))}",
            f"NEXUS memakai {(h.get('nexus_rss') or 0) / 1024 ** 2:.0f} MB RAM"])

    async def cmd_peringatan(self, arg: str = "") -> str:
        alerts = await asyncio.to_thread(self.src.alerts)
        if not alerts:
            return f"{OK} Tidak ada peringatan yang belum dibaca."
        now = self.clock()
        lines = [f"🔔 Peringatan belum dibaca (terbaru {min(len(alerts), 10)}):"]
        for a in alerts[:10]:
            lines.append(f"{SEV_ICON.get(a.get('severity'), GREY)} {a.get('title')} — {str(a.get('message') or '')[:160]} "
                         f"({_ago(a.get('last_ts') or a.get('ts'), now)})")
        lines.append("\nTandai dibaca di dashboard NEXUS → Notifikasi.")
        return "\n".join(lines)[:4000]

    async def cmd_remote(self, arg: str = "") -> str:
        r = await asyncio.to_thread(self.src.remote) or {}
        if not r.get("method"):
            return f"{GREY} Akses jarak jauh: {r.get('reason') or 'tidak ada metode tersambung'}."
        st = str(r.get("status") or "?").upper()
        lines = [f"{OK if st == 'CONNECTED' else WARN} Akses jarak jauh: {r.get('title') or r['method']} {st}"]
        if r.get("latency_ms") is not None:
            lines.append(f"Latensi: {r['latency_ms']} ms")
        for u in (r.get("urls") or [])[:3]:
            lines.append(f"🔗 {u.get('url') if isinstance(u, dict) else u}")
        tail = r.get("internet")
        if tail:
            lines.append(_internet_line(tail))
        return "\n".join(lines)
