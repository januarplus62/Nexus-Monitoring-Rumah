"""NEXUS application entry point.

Run (development):  .venv/bin/python app.py
Run (uvicorn):      .venv/bin/uvicorn app:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets as secrets_mod
import sqlite3
import sys

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from api import (auth_api, cameras_api, firewall_api, monitoring_api, news_api, notifications_api, remote_api,
                 remote_setup_api, server_security_api, weather_api,
                 alarm_api, reports_api, routes, update_api, uptime_api)
from api.websocket import WebSocketHub, build_router
from cameras.camera_manager import CameraManager
from cameras.person_alarm import PersonAlarm
from reports.report_schedule import ReportScheduler
from notifications.telegram_bot import Sources as BotSources, TelegramBot
from cameras.person_detector import PersonDetector
from firewall.firewall_manager import DEFAULT_SOCKET as DEFAULT_FW_SOCKET, FirewallManager, HelperClient
from cameras.snapshot_source import SnapshotSource
from cameras.stream_manager import StreamManager
from cameras.thumbnail_service import ThumbnailService
from config import ConfigError, Settings, load_settings
from core.engine import NexusEngine
from core.recovery import RecoveryManager
from core.logging_setup import setup_logging
from monitoring.device_cleanup import DeviceJanitor
from monitoring.uptime import UptimeRollup
from monitoring.speedtest import run_speedtest
from news.aggregator import NewsAggregator
from weather.service import WeatherService
from server_security.monitor import (DEFAULT_SOCKET as DEFAULT_SEC_SOCKET, DEFAULT_STATUS_JSON,
                                     ServerSecurityMonitor)
from monitoring.device_manager import DeviceManager
from monitoring.network_scanner import NetworkScanner
from monitoring.ping_monitor import PingMonitor
from monitoring.traffic_monitor import TrafficMonitor
from monitoring.wifi_monitor import WifiMonitor
from notifications.notification_manager import NotificationManager
from nexus_remote.cloudflare_tunnel import TOKEN_SECRET as CF_TOKEN_SECRET
from nexus_remote.cloudflare_tunnel import CloudflaredSupervisor
from nexus_remote.remote_manager import RemoteManager
from nexus_remote.wireguard_setup import WireGuardSetup
from security.cf_access import AccessError, CloudflarePolicy
import hashlib
import hmac

from security.audit import AuditLog
from security.two_factor import TwoFactorService
from security.authentication import AuthConfig, AuthService
from security.middleware import SecurityMiddleware
from security.proxy import ProxyActivity, TrustedProxyMiddleware
from security.encryption import Cipher
from security.secrets import SecretStore, load_or_create_master_key

log = logging.getLogger("nexus.app")


def _section(settings: Settings, name: str, defaults: dict, limits: tuple) -> dict:
    raw = settings.extra.get(name) or {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{name} section must be a mapping")
    unknown = set(raw) - set(defaults)
    if unknown:
        raise ConfigError(f"unknown {name} option(s): {', '.join(sorted(unknown))}")
    opts = {**defaults, **raw}
    for key, lo, hi in limits:
        try:
            opts[key] = int(opts[key])
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{name}.{key} must be an integer") from exc
        if not lo <= opts[key] <= hi:
            raise ConfigError(f"{name}.{key} must be between {lo} and {hi}")
    return opts


def network_options(settings: Settings) -> dict:
    opts = _section(settings, "network",
                    {"scan_interval": 60, "offline_after": 2, "ping_interval": 10, "ping_targets": [],
                     "known_after_days": 3},
                    (("scan_interval", 15, 3600), ("offline_after", 1, 20), ("ping_interval", 2, 600),
                     ("known_after_days", 0, 365)))
    if not isinstance(opts["ping_targets"], list):
        raise ConfigError("network.ping_targets must be a list of IP addresses")
    return opts


def wifi_options(settings: Settings) -> dict:
    return _section(settings, "wifi", {"interval": 30}, (("interval", 5, 3600),))


def traffic_options(settings: Settings) -> dict:
    opts = _section(settings, "traffic", {"sample_interval": 5, "persist_interval": 60},
                    (("sample_interval", 1, 60), ("persist_interval", 10, 3600)))
    if opts["persist_interval"] < opts["sample_interval"]:
        raise ConfigError("traffic.persist_interval must be >= traffic.sample_interval")
    return opts


def camera_options(settings: Settings) -> dict:
    return _section(settings, "cameras",
                    {"check_interval": 60, "offline_after": 2, "max_streams": 4, "max_viewers": 5,
                     "max_session_seconds": 1800, "live_fps": 5, "live_width": 640,
                     "person_detection": 1, "detect_threads": 1, "detect_per_second": 3},
                    (("check_interval", 15, 3600), ("offline_after", 1, 20), ("max_streams", 1, 32),
                     ("max_viewers", 1, 50), ("max_session_seconds", 60, 86400), ("live_fps", 1, 25),
                     ("live_width", 160, 1920), ("person_detection", 0, 1), ("detect_threads", 1, 4),
                     ("detect_per_second", 1, 20)))


def firewall_options(settings: Settings) -> dict:
    opts = _section(settings, "firewall", {"socket": DEFAULT_FW_SOCKET, "confirm_timeout": 60},
                    (("confirm_timeout", 15, 300),))
    if not isinstance(opts["socket"], str) or not opts["socket"].startswith("/"):
        raise ConfigError("firewall.socket must be an absolute path")
    return opts


def security_options(settings: Settings) -> dict:
    opts = _section(settings, "security",
                    {"session_idle_minutes": 30, "session_absolute_hours": 12, "max_failed_attempts": 5,
                     "lockout_minutes": 15, "api_rate_limit_per_minute": 600, "secure_cookies": "auto",
                     "argon2_time_cost": 2, "argon2_memory_mib": 46},
                    (("session_idle_minutes", 5, 1440), ("session_absolute_hours", 1, 720),
                     ("max_failed_attempts", 3, 20), ("lockout_minutes", 1, 1440),
                     ("api_rate_limit_per_minute", 60, 100000), ("argon2_time_cost", 1, 10),
                     ("argon2_memory_mib", 8, 1024)))
    if opts["secure_cookies"] not in ("auto", True):
        raise ConfigError("security.secure_cookies must be 'auto' or true")
    return opts


def news_options(settings: Settings) -> dict:
    """news: interval_minutes 5-60 (RSS check per source), retention_days 1-30, breaking_minutes 15-360, enabled 0/1."""
    return _section(settings, "news", {"enabled": 1, "interval_minutes": 10, "retention_days": 7, "breaking_minutes": 60},
                    (("enabled", 0, 1), ("interval_minutes", 5, 60), ("retention_days", 1, 30),
                     ("breaking_minutes", 15, 360)))


def weather_options(settings: Settings) -> dict:
    """weather: Open-Meteo refresh 10-15 min, BMKG forecast 30-720 min, BMKG warnings 5-60 min, enabled 0/1."""
    return _section(settings, "weather", {"enabled": 1, "interval_minutes": 10, "bmkg_minutes": 60, "alerts_minutes": 10},
                    (("enabled", 0, 1), ("interval_minutes", 10, 15), ("bmkg_minutes", 30, 720), ("alerts_minutes", 5, 60)))


def server_security_options(settings: Settings) -> dict:
    """server_security: enabled 0/1, socket of the read-only nexus-sec helper, /opt/nexus-security status.json."""
    opts = _section(settings, "server_security",
                    {"enabled": 1, "socket": DEFAULT_SEC_SOCKET, "status_json": DEFAULT_STATUS_JSON},
                    (("enabled", 0, 1),))
    for key in ("socket", "status_json"):
        if not isinstance(opts[key], str) or not opts[key].startswith("/"):
            raise ConfigError(f"server_security.{key} must be an absolute path")
    return opts


def remote_options(settings: Settings) -> dict:
    opts = _section(settings, "remote", {"check_interval": 120, "adapter_timeout": 60},
                    (("check_interval", 0, 3600), ("adapter_timeout", 10, 300)))
    if 0 < opts["check_interval"] < 30:
        raise ConfigError("remote.check_interval must be 0 (manual checks only) or between 30 and 3600")
    return opts


def proxy_options(settings: Settings) -> dict:
    """Trusted proxy listeners.

    proxy.unix_socket: 'auto' (data/run/nexus.sock), an absolute path, or 'off'.
    proxy.tcp_listen:  'off' or '<loopback-ip>:<port>' on a dedicated loopback address (not 127.0.0.1,
                       which a userspace tailscaled forwards tailnet traffic to).
    """
    import ipaddress
    raw = settings.extra.get("proxy") or {}
    if not isinstance(raw, dict) or set(raw) - {"unix_socket", "tcp_listen", "cloudflare_listen", "vpn_listen"}:
        raise ConfigError("proxy section supports only: unix_socket, tcp_listen, cloudflare_listen, vpn_listen")
    out: dict = {"unix_socket": None, "tcp": None, "cloudflare": None, "vpn": []}
    value = str(raw.get("unix_socket", "auto")).strip()
    if value not in ("off", "", "false", "False"):
        path = settings.data_dir / "run" / "nexus.sock" if value == "auto" else Path(value)
        if not path.is_absolute():
            raise ConfigError("proxy.unix_socket must be an absolute path, 'auto' or 'off'")
        if len(str(path)) > 100:
            raise ConfigError("proxy.unix_socket path is too long for a unix socket (max 100 characters)")
        out["unix_socket"] = path
    tcp = str(raw.get("tcp_listen", "off")).strip()
    if tcp not in ("off", "", "false", "False"):
        host, _, port = tcp.rpartition(":")
        try:
            ip = ipaddress.ip_address(host)
            port_n = int(port)
        except ValueError as exc:
            raise ConfigError("proxy.tcp_listen must be '<loopback-ip>:<port>'") from exc
        if ip.version != 4 or not ip.is_loopback or str(ip) == "127.0.0.1":
            raise ConfigError("proxy.tcp_listen must use a dedicated IPv4 loopback address other than 127.0.0.1 "
                              "(e.g. 127.77.0.1)")
        if not 1 <= port_n <= 65535:
            raise ConfigError("proxy.tcp_listen port must be 1-65535")
        out["tcp"] = (str(ip), port_n)
    cf = str(raw.get("cloudflare_listen", "off")).strip()
    if cf not in ("off", "", "false", "False"):
        out["cloudflare"] = _loopback_addr(cf, "proxy.cloudflare_listen")
        if out["cloudflare"] == out["tcp"]:
            raise ConfigError("proxy.cloudflare_listen must differ from proxy.tcp_listen")
    vpn = raw.get("vpn_listen") or []
    if not isinstance(vpn, list) or len(vpn) > 4:
        raise ConfigError("proxy.vpn_listen must be a list of up to 4 '<vpn-ip>:<port>' entries")
    for item in vpn:
        host, _, port = str(item).rpartition(":")
        try:
            ip = ipaddress.ip_address(host)
            port_n = int(port)
        except ValueError as exc:
            raise ConfigError(f"proxy.vpn_listen entry {item!r} must be '<vpn-ip>:<port>'") from exc
        shared = ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified or not (ip.is_private or shared) \
                or not 1 <= port_n <= 65535:
            raise ConfigError(f"proxy.vpn_listen entry {item!r}: use the private IPv4 address of a VPN interface")
        out["vpn"].append((str(ip), port_n))
    return out


def _loopback_addr(value: str, name: str) -> tuple[str, int]:
    import ipaddress
    host, _, port = value.rpartition(":")
    try:
        ip = ipaddress.ip_address(host)
        port_n = int(port)
    except ValueError as exc:
        raise ConfigError(f"{name} must be '<loopback-ip>:<port>'") from exc
    if ip.version != 4 or not ip.is_loopback or str(ip) == "127.0.0.1" or not 1 <= port_n <= 65535:
        raise ConfigError(f"{name} must use a dedicated IPv4 loopback address other than 127.0.0.1 (e.g. 127.77.0.2)")
    return (str(ip), port_n)


def _self_health_url(host: str, port: int) -> str:
    """URL of NEXUS's own liveness endpoint on its main listener (API Health Check)."""
    if host in ("0.0.0.0", "", "*"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    if ":" in host:
        host = f"[{host}]"
    return f"http://{host}:{port}/api/health"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    setup_logging(settings.log_dir, settings.log_level, settings.log_max_bytes, settings.log_backups)
    engine = NexusEngine(settings)
    hub = WebSocketHub()
    engine.events.subscribe("*", hub.on_event)

    net = network_options(settings)
    device_manager = DeviceManager(engine.db)
    scanner = NetworkScanner(device_manager, interval=net["scan_interval"], offline_after=net["offline_after"],
                             known_after_days=net["known_after_days"])
    ping_monitor = PingMonitor(targets=net["ping_targets"], interval=net["ping_interval"])
    wifi = WifiMonitor(engine.db, interval=wifi_options(settings)["interval"])
    tr = traffic_options(settings)
    traffic = TrafficMonitor(engine.db, sample_interval=tr["sample_interval"], persist_interval=tr["persist_interval"])
    engine.register_module(ping_monitor)
    engine.register_module(scanner)
    engine.register_module(wifi)
    engine.register_module(traffic)

    settings.ensure_dirs()
    master_key = load_or_create_master_key(settings.data_dir)
    cipher = Cipher(master_key)
    sec = security_options(settings)
    auth = AuthService(engine.db, AuthConfig(
        argon2_time_cost=sec["argon2_time_cost"], argon2_memory_kib=sec["argon2_memory_mib"] * 1024,
        session_idle_seconds=sec["session_idle_minutes"] * 60, session_absolute_seconds=sec["session_absolute_hours"] * 3600,
        max_failed_attempts=sec["max_failed_attempts"], lockout_seconds=sec["lockout_minutes"] * 60),
        csrf_key=hmac.new(master_key, b"nexus-csrf-v1", hashlib.sha256).digest())
    two_factor = TwoFactorService(engine.db, cipher)
    auth.second_factor = two_factor.enabled

    async def purge_sessions() -> None:
        import asyncio
        await asyncio.to_thread(auth.purge_sessions)
        auth.ip_limiter.cleanup()
        auth.user_limiter.cleanup()
    cam = camera_options(settings)
    camera_manager = CameraManager(engine.db, cipher, interval=cam["check_interval"], offline_after=cam["offline_after"])
    stream_manager = StreamManager(max_streams=cam["max_streams"], max_viewers=cam["max_viewers"],
                                   max_session_seconds=cam["max_session_seconds"], fps=cam["live_fps"],
                                   width=cam["live_width"])
    snapshot_source = SnapshotSource(camera_manager, rtsp_width=cam["live_width"])

    async def _thumb(cid: int):
        return await snapshot_source.grab(await asyncio.to_thread(camera_manager.get, cid), "sub")
    detector = PersonDetector(threads=cam["detect_threads"]) if cam["person_detection"] else None
    thumbnails = ThumbnailService(_thumb, interval=2.0, analyze=detector.analyze if detector else None,
                                  detect_per_second=cam["detect_per_second"])
    engine.register_module(camera_manager)
    engine.register_module(stream_manager)
    engine.register_module(thumbnails)
    fw = firewall_options(settings)
    firewall = FirewallManager(engine.db, HelperClient(fw["socket"]), confirm_timeout=fw["confirm_timeout"])
    ro = remote_options(settings)
    proxy = proxy_options(settings)
    proxy_activity = ProxyActivity()
    cf_activity = ProxyActivity()
    secrets = SecretStore(engine.db, cipher)

    def cloudflare_config() -> dict:
        try:
            row = engine.db.query_one("SELECT config_json FROM remote_connections WHERE method = 'cloudflare'")
        except sqlite3.OperationalError:          # before the first migration: nothing configured yet
            return {}
        return json.loads(row["config_json"] or "{}") if row else {}

    cf_supervisor = CloudflaredSupervisor(
        token_provider=lambda: secrets.get(CF_TOKEN_SECRET),
        enabled_provider=lambda: cloudflare_config().get("managed") is True and proxy["cloudflare"] is not None,
        origin=f"http://{proxy['cloudflare'][0]}:{proxy['cloudflare'][1]}" if proxy["cloudflare"] else None)
    remote_manager = RemoteManager(engine.db, settings.host, settings.port, interval=ro["check_interval"],
                                   adapter_timeout=ro["adapter_timeout"],
                                   context={"proxy_socket": proxy["unix_socket"], "proxy_tcp": proxy["tcp"],
                                            "proxy_activity": proxy_activity, "secrets": secrets,
                                            "cloudflare_listen": proxy["cloudflare"], "cloudflare_activity": cf_activity,
                                            "cloudflared": cf_supervisor, "vpn_listen": proxy["vpn"],
                                            # NEXUS's own tailscaled only (never the host's system daemon)
                                            "tailscale_socket": str(settings.data_dir / "tailscale-user" / "tailscaled.sock")})
    engine.register_module(remote_manager)
    engine.register_module(cf_supervisor)
    notifications = NotificationManager(engine.db, secrets)
    engine.register_module(notifications)

    async def _alarm_grab(cam: dict) -> bytes:
        return (await snapshot_source.grab(cam, "sub"))[0]
    person_alarm = PersonAlarm(engine.app_settings, cameras=camera_manager.list, grab=_alarm_grab,
                               analyze=detector.analyze if detector else None, notify=notifications.notify,
                               photo_dir=settings.data_dir / "alarms", cached=thumbnails.cached)
    notifications.photo_resolver = person_alarm.photo_path
    engine.register_module(person_alarm)
    report_schedule = ReportScheduler(engine.db, engine.app_settings,
                                      channel=lambda: notifications.channel("telegram"),
                                      audit=AuditLog(engine.db).record)
    engine.register_module(report_schedule)

    async def _bot_photo(cam: dict) -> bytes:
        jpeg = thumbnails.cached(cam["id"], 10)            # the wall's fresh picture: no extra camera request
        if jpeg:
            return jpeg
        return (await snapshot_source.grab(await asyncio.to_thread(camera_manager.get, cam["id"]), "sub"))[0]
    telegram_bot = TelegramBot(engine.app_settings, notifications, BotSources(
        health=lambda: engine.latest_health or engine.health.snapshot(),
        ping=ping_monitor.status, ping_labels=ping_monitor.targets,
        cameras=camera_manager.list, device_summary=device_manager.summary, devices=device_manager.list_devices,
        remote=remote_manager.active,
        alerts=lambda: notifications.list(can_security=True, unread=True, limit=20)["items"],
        photo=_bot_photo, album=person_alarm.album,
        alarm_status=person_alarm.status, alarm_set=person_alarm.update_settings,
        report=report_schedule.send_daily_to, restart=lambda: request_restart(app),
        speedtest=run_speedtest, wifi_status=wifi.status, wifi_history=wifi.history,
        wifi_nearby=wifi.nearby_networks), audit=AuditLog(engine.db).record)
    engine.register_module(telegram_bot)
    no = news_options(settings)
    news = NewsAggregator(engine.db, interval=no["interval_minutes"] * 60, retention_days=no["retention_days"],
                          breaking_minutes=no["breaking_minutes"], enabled=bool(no["enabled"]))
    engine.register_module(news)
    wo = weather_options(settings)
    weather = WeatherService(engine.db, engine.app_settings, settings.data_dir, interval=wo["interval_minutes"] * 60,
                             bmkg_interval=wo["bmkg_minutes"] * 60, alerts_interval=wo["alerts_minutes"] * 60,
                             enabled=bool(wo["enabled"]), notify=notifications.notify)
    engine.register_module(weather)
    so = server_security_options(settings)
    server_security = ServerSecurityMonitor(
        engine.db, HelperClient(so["socket"], timeout=45.0, label="security helper (nexus-sec.service)",
                                limit=8 * 1024 * 1024),
        status_path=so["status_json"], notify=notifications.notify, enabled=bool(so["enabled"]))
    engine.register_module(server_security)
    device_janitor = DeviceJanitor(engine.db, engine.app_settings, device_manager, audit=AuditLog(engine.db).record)
    engine.register_module(device_janitor)
    # a camera check result proves its state for at most this long (3 missed checks + slack)
    uptime_max_gap = max(300.0, cam["check_interval"] * 3 + 60.0)
    engine.register_module(UptimeRollup(engine.db, max_gap=uptime_max_gap))
    instance_id = secrets_mod.token_hex(8)
    recovery = RecoveryManager(engine.db, api_url=_self_health_url(settings.host, settings.port),
                               instance_id=instance_id)
    engine.register_module(recovery)            # last: watches every module registered before it

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await engine.start()
        app.state.reload_cloudflare_policy()       # migrations have run now
        if not engine.scheduler.has_job("auth_cleanup"):
            engine.scheduler.add_job("auth_cleanup", purge_sessions, 3600, timeout=60)  # starts immediately
        if auth.user_count() == 0:
            log.warning("no NEXUS users exist: create the first administrator with "
                        "'.venv/bin/python -m security.manage create-admin'")
        log.info("NEXUS started on %s:%s", settings.host, settings.port)
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(title="NEXUS Network Monitoring", version="0.1.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine = engine
    app.state.ws_hub = hub
    app.state.settings = settings
    app.state.device_manager = device_manager
    app.state.device_janitor = device_janitor
    app.state.uptime_max_gap = uptime_max_gap
    # NEXUS counts as running while its traffic samples (one per persist_interval) keep coming
    app.state.uptime_heartbeat_gap = max(300.0, tr["persist_interval"] * 3 + 60.0)
    app.state.scanner = scanner
    app.state.ping_monitor = ping_monitor
    app.state.wifi_monitor = wifi
    app.state.traffic_monitor = traffic
    app.state.camera_manager = camera_manager
    app.state.stream_manager = stream_manager
    app.state.snapshot_source = snapshot_source
    app.state.thumbnails = thumbnails
    app.state.firewall = firewall
    app.state.detector = detector
    app.state.person_alarm = person_alarm
    app.state.report_schedule = report_schedule
    app.state.telegram_bot = telegram_bot
    app.state.news = news
    app.state.weather = weather
    app.state.server_security = server_security
    app.state.remote_manager = remote_manager
    app.state.secrets = secrets
    app.state.wireguard = WireGuardSetup(engine.db, secrets, cipher, settings.data_dir)
    app.state.cloudflared = cf_supervisor
    app.state.notifications = notifications
    app.state.two_factor = two_factor
    app.state.instance_id = instance_id
    app.state.recovery = recovery
    app.state.cloudflare_activity = cf_activity

    def reload_cloudflare_policy() -> None:
        try:
            app.state.cf_policy = CloudflarePolicy.from_config(cloudflare_config())
        except AccessError as exc:          # invalid stored values: fail closed (Access required, none configured)
            log.error("cloudflare access settings invalid: %s", exc)
            app.state.cf_policy = CloudflarePolicy(access_required=True, verifier=None)
    app.state.reload_cloudflare_policy = reload_cloudflare_policy
    reload_cloudflare_policy()
    app.state.auth = auth
    app.add_middleware(SecurityMiddleware, rate_limit=sec["api_rate_limit_per_minute"])
    # outermost: resolves the real client/scheme before rate limiting, auth and audit see the request
    app.add_middleware(TrustedProxyMiddleware, socket_path=proxy["unix_socket"], activity=proxy_activity,
                       tcp=proxy["tcp"], cloudflare=proxy["cloudflare"], cf_policy=lambda: app.state.cf_policy,
                       cf_activity=cf_activity)
    app.state.proxy_socket = proxy["unix_socket"]
    app.state.proxy_tcp = proxy["tcp"]
    app.state.proxy_cloudflare = proxy["cloudflare"]
    app.state.vpn_listen = proxy["vpn"]
    app.state.proxy_activity = proxy_activity
    app.state.audit = AuditLog(engine.db)
    app.include_router(routes.router)
    app.include_router(auth_api.router)
    app.include_router(monitoring_api.router)
    app.include_router(cameras_api.router)
    app.include_router(firewall_api.router)
    app.include_router(notifications_api.router)
    app.include_router(reports_api.router)
    app.include_router(alarm_api.router)
    app.include_router(uptime_api.router)
    app.include_router(news_api.router)
    app.include_router(update_api.router)
    app.include_router(weather_api.router)
    app.include_router(server_security_api.router)
    app.include_router(remote_setup_api.router)     # specific paths before remote_api's /{method}
    app.include_router(remote_api.router)
    app.include_router(build_router(hub))
    _mount_dashboard(app)
    return app


STATIC_DIR = Path(__file__).resolve().parent / "static"


def _mount_dashboard(app: FastAPI) -> None:
    """Serve the web dashboard (static single-page app). The page itself holds no data: every
    piece of information is loaded from the authenticated API after login."""
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    index = STATIC_DIR / "index.html"
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    async def dashboard() -> FileResponse:
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def manifest() -> FileResponse:
        return FileResponse(STATIC_DIR / "manifest.webmanifest", media_type="application/manifest+json")


app = create_app()

VPN_IFACE_PREFIXES = ("wg", "zt", "tailscale", "tun")


def _refuse_non_vpn_address(ip: str) -> None:
    """A VPN listener must never land on a LAN/Wi-Fi address (that would publish NEXUS to the LAN)."""
    import subprocess
    try:
        out = subprocess.run(["ip", "-j", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        links = json.loads(out or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    for ln in links:
        if not isinstance(ln, dict):
            continue
        for a in ln.get("addr_info", []):
            if a.get("local") == ip and not str(ln.get("ifname", "")).startswith(VPN_IFACE_PREFIXES):
                raise SystemExit(f"proxy.vpn_listen: {ip} belongs to {ln.get('ifname')}, not a VPN interface")


def _tcp_socket(host: str, port: int, freebind: bool = False):
    import socket
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if freebind:
        # the VPN interface may come up after NEXUS: bind its address now, traffic flows once it exists
        sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_FREEBIND", 15), 1)
    sock.bind((host, port))
    sock.listen(2048)
    sock.set_inheritable(True)
    return sock


def open_sockets(host: str, port: int, unix_path: Path | None, proxy_tcp: tuple[str, int] | None = None,
                 cloudflare: tuple[str, int] | None = None, vpn: list[tuple[str, int]] | None = None) -> list:
    """Main TCP listener plus the optional trusted-proxy listeners (unix socket 0600 / dedicated loopback TCP),
    the Cloudflare Tunnel origin listener and VPN-address listeners."""
    import os
    import socket

    socks = [_tcp_socket(host, port)]
    if proxy_tcp:
        socks.append(_tcp_socket(*proxy_tcp))
    if cloudflare:
        socks.append(_tcp_socket(*cloudflare))
    for addr in vpn or []:
        _refuse_non_vpn_address(addr[0])
        socks.append(_tcp_socket(*addr, freebind=True))
    if unix_path:
        unix_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(unix_path.parent, 0o700)
        if unix_path.exists() or unix_path.is_symlink():
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(str(unix_path))
                raise SystemExit(f"another process is already serving {unix_path}")
            except (ConnectionRefusedError, FileNotFoundError):
                unix_path.unlink()          # stale socket from a previous run
            finally:
                probe.close()
        old_umask = os.umask(0o177)
        try:
            uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            uds.bind(str(unix_path))
        finally:
            os.umask(old_umask)
        os.chmod(unix_path, 0o600)
        uds.listen(2048)
        uds.set_inheritable(True)
        socks.append(uds)
    return socks


RESTART_EXIT_CODE = 75      # EX_TEMPFAIL: the unit has Restart=on-failure, so systemd starts NEXUS again


def request_restart(app: FastAPI, delay: float = 2.0) -> bool:
    """Graceful self-restart: uvicorn shuts down cleanly, the process exits with RESTART_EXIT_CODE and systemd
    (Restart=on-failure, RestartSec=5) starts it again. No root, sudo or system change is needed. Refused when NEXUS
    is not running under systemd (INVOCATION_ID unset), because then nothing would start it again."""
    server = getattr(app.state, "uvicorn_server", None)
    if server is None or not os.environ.get("INVOCATION_ID"):
        return False
    app.state.restart_requested = True

    def stop() -> None:
        server.should_exit = True
    try:                                        # a short delay lets the caller's reply go out first
        asyncio.get_running_loop().call_later(delay, stop)
    except RuntimeError:                        # called from a worker thread: no loop here
        server.should_exit = True
    return True


if __name__ == "__main__":
    import uvicorn

    s = app.state.settings
    sockets = open_sockets(s.host, s.port, app.state.proxy_socket, app.state.proxy_tcp,
                           app.state.proxy_cloudflare, app.state.vpn_listen)
    # Open dashboard WebSockets / MJPEG streams would otherwise hold shutdown until systemd SIGKILLs us (TimeoutStopSec=30).
    config = uvicorn.Config(app, host=s.host, port=s.port, log_config=None, proxy_headers=False,
                            timeout_graceful_shutdown=10)
    server = uvicorn.Server(config)
    app.state.uvicorn_server = server
    try:
        server.run(sockets=sockets)
    finally:
        if app.state.proxy_socket and app.state.proxy_socket.exists():
            app.state.proxy_socket.unlink()
    if getattr(app.state, "restart_requested", False):
        logging.getLogger("nexus.app").warning("NEXUS stopped for a requested restart (exit %d)", RESTART_EXIT_CODE)
        sys.exit(RESTART_EXIT_CODE)
