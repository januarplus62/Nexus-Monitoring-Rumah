"""Camera inventory and health monitoring.

Status per check:
  online   - RTSP answers OPTIONS (and, when credentials and a stream path are
             configured, DESCRIBE authenticates successfully)
  degraded - host reachable but RTSP is refused/broken, the stream path is
             wrong, or authentication fails
  offline  - host unreachable (no RTSP, no ICMP, no ONVIF) for `offline_after`
             consecutive checks
Login protection: once a camera rejects the stored password, the routine check
stops sending it (probing without credentials only) and retries the login with
a backoff of 30 min doubling to 6 h, because cameras lock accounts after
repeated wrong logins. New credentials or a manual retry clear the pause.
Passwords are AES-256-GCM encrypted (purpose-bound) and never returned by any
method except `credentials()`, which is used internally to open streams.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

from cameras import onvif_manager, rtsp_manager
from cameras.rtsp_manager import build_url
from database.database import Database
from monitoring.ping_monitor import ping
from security.encryption import Cipher

log = logging.getLogger("nexus.cameras")

PURPOSE = "camera-password"
_PATH_RE = re.compile(r"^[A-Za-z0-9_./?=&%:+-]{0,256}$")
PUBLIC_FIELDS = (
    "id", "device_id", "name", "ip", "channel", "rtsp_port", "http_port", "onvif_port", "main_stream_path", "sub_stream_path",
    "snapshot_path", "snapshot_uri", "username", "location", "enabled", "status", "rtsp_ok", "onvif_ok", "response_ms",
    "last_checked", "last_online", "onvif_xaddr", "manufacturer", "model", "firmware", "serial", "rtsp_server",
    "auth_required", "auth_ok", "video_codec", "resolution_main", "resolution_sub", "ptz", "last_error",
    "onvif_checked_at", "created_at", "updated_at",
)


AUTH_BACKOFF_S = (1800, 3600, 7200, 14400, 21600)  # 30 min doubling, capped at 6 h
TEST_MIN_GAP_S = 20.0           # one manual password test per camera per 20 s
TEST_WINDOW_S, TEST_MAX = 600.0, 5   # ... and at most 5 per 10 minutes (camera lockout counters)


class CameraError(ValueError):
    pass


class CameraNotFound(LookupError):
    pass


class CameraRateLimited(RuntimeError):
    def __init__(self, retry_after: int) -> None:
        super().__init__(f"too many password tests for this camera; try again in {retry_after} s")
        self.retry_after = retry_after


def _validate(data: dict[str, Any], partial: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "name" in data or not partial:
        name = " ".join(str(data.get("name") or "").split())
        if not 1 <= len(name) <= 64:
            raise CameraError("name must be 1-64 characters")
        out["name"] = name
    if "ip" in data or not partial:
        try:
            out["ip"] = str(ipaddress.ip_address(str(data.get("ip", "")).strip()))
        except ValueError as exc:
            raise CameraError("ip must be a valid IP address") from exc
    if "channel" in data:
        ch = data["channel"]
        if ch in (None, ""):
            out["channel"] = None
        else:
            try:
                ch = int(ch)
            except (TypeError, ValueError) as exc:
                raise CameraError("channel must be a number 1-256") from exc
            if not 0 <= ch <= 256:
                raise CameraError("channel must be a number 1-256")
            out["channel"] = ch or None          # 0 clears the channel (camera on its own IP)
    for port in ("rtsp_port", "http_port", "onvif_port"):
        if data.get(port) is not None:
            p = int(data[port])
            if not 1 <= p <= 65535:
                raise CameraError(f"{port} out of range")
            out[port] = p
    for path in ("main_stream_path", "sub_stream_path", "snapshot_path"):
        if path in data:
            v = (data[path] or "").strip()
            if v and (not _PATH_RE.match(v) or "@" in v or "://" in v):
                raise CameraError(f"{path} contains invalid characters (no credentials or URLs allowed)")
            out[path] = v.lstrip("/") or None
    if "username" in data:
        u = (data["username"] or "").strip()
        if len(u) > 64 or any(c in u for c in ":@/\r\n"):
            raise CameraError("username invalid (max 64, no ':' '@' '/')")
        out["username"] = u or None
    if "location" in data:
        loc = (data["location"] or "").strip()
        if len(loc) > 128:
            raise CameraError("location longer than 128 characters")
        out["location"] = loc
    if "enabled" in data and data["enabled"] is not None:
        out["enabled"] = int(bool(data["enabled"]))
    if "device_id" in data:
        out["device_id"] = int(data["device_id"]) if data["device_id"] is not None else None
    if "onvif_xaddr" in data:
        x = (data["onvif_xaddr"] or "").strip()
        if x:
            u = urlparse(x)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise CameraError("onvif_xaddr must be an http(s) URL")
            try:
                ipaddress.ip_address(u.hostname)
            except ValueError as exc:
                raise CameraError("onvif_xaddr host must be an IP address") from exc
        out["onvif_xaddr"] = x or None
    return out


def _public(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: row.get(k) for k in PUBLIC_FIELDS}
    out["has_credentials"] = bool(row.get("username") and row.get("password_enc"))
    out["profiles"] = json.loads(row["profiles_json"]) if row.get("profiles_json") else None
    for k in ("enabled", "rtsp_ok", "onvif_ok", "auth_required", "auth_ok", "ptz"):
        out[k] = None if out[k] is None else bool(out[k])
    return out


class CameraManager:
    name = "camera_manager"

    def __init__(self, db: Database, cipher: Cipher, interval: float = 60.0, offline_after: int = 2,
                 concurrency: int = 8) -> None:
        self.db = db
        self.cipher = cipher
        self.interval = interval
        self.offline_after = offline_after
        self.concurrency = concurrency
        self.engine = None
        self.last_run: dict[str, Any] | None = None
        self._auth_pause: dict[int, tuple[float, int]] = {}   # camera id -> (retry login at, backoff step)
        self._tests: dict[int, list[float]] = {}               # camera id -> recent password test times
        self.clock = time.time

    # ------------------------------------------------------------ login protection
    def auth_pause(self, camera_id: int) -> float | None:
        """Unix time until which automatic logins to this camera are paused, or None."""
        p = self._auth_pause.get(camera_id)
        return p[0] if p and p[0] > self.clock() else None

    def _pause_login(self, camera_id: int) -> float:
        step = self._auth_pause[camera_id][1] + 1 if camera_id in self._auth_pause else 0
        until = self.clock() + AUTH_BACKOFF_S[min(step, len(AUTH_BACKOFF_S) - 1)]
        self._auth_pause[camera_id] = (until, step)
        return until

    def resume_login(self, camera_id: int) -> None:
        self._auth_pause.pop(camera_id, None)

    def _paused_or_restore(self, row: dict[str, Any]) -> float | None:
        """After a restart the in-memory pause is gone: a camera stored with auth_ok = 0 starts paused again."""
        if row["auth_ok"] == 0 and row["id"] not in self._auth_pause and row["username"] and row["password_enc"]:
            self._auth_pause[row["id"]] = (self.clock() + AUTH_BACKOFF_S[0], 0)
        return self.auth_pause(row["id"])

    def ensure_login_allowed(self, camera_id: int) -> None:
        """Automatic stream users (wall, detector, alarm) must not log in while the login is paused."""
        until = self.auth_pause(camera_id)
        if until:
            raise CameraError("camera rejected the stored password; automatic login paused until "
                              + time.strftime("%H:%M", time.localtime(until)))

    def _take_test_slot(self, camera_id: int) -> None:
        now = self.clock()
        recent = [t for t in self._tests.get(camera_id, []) if now - t < TEST_WINDOW_S]
        if recent and now - recent[-1] < TEST_MIN_GAP_S:
            raise CameraRateLimited(int(TEST_MIN_GAP_S - (now - recent[-1])) + 1)
        if len(recent) >= TEST_MAX:
            raise CameraRateLimited(int(TEST_WINDOW_S - (now - recent[0])) + 1)
        recent.append(now)
        self._tests[camera_id] = recent

    async def test_credentials(self, camera_id: int, username: str, password: str | None = None) -> dict[str, Any]:
        """One RTSP login with the given credentials (or the stored password when password is None). Nothing is saved.

        Returns {"ok": True/False/None, "locked", "realm", "status", "error"}; ok None = the camera did not ask for a
        login on this path, so the password could not be verified.
        """
        row = await asyncio.to_thread(self._row, camera_id)
        username = _validate({"username": username}, partial=True)["username"]
        if not username:
            raise CameraError("username is required")
        stored = password is None
        if stored:
            _, password = await asyncio.to_thread(self.credentials, camera_id)
            if password is None:
                raise CameraError("camera has no stored password")
        if len(password) > 128 or not password:
            raise CameraError("password is required (max 128 characters)")
        self._take_test_slot(camera_id)
        path = row["sub_stream_path"] or row["main_stream_path"] or ""
        r = await rtsp_manager.check_rtsp(row["ip"], row["rtsp_port"] or 554, path, username, password)
        ok = r.auth_ok
        if stored and ok and username == row["username"]:
            self.resume_login(camera_id)               # the stored password works again (e.g. lock expired)
        return {"id": camera_id, "name": row["name"], "ip": row["ip"], "ok": ok, "locked": bool(r.auth_locked),
                "realm": r.auth_realm, "scheme": r.auth_scheme, "status": r.describe_status,
                "error": None if ok else (r.error or ("camera did not ask for a login on this stream path"
                                                      if r.reachable else "camera not reachable"))}

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("camera_check"):
            engine.scheduler.add_job("camera_check", self.check_all, self.interval, timeout=self.interval * 2)

    async def stop(self) -> None:
        self.engine = None

    # ------------------------------------------------------------ CRUD
    def _row(self, camera_id: int) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM cameras WHERE id = ?", (camera_id,))
        if not row:
            raise CameraNotFound(f"camera {camera_id} not found")
        return row

    def _view(self, row: dict[str, Any]) -> dict[str, Any]:
        out = _public(row)
        out["login_paused_until"] = self._paused_or_restore(row)
        return out

    def get(self, camera_id: int) -> dict[str, Any]:
        return self._view(self._row(camera_id))

    def list(self, status: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if search:
            where.append("(name LIKE ? OR ip LIKE ? OR location LIKE ? OR model LIKE ?)")
            params += [f"%{search[:64]}%"] * 4
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = self.db.query(f"SELECT * FROM cameras{clause}", params)
        rows.sort(key=lambda r: tuple(int(x) for x in r["ip"].split(".")) if r["ip"].count(".") == 3 else (999,))
        return [self._view(r) for r in rows]

    def create(self, data: dict[str, Any]) -> dict[str, Any]:
        values = _validate(data, partial=False)
        password = data.get("password")
        if password is not None and len(password) > 128:
            raise CameraError("password longer than 128 characters")
        if values.get("device_id") is not None and not self.db.query_one(
                "SELECT 1 FROM devices WHERE id = ?", (values["device_id"],)):
            raise CameraError("device_id does not exist")
        if self.db.query_one("SELECT 1 FROM cameras WHERE ip = ? AND rtsp_port = ? AND channel IS ?",
                             (values["ip"], values.get("rtsp_port", 554), values.get("channel"))):
            raise CameraError("a camera with this IP, RTSP port and channel already exists")
        now = time.time()
        values.update(created_at=now, updated_at=now)
        if password:
            values["password_enc"] = self.cipher.encrypt(password, PURPOSE)
        cols = ", ".join(values)
        cid = self.db.execute(f"INSERT INTO cameras({cols}) VALUES ({', '.join('?' * len(values))})",
                              list(values.values()))
        return self.get(cid)

    def update(self, camera_id: int, data: dict[str, Any]) -> dict[str, Any]:
        self._row(camera_id)
        values = _validate(data, partial=True)
        if data.get("clear_credentials") or data.get("password") is not None or "username" in values:
            self.resume_login(camera_id)
        if data.get("clear_credentials"):
            values.update(username=None, password_enc=None, auth_ok=None)
        elif data.get("password") is not None:
            if len(data["password"]) > 128:
                raise CameraError("password longer than 128 characters")
            values["password_enc"] = self.cipher.encrypt(data["password"], PURPOSE) if data["password"] else None
            values["auth_ok"] = None
        if not values:
            raise CameraError("no changes supplied")
        if "channel" in values and values["channel"] != self._row(camera_id)["channel"]:
            # another channel = another video: stream paths must come from a fresh ONVIF query (or be given)
            values.setdefault("main_stream_path", None)
            values.setdefault("sub_stream_path", None)
            values.update(resolution_main=None, resolution_sub=None, snapshot_uri=None, profiles_json=None)
        values["updated_at"] = time.time()
        sets = ", ".join(f"{k} = ?" for k in values)
        self.db.execute(f"UPDATE cameras SET {sets} WHERE id = ?", [*values.values(), camera_id])
        return self.get(camera_id)

    def credential_targets(self, ids: list[int] | None = None, only_missing: bool = False,
                           only_failed: bool = False) -> list[int]:
        """Camera ids a bulk credential change applies to."""
        rows = self.db.query("SELECT id, username, password_enc, auth_ok FROM cameras ORDER BY id")
        wanted = None if ids is None else {int(i) for i in ids}
        if wanted is not None and (missing := wanted - {r["id"] for r in rows}):
            raise CameraNotFound(f"camera(s) not found: {sorted(missing)}")
        return [r["id"] for r in rows if (wanted is None or r["id"] in wanted)
                and not (only_missing and r["username"] and r["password_enc"])
                and not (only_failed and r["auth_ok"] != 0)]

    def set_credentials(self, username: str, password: str, ids: list[int] | None = None,
                        only_missing: bool = False, only_failed: bool = False) -> list[int]:
        """Store one username/password (encrypted) on many cameras at once; returns the updated camera ids.

        only_missing: skip cameras that already have credentials; only_failed: only cameras whose login was rejected.
        """
        username = _validate({"username": username}, partial=True)["username"]
        if not username:
            raise CameraError("username is required")
        if not password or len(password) > 128:
            raise CameraError("password is required (max 128 characters)")
        with self.db.transaction() as conn:
            rows = conn.execute("SELECT id, username, password_enc, auth_ok FROM cameras ORDER BY id").fetchall()
            wanted = None if ids is None else {int(i) for i in ids}
            if wanted is not None and (missing := wanted - {r["id"] for r in rows}):
                raise CameraNotFound(f"camera(s) not found: {sorted(missing)}")
            targets = [r["id"] for r in rows if (wanted is None or r["id"] in wanted)
                       and not (only_missing and r["username"] and r["password_enc"])
                       and not (only_failed and r["auth_ok"] != 0)]
            now = time.time()
            for cid in targets:
                self.resume_login(cid)
                conn.execute("UPDATE cameras SET username = ?, password_enc = ?, auth_ok = NULL, updated_at = ?"
                             " WHERE id = ?", (username, self.cipher.encrypt(password, PURPOSE), now, cid))
        return targets

    def delete(self, camera_id: int) -> dict[str, Any]:
        cam = self.get(camera_id)
        self.db.execute("DELETE FROM cameras WHERE id = ?", (camera_id,))
        return cam

    def credentials(self, camera_id: int) -> tuple[str | None, str | None]:
        row = self._row(camera_id)
        if not row["username"] or not row["password_enc"]:
            return row["username"], None
        return row["username"], self.cipher.decrypt_str(row["password_enc"], PURPOSE)

    def history(self, camera_id: int, limit: int = 100) -> list[dict[str, Any]]:
        self._row(camera_id)
        return self.db.query("SELECT * FROM camera_history WHERE camera_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
                             (camera_id, max(1, min(int(limit), 1000))))

    def summary(self) -> dict[str, Any]:
        rows = self.db.query("SELECT status, COUNT(*) n FROM cameras WHERE enabled = 1 GROUP BY status")
        by = {r["status"]: r["n"] for r in rows}
        return {"total": sum(by.values()), "by_status": by}

    # ------------------------------------------------------------ discovery / import
    def import_from_devices(self, discovered: dict[str, dict[str, Any]] | None = None,
                            ips: list[str] | None = None) -> list[dict[str, Any]]:
        """Create cameras for CCTV / IP Camera devices that are not registered yet."""
        rows = self.db.query(
            "SELECT d.id, d.ip, d.custom_name, d.hostname FROM devices d JOIN device_categories c ON c.id = d.category_id"
            " WHERE c.name IN ('CCTV', 'IP Camera') AND d.ip IS NOT NULL"
            " AND d.id NOT IN (SELECT device_id FROM cameras WHERE device_id IS NOT NULL)"
            " AND d.ip NOT IN (SELECT ip FROM cameras)")
        created = []
        for r in rows:
            if ips is not None and r["ip"] not in ips:
                continue
            info = (discovered or {}).get(r["ip"], {})
            data = {"name": r["custom_name"] or f"CCTV {r['ip']}", "ip": r["ip"], "device_id": r["id"]}
            if info.get("xaddrs"):
                data["onvif_xaddr"] = info["xaddrs"][0]
            cam = self.create(data)
            if info:
                self._apply_scopes(cam["id"], info)
            created.append(self.get(cam["id"]))
        return created

    def apply_discovery(self, discovered: dict[str, dict[str, Any]]) -> int:
        n = 0
        for cam in self.db.query("SELECT id, ip, onvif_xaddr FROM cameras"):
            info = discovered.get(cam["ip"])
            if not info:
                continue
            if not cam["onvif_xaddr"] and info.get("xaddrs"):
                self.db.execute("UPDATE cameras SET onvif_xaddr = ? WHERE id = ?", (info["xaddrs"][0], cam["id"]))
            self._apply_scopes(cam["id"], info)
            n += 1
        return n

    def _apply_scopes(self, camera_id: int, info: dict[str, Any]) -> None:
        self.db.execute(
            "UPDATE cameras SET model = COALESCE(model, ?), manufacturer = COALESCE(manufacturer, ?), ptz = ?,"
            " updated_at = ? WHERE id = ?",
            (info.get("hardware"), info.get("mfr") if info.get("mfr") not in (None, "ipcamera") else None,
             int(bool(info.get("ptz"))), time.time(), camera_id))

    async def onvif_query(self, camera_id: int) -> dict[str, Any]:
        """Authenticated ONVIF query: fills model/firmware, stream paths, snapshot URI."""
        row = await asyncio.to_thread(self._row, camera_id)
        if not row["onvif_xaddr"]:
            raise CameraError("camera has no ONVIF address (run discovery or set onvif_xaddr)")
        username, password = await asyncio.to_thread(self.credentials, camera_id)
        if not username or password is None:
            raise CameraError("camera credentials are not configured")
        try:
            res = await onvif_manager.query_camera(row["onvif_xaddr"], username, password, channel=row["channel"])
        except onvif_manager.OnvifError as exc:
            if "channel" in str(exc):
                raise CameraError(str(exc)) from None
            raise
        updates: dict[str, Any] = {
            "manufacturer": res["info"].get("manufacturer"), "model": res["info"].get("model"),
            "firmware": res["info"].get("firmwareversion"), "serial": res["info"].get("serialnumber"),
            "profiles_json": json.dumps([{k: v for k, v in p.items() if k != "stream_uri"} for p in res["profiles"]]),
            "onvif_checked_at": time.time(), "onvif_ok": 1,
        }
        for role in ("main", "sub"):
            p = res[role]
            if p and p.get("stream_uri"):
                u = urlparse(p["stream_uri"])
                updates[f"{role}_stream_path"] = (u.path.lstrip("/") + (f"?{u.query}" if u.query else "")) or None
                if role == "main" and u.port:
                    updates["rtsp_port"] = u.port
                updates[f"resolution_{role}"] = f"{p['width']}x{p['height']}" if p.get("width") else None
                if role == "main":
                    updates["video_codec"] = p.get("encoding")
        if res.get("snapshot_uri"):
            updates["snapshot_uri"] = res["snapshot_uri"]
        updates["updated_at"] = time.time()
        sets = ", ".join(f"{k} = ?" for k in updates)
        await asyncio.to_thread(self.db.execute, f"UPDATE cameras SET {sets} WHERE id = ?",
                                [*updates.values(), camera_id])
        return {"camera": await asyncio.to_thread(self.get, camera_id), "profiles": res["profiles"],
                "channels": res["channels"], "clock_offset_s": res["clock_offset_s"]}

    async def detect_stream(self, camera_id: int, budget: float = 30.0) -> dict[str, Any]:
        """For cameras ONVIF cannot describe: try known RTSP URL formats and store the paths that work."""
        row = await asyncio.to_thread(self._row, camera_id)
        username, password = await asyncio.to_thread(self.credentials, camera_id)
        res = await rtsp_manager.detect_stream_paths(row["ip"], row["rtsp_port"] or 554, username, password,
                                                     row["channel"], budget=budget)
        if not res["found"]:
            raise CameraError(res["error"] or "no working RTSP format found")
        updates = {"main_stream_path": res["main_path"], "sub_stream_path": res["sub_path"],
                   "video_codec": res["video_codec"], "updated_at": time.time()}
        sets = ", ".join(f"{k} = ?" for k in updates)
        await asyncio.to_thread(self.db.execute, f"UPDATE cameras SET {sets} WHERE id = ?",
                                [*updates.values(), camera_id])
        return {"camera": await asyncio.to_thread(self.get, camera_id), "detection": res}

    # ------------------------------------------------------------ streaming helpers
    def stream_url(self, camera_id: int, quality: str) -> str:
        row = self._row(camera_id)
        path = row["sub_stream_path"] if quality == "sub" else row["main_stream_path"]
        if quality == "sub" and not path:
            raise CameraError("substream path is not configured (run ONVIF query or set sub_stream_path)")
        if not path:
            raise CameraError("main stream path is not configured")
        username, password = self.credentials(camera_id)
        if row["auth_required"] and (not username or password is None):
            raise CameraError("camera requires credentials, which are not configured")
        return build_url(row["ip"], row["rtsp_port"], path, username, password)

    # ------------------------------------------------------------ health checks
    async def check(self, camera_id: int) -> dict[str, Any]:
        row = await asyncio.to_thread(self._row, camera_id)
        if row["device_id"]:  # follow DHCP changes of the linked device
            dev = await asyncio.to_thread(self.db.query_one, "SELECT ip FROM devices WHERE id = ?", (row["device_id"],))
            if dev and dev["ip"] and dev["ip"] != row["ip"]:
                await asyncio.to_thread(self.db.execute, "UPDATE cameras SET ip = ? WHERE id = ?", (dev["ip"], camera_id))
                row["ip"] = dev["ip"]
        username, password = await asyncio.to_thread(self.credentials, camera_id)
        path = row["sub_stream_path"] or row["main_stream_path"]
        paused_until = self._paused_or_restore(row)
        use_auth = bool(username and password is not None and path) and not paused_until
        rtsp, onvif = await asyncio.gather(
            rtsp_manager.check_rtsp(row["ip"], row["rtsp_port"], path, username if use_auth else None,
                                    password if use_auth else None),
            onvif_manager.check_onvif(row["onvif_xaddr"]) if row["onvif_xaddr"] else asyncio.sleep(0, None))
        result = self._evaluate(row, rtsp, onvif)
        if paused_until and result["status_candidate"] != "unreachable":
            # reachable, but the last login was rejected and is not retried yet: not "online"
            result.update(status_candidate="degraded",
                          error="RTSP login rejected; automatic login paused until "
                                + time.strftime("%H:%M", time.localtime(paused_until)))
        if result["status_candidate"] == "unreachable":
            pr = await ping(row["ip"])
            if pr.alive:
                result.update(status_candidate="degraded", response_ms=pr.rtt_ms)
        return await asyncio.to_thread(self._record, row, rtsp, onvif, result)

    @staticmethod
    def _evaluate(row: dict[str, Any], rtsp: rtsp_manager.RtspCheck, onvif: dict[str, Any] | None) -> dict[str, Any]:
        error = rtsp.error
        if rtsp.options_ok and rtsp.auth_ok is not False and rtsp.describe_status in (200, 401):
            status = "online"
        elif rtsp.reachable or (onvif and onvif["ok"]):
            status = "degraded"
            error = error or ("RTSP OPTIONS failed" if rtsp.reachable else "RTSP unreachable, ONVIF responding")
        else:
            status = "unreachable"
        return {"status_candidate": status, "error": error,
                "response_ms": rtsp.response_ms or (onvif or {}).get("response_ms")}

    def _record(self, row: dict[str, Any], rtsp, onvif, result: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        cand = result["status_candidate"]
        miss = row["miss_count"]
        if cand == "unreachable":
            miss += 1
            # no flapping: keep the previous status until the miss threshold is reached
            status = "offline" if miss >= self.offline_after else row["status"]
            error = result["error"] or "host unreachable (no RTSP, ICMP or ONVIF response)"
        else:
            miss, status, error = 0, cand, result["error"]
        if rtsp.auth_ok is False:                      # pause automatic logins from the first rejection on
            until = self._pause_login(row["id"])
            error = f"{error or rtsp_manager.AUTH_FAILED}; automatic login paused until " \
                    + time.strftime("%H:%M", time.localtime(until))
        elif rtsp.auth_ok:
            self.resume_login(row["id"])
        updates = {
            "status": status, "miss_count": miss, "last_checked": now, "rtsp_ok": int(rtsp.options_ok),
            "onvif_ok": None if onvif is None else int(onvif["ok"]), "response_ms": result["response_ms"],
            "last_error": error, "updated_at": now,
        }
        if rtsp.server:
            updates["rtsp_server"] = rtsp.server
        if rtsp.auth_required is not None:
            updates["auth_required"] = int(rtsp.auth_required)
        if rtsp.auth_ok is not None:
            updates["auth_ok"] = int(rtsp.auth_ok)
        if rtsp.video_codec:
            updates["video_codec"] = rtsp.video_codec
        if status == "online":
            updates["last_online"] = now
        events = []
        with self.db.transaction() as conn:
            sets = ", ".join(f"{k} = :{k}" for k in updates)
            conn.execute(f"UPDATE cameras SET {sets} WHERE id = :id", {**updates, "id": row["id"]})
            conn.execute("INSERT INTO camera_history(camera_id, ts, status, rtsp_ok, onvif_ok, response_ms, error, detail)"
                         " VALUES (?,?,?,?,?,?,?,?)",
                         (row["id"], now, status, updates["rtsp_ok"], updates["onvif_ok"], result["response_ms"], error,
                          json.dumps({"rtsp": {k: v for k, v in rtsp.as_dict().items() if k != "methods"},
                                      "onvif": onvif})))
        if status != row["status"] and status in ("online", "offline", "degraded"):
            events.append((f"camera.{status}", {"id": row["id"], "name": row["name"], "ip": row["ip"],
                                                "previous": row["status"], "error": error}))
        if rtsp.auth_ok is False and row["auth_ok"] != 0:
            events.append(("camera.auth_failed", {"id": row["id"], "name": row["name"], "ip": row["ip"]}))
        return {"id": row["id"], "name": row["name"], "ip": row["ip"], "status": status, "error": error,
                "response_ms": result["response_ms"], "rtsp": rtsp.as_dict(), "onvif": onvif, "events": events}

    async def check_all(self) -> dict[str, Any]:
        ids = [r["id"] for r in await asyncio.to_thread(self.db.query, "SELECT id FROM cameras WHERE enabled = 1")]
        sem = asyncio.Semaphore(self.concurrency)

        async def one(cid: int) -> dict[str, Any]:
            async with sem:
                try:
                    return await self.check(cid)
                except CameraNotFound:
                    return {"id": cid, "status": "deleted", "events": []}
                except Exception as exc:  # one bad camera must not stop the others
                    log.exception("camera check failed", extra={"ctx": {"camera_id": cid}})
                    return {"id": cid, "status": "error", "error": f"{type(exc).__name__}: {exc}", "events": []}

        started = time.time()
        results = await asyncio.gather(*(one(c) for c in ids))
        if self.engine:
            for r in results:
                for topic, payload in r.get("events", []):
                    await self.engine.events.publish(topic, payload)
        counts: dict[str, int] = {}
        for r in results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        self.last_run = {"ts": started, "duration_s": round(time.time() - started, 2), "checked": len(ids),
                         "by_status": counts}
        if self.engine:
            await self.engine.events.publish("camera.check_complete", self.last_run)
        return self.last_run
