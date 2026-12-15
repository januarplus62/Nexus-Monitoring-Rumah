"""Minimal RTSP client for health checks: OPTIONS and DESCRIBE with Digest or
Basic authentication, SDP parsing. No media is pulled here (that is FFmpeg's
job in stream_manager), so a check costs a few hundred bytes.

Credentials are never included in returned errors or logs.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

MAX_RESPONSE = 64 * 1024
USER_AGENT = "NEXUS-Monitor/1.0"
AUTH_FAILED = "RTSP authentication failed (check camera username/password)"
LOCKOUT_STATUS = (403, 423, 503)


class RtspError(RuntimeError):
    pass


@dataclass
class RtspResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: str = ""


@dataclass
class RtspCheck:
    reachable: bool = False
    options_ok: bool = False
    methods: list[str] = field(default_factory=list)
    server: str | None = None
    auth_required: bool | None = None
    auth_scheme: str | None = None
    auth_realm: str | None = None
    auth_ok: bool | None = None
    auth_locked: bool | None = None          # login answered 403/423/503: account possibly locked by the camera
    describe_status: int | None = None
    video_codec: str | None = None
    audio_codec: str | None = None
    response_ms: float | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def build_url(ip: str, port: int, path: str | None, username: str | None = None,
              password: str | None = None) -> str:
    path = (path or "").lstrip("/")
    cred = ""
    if username:
        cred = quote(username, safe="") + (":" + quote(password or "", safe="")) + "@"
    host = f"[{ip}]" if ":" in ip else ip
    return f"rtsp://{cred}{host}:{port}/{path}"


def parse_response(raw: bytes) -> RtspResponse:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("utf-8", errors="replace").split("\r\n")
    m = re.match(r"RTSP/1\.\d (\d{3}) ?(.*)", lines[0])
    if not m:
        raise RtspError(f"not an RTSP response: {lines[0][:60]!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep:
            key = k.strip().lower()
            headers[key] = (headers[key] + ", " + v.strip()) if key in headers else v.strip()
    return RtspResponse(int(m.group(1)), m.group(2), headers, body.decode("utf-8", errors="replace"))


def parse_www_authenticate(value: str) -> tuple[str, dict[str, str]]:
    """Return (scheme, params). Prefers Digest when several challenges are combined."""
    challenges = re.split(r",\s*(?=(?:Digest|Basic)\b)", value)
    chosen = next((c for c in challenges if c.strip().lower().startswith("digest")), challenges[0]).strip()
    scheme, _, rest = chosen.partition(" ")
    params = {k.lower(): v1 if v1 else v2 for k, v1, v2 in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]*))', rest)}
    return scheme.lower(), params


def digest_authorization(method: str, uri: str, username: str, password: str, params: dict[str, str],
                         nc: int = 1, cnonce: str | None = None) -> str:
    realm, nonce = params.get("realm", ""), params.get("nonce", "")
    algo = params.get("algorithm", "MD5").upper()
    h = hashlib.sha256 if algo.startswith("SHA-256") else hashlib.md5

    def H(s: str) -> str:
        return h(s.encode()).hexdigest()

    ha1 = H(f"{username}:{realm}:{password}")
    if algo.endswith("-SESS"):
        cnonce = cnonce or os.urandom(8).hex()
        ha1 = H(f"{ha1}:{nonce}:{cnonce}")
    ha2 = H(f"{method}:{uri}")
    qop = params.get("qop")
    parts = [f'username="{username}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"']
    if qop and "auth" in [q.strip() for q in qop.split(",")]:
        cnonce = cnonce or os.urandom(8).hex()
        ncs = f"{nc:08x}"
        resp = H(f"{ha1}:{nonce}:{ncs}:{cnonce}:auth:{ha2}")
        parts += [f'response="{resp}"', "qop=auth", f"nc={ncs}", f'cnonce="{cnonce}"']
    else:
        resp = H(f"{ha1}:{nonce}:{ha2}")
        parts.append(f'response="{resp}"')
    if params.get("opaque"):
        parts.append(f'opaque="{params["opaque"]}"')
    if "algorithm" in params:
        parts.append(f"algorithm={params['algorithm']}")
    return "Digest " + ", ".join(parts)


def basic_authorization(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


# RTP encoding names seen in camera SDP -> one canonical name (H.265 is announced as H265 or HEVC)
_CODEC_ALIASES = {"HEVC": "H265", "H.265": "H265", "H265": "H265", "AVC": "H264", "H.264": "H264", "H264": "H264",
                  "JPEG": "MJPEG", "MJPEG": "MJPEG", "MP4V-ES": "MPEG4"}


def normalize_codec(name: str | None) -> str | None:
    if not name:
        return None
    n = name.strip().upper()
    return _CODEC_ALIASES.get(n, n)


def parse_sdp(sdp: str) -> dict[str, str | None]:
    video = audio = None
    media = None
    for line in sdp.splitlines():
        if line.startswith("m="):
            media = line[2:].split(" ", 1)[0]
        elif line.startswith("a=rtpmap:") and media in ("video", "audio"):
            enc = line.split(" ", 1)[1].split("/")[0].upper() if " " in line else None
            if media == "video" and not video:
                video = normalize_codec(enc)
            elif media == "audio" and not audio:
                audio = enc
    return {"video_codec": video, "audio_codec": audio}


def sdp_fingerprint(sdp: str) -> str | None:
    """Identity of the encoder behind an SDP: its parameter sets (sprop-vps/sps/pps for H.265,
    sprop-parameter-sets for H.264). Two paths with the same fingerprint deliver the same stream."""
    props = re.findall(r"sprop-[a-z-]+=([^;\s]+)", sdp)
    if not props:
        return None
    return hashlib.sha1("|".join(props).encode(), usedforsecurity=False).hexdigest()[:16]


class RtspClient:
    def __init__(self, ip: str, port: int = 554, timeout: float = 4.0) -> None:
        self.ip, self.port, self.timeout = ip, port, timeout
        self._cseq = 0
        self.challenge: dict[str, str] = {}  # last WWW-Authenticate params (realm etc.), never contains secrets
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    async def __aenter__(self) -> "RtspClient":
        self._reader, self._writer = await asyncio.wait_for(asyncio.open_connection(self.ip, self.port), self.timeout)
        return self

    async def __aexit__(self, *exc) -> None:
        if self._writer:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except OSError:
                pass

    async def request(self, method: str, uri: str, headers: dict[str, str] | None = None) -> RtspResponse:
        assert self._reader and self._writer
        self._cseq += 1
        lines = [f"{method} {uri} RTSP/1.0", f"CSeq: {self._cseq}", f"User-Agent: {USER_AGENT}"]
        lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
        self._writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
        await self._writer.drain()
        head = await asyncio.wait_for(self._reader.readuntil(b"\r\n\r\n"), self.timeout)
        if len(head) > MAX_RESPONSE:
            raise RtspError("response header too large")
        resp = parse_response(head)
        length = int(resp.headers.get("content-length", "0") or 0)
        if length:
            if length > MAX_RESPONSE:
                raise RtspError("response body too large")
            resp.body = (await asyncio.wait_for(self._reader.readexactly(length), self.timeout)).decode(
                "utf-8", errors="replace")
        return resp

    async def describe(self, uri: str, username: str | None, password: str | None) -> tuple[RtspResponse, str | None]:
        """DESCRIBE, answering one auth challenge. Returns (response, scheme used)."""
        hdr = {"Accept": "application/sdp"}
        resp = await self.request("DESCRIBE", uri, hdr)
        if resp.status != 401:
            return resp, None
        scheme, params = parse_www_authenticate(resp.headers.get("www-authenticate", ""))
        self.challenge = params
        if not username:
            return resp, scheme
        if scheme not in ("digest", "basic"):
            return resp, scheme
        for attempt in range(2):
            if scheme == "digest":
                hdr["Authorization"] = digest_authorization("DESCRIBE", uri, username, password or "", params)
            else:
                hdr["Authorization"] = basic_authorization(username, password or "")
            resp = await self.request("DESCRIBE", uri, hdr)
            if resp.status != 401 or scheme != "digest" or attempt:
                break
            # stale=true: the password was right but the nonce expired -> answer the fresh challenge once
            s2, p2 = parse_www_authenticate(resp.headers.get("www-authenticate", ""))
            if s2 != "digest" or p2.get("stale", "").lower() != "true":
                break
            params = self.challenge = p2
        return resp, scheme


async def check_rtsp(ip: str, port: int = 554, path: str | None = None, username: str | None = None,
                     password: str | None = None, timeout: float = 4.0) -> RtspCheck:
    result = RtspCheck()
    uri = build_url(ip, port, path)  # never contains credentials
    start = time.monotonic()
    try:
        async with RtspClient(ip, port, timeout) as c:
            result.reachable = True
            opt = await c.request("OPTIONS", uri)
            result.response_ms = round((time.monotonic() - start) * 1000, 2)
            result.options_ok = opt.status == 200
            result.server = opt.headers.get("server")
            result.methods = [m.strip() for m in opt.headers.get("public", "").split(",") if m.strip()]
            resp, scheme = await c.describe(uri, username, password)
            result.describe_status = resp.status
            result.auth_scheme = scheme
            result.auth_required = scheme is not None
            result.auth_realm = (c.challenge.get("realm") or None) if scheme else None
            if resp.status == 200:
                result.auth_ok = True if scheme else None
                result.__dict__.update(parse_sdp(resp.body))
            elif resp.status == 401:
                result.auth_ok = False if username else None
                if username:
                    result.error = AUTH_FAILED
            elif resp.status in LOCKOUT_STATUS and username and scheme:
                # the camera challenged us, then refused the login outright: typical of an account lockout
                result.auth_ok, result.auth_locked = False, True
                result.error = (f"RTSP login refused ({resp.status} {resp.reason}): the camera account may be locked"
                                " after too many wrong attempts")
            elif resp.status == 404:
                result.error = f"RTSP stream path not found: /{(path or '').lstrip('/')}"
            else:
                result.error = f"DESCRIBE returned {resp.status} {resp.reason}"
    except ConnectionRefusedError:
        result.error = f"RTSP port {port} refused the connection"
    except (asyncio.TimeoutError, TimeoutError):
        result.error = f"RTSP port {port} timed out"
    except (OSError, asyncio.IncompleteReadError, RtspError) as exc:
        result.error = f"RTSP error: {type(exc).__name__}: {exc}"
    return result


# ---------------------------------------------------------------- stream path detection (no ONVIF)
# Common RTSP URL formats. {ch} = channel (1-based; 1 for a plain camera), {ch0} = 0-based, {ch2} = 2 digits.
# No format that puts credentials in the URL path/query (e.g. XMEye "user=...&password=...") is used.
RTSP_FORMATS: list[tuple[str, str, str | None]] = [
    ("Tiandy / Uniarch", "{ch}/1", "{ch}/2"),
    ("Hikvision / HiLook / EZVIZ", "Streaming/Channels/{ch}01", "Streaming/Channels/{ch}02"),
    ("Hikvision (lama)", "h264/ch{ch}/main/av_stream", "h264/ch{ch}/sub/av_stream"),
    ("Dahua / Amcrest / IMOU", "cam/realmonitor?channel={ch}&subtype=0", "cam/realmonitor?channel={ch}&subtype=1"),
    ("Uniview", "unicast/c{ch}/s0/live", "unicast/c{ch}/s1/live"),
    ("Reolink H.265", "h265Preview_{ch2}_main", "h265Preview_{ch2}_sub"),
    ("Reolink H.264", "h264Preview_{ch2}_main", "h264Preview_{ch2}_sub"),
    ("TP-Link Tapo / VIGI", "stream1", "stream2"),
    ("Xiongmai / XMEye", "live/ch{ch0}_0", "live/ch{ch0}_1"),
    ("Milesight", "main", "sub"),
    ("Hanwha / Wisenet", "profile1/media.smp", "profile2/media.smp"),
    ("Vivotek", "live1.sdp", "live2.sdp"),
    ("Foscam", "videoMain", "videoSub"),
    ("Sony", "media/video1", "media/video2"),
    ("Panasonic", "MediaInput/h264/stream_1", "MediaInput/h264/stream_2"),
    ("Bosch", "?inst=1", "?inst=2"),
    ("Axis", "axis-media/media.amp", None),
    ("Generik /11 /12", "11", "12"),
    ("Generik live", "live/main", "live/sub"),
    ("Generik H.265", "h265", None),
    ("Generik H.264", "h264", None),
    ("Generik onvif", "onvif1", "onvif2"),
    ("Generik root", "", None),
]
_PROBE_PATH = "nexus-path-probe-0000"


def format_path(template: str, channel: int | None) -> str:
    ch = channel or 1
    return template.format(ch=ch, ch0=ch - 1, ch2=f"{ch:02d}")


@dataclass
class _Probe:
    status: int | None
    codec: str | None
    fingerprint: str | None


async def _describe(ip: str, port: int, path: str, username: str | None, password: str | None,
                    timeout: float) -> _Probe:
    async with RtspClient(ip, port, timeout) as c:
        resp, _ = await c.describe(build_url(ip, port, path), username, password)
    if resp.status != 200:
        return _Probe(resp.status, None, None)
    sdp = parse_sdp(resp.body)
    return _Probe(200, sdp["video_codec"], sdp_fingerprint(resp.body))


async def detect_stream_paths(ip: str, port: int = 554, username: str | None = None, password: str | None = None,
                              channel: int | None = None, timeout: float = 4.0,
                              budget: float = 30.0) -> dict[str, Any]:
    """Find working main/sub RTSP paths by trying known URL formats with DESCRIBE (no media is pulled).

    Many recorders (the Tiandy units here included) answer 200 for ANY path and silently fall back to their default
    stream. A path is therefore only accepted when its SDP differs from the answer to a path that cannot exist,
    or, on a strict server, when DESCRIBE succeeds at all. Stops at the first rejected login so a wrong password
    is not retried against every format (cameras lock accounts after repeated failures).
    """
    tried = 0

    async def probe(path: str) -> _Probe:
        nonlocal tried
        tried += 1
        return await _describe(ip, port, path, username, password, timeout)

    def result(**kw: Any) -> dict[str, Any]:
        base = {"found": False, "format": None, "main_path": None, "sub_path": None, "video_codec": None,
                "sub_codec": None, "permissive": None, "tried": tried, "error": None}
        base.update(kw, tried=tried)
        return base

    try:
        default = await probe(_PROBE_PATH)
    except ConnectionRefusedError:
        return result(error=f"RTSP port {port} refused the connection")
    except (asyncio.TimeoutError, TimeoutError):
        return result(error=f"RTSP port {port} timed out")
    except (OSError, asyncio.IncompleteReadError, RtspError) as exc:
        return result(error=f"RTSP error: {type(exc).__name__}: {exc}")
    if default.status == 401:
        return result(error="RTSP authentication failed (check camera username/password)" if username
                      else "camera requires credentials, which are not configured")
    permissive = default.status == 200 and default.fingerprint is not None

    def accepted(pr: _Probe) -> bool:
        if pr.status != 200 or not pr.codec:
            return False
        return not permissive or pr.fingerprint != default.fingerprint

    deadline = time.monotonic() + budget
    for name, main_t, sub_t in RTSP_FORMATS:
        if time.monotonic() > deadline:
            return result(permissive=permissive, error=f"stopped after {budget:.0f} s without a working RTSP format")
        main_path = format_path(main_t, channel)
        try:
            main = await probe(main_path)
            sub = await probe(format_path(sub_t, channel)) if sub_t is not None else None
        except (OSError, asyncio.TimeoutError, TimeoutError, asyncio.IncompleteReadError, RtspError):
            continue                                   # this format made the server drop the connection
        if main.status == 401 or (sub and sub.status == 401):
            return result(permissive=permissive, error="RTSP authentication failed (check camera username/password)")
        main_ok = main.status == 200 and main.codec is not None
        sub_ok = (sub is not None and accepted(sub)
                  and (sub.fingerprint is None or sub.fingerprint != main.fingerprint))
        # on a permissive server the main path of channel 1 IS the default stream: accept it when its sub differs
        if not (accepted(main) or (permissive and main_ok and sub_ok)):
            continue
        if permissive and not sub_ok and main.fingerprint == default.fingerprint:
            continue
        return result(found=True, format=name, main_path=main_path,
                      sub_path=format_path(sub_t, channel) if sub_ok else main_path,
                      video_codec=main.codec, sub_codec=sub.codec if sub_ok else main.codec, permissive=permissive)
    return result(permissive=permissive,
                  error=f"no known RTSP format answered on {ip}:{port}"
                        + (" (the server answers every path with its default stream)" if permissive else ""))
