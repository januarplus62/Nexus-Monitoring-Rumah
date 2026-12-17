"""ONVIF support: WS-Discovery, unauthenticated reachability check
(GetSystemDateAndTime), and authenticated device/media queries using
WS-Security UsernameToken (PasswordDigest) with camera clock-offset correction.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import logging
import os
import re
import socket
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, urlparse

import httpx
from core import xml_safe
from core.http import client as http_client

log = logging.getLogger("nexus.onvif")

MAX_SOAP = 1024 * 1024
WS_DISCOVERY = ("239.255.255.250", 3702)
NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "tds": "http://www.onvif.org/ver10/device/wsdl",
    "trt": "http://www.onvif.org/ver10/media/wsdl",
    "tt": "http://www.onvif.org/ver10/schema",
}


class OnvifError(RuntimeError):
    pass


class OnvifAuthError(OnvifError):
    pass


# ------------------------------------------------------------------ discovery

def probe_message(message_id: str | None = None) -> bytes:
    mid = message_id or f"uuid:{uuid.uuid4()}"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        f'<e:Header><w:MessageID>{mid}</w:MessageID>'
        '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        '</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>'
    ).encode()


def parse_scopes(scopes: str) -> dict[str, Any]:
    out: dict[str, Any] = {"types": []}
    for s in scopes.split():
        m = re.match(r"onvif://www\.onvif\.org/(\w+)/(.+)", s)
        if not m:
            continue
        key, val = m.group(1).lower(), unquote(m.group(2))
        if key == "type":
            out["types"].append(val)
        elif key in ("hardware", "name", "mfr", "location", "profile"):
            out.setdefault(key, val)
    out["ptz"] = "ptz" in out["types"]
    return out


def parse_probe_match(data: bytes) -> dict[str, Any] | None:
    if len(data) > MAX_SOAP:
        return None
    text = data.decode("utf-8", errors="replace")
    xaddrs = re.search(r"<(?:\w+:)?XAddrs>([^<]+)</", text)
    if not xaddrs:
        return None
    scopes = re.search(r"<(?:\w+:)?Scopes[^>]*>([^<]*)</", text)
    addr = re.search(r"<(?:\w+:)?Address>([^<]+)</", text)
    return {"xaddrs": xaddrs.group(1).split(), "endpoint": addr.group(1).strip() if addr else None,
            **parse_scopes(scopes.group(1) if scopes else "")}


async def discover(interface_ips: list[str], timeout: float = 4.0) -> dict[str, dict[str, Any]]:
    """Send a WS-Discovery Probe from each LAN interface and collect ProbeMatches by IP."""
    found: dict[str, dict[str, Any]] = {}
    socks = []
    try:
        for ip in interface_ips:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            s.setblocking(False)
            s.sendto(probe_message(), WS_DISCOVERY)
            socks.append(s)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = False
            for s in socks:
                try:
                    data, addr = s.recvfrom(65535)
                except BlockingIOError:
                    continue
                got = True
                match = parse_probe_match(data)
                if match and addr[0] not in found:
                    found[addr[0]] = match
            if not got:
                await asyncio.sleep(0.05)
    finally:
        for s in socks:
            s.close()
    return found


# ------------------------------------------------------------------ SOAP

def security_header(username: str, password: str, offset: float = 0.0) -> str:
    nonce = os.urandom(16)
    created = datetime.fromtimestamp(time.time() + offset, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode(), usedforsecurity=False).digest()).decode()
    return (
        '<Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-wssecurity-secext-1.0.xsd"><UsernameToken>'
        f"<Username>{_xml_escape(username)}</Username>"
        '<Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0'
        f'#PasswordDigest">{digest}</Password>'
        '<Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0'
        f'#Base64Binary">{base64.b64encode(nonce).decode()}</Nonce>'
        '<Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        f"{created}</Created></UsernameToken></Security>"
    )


def _xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def envelope(body: str, header: str = "") -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
            'xmlns:tt="http://www.onvif.org/ver10/schema">'
            f"<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>")


def parse_xml(text: str) -> ET.Element:
    if len(text) > MAX_SOAP or "<!DOCTYPE" in text[:2000] or "<!ENTITY" in text[:2000]:
        raise OnvifError("rejected SOAP response (too large or contains DTD)")
    try:
        return xml_safe.fromstring(text)        # also catches a DTD hidden behind a long leading comment
    except xml_safe.EntityDeclared:
        raise OnvifError("rejected SOAP response (contains entity declarations)") from None
    except ET.ParseError as exc:
        raise OnvifError(f"invalid SOAP XML: {exc}") from exc


def _find_text(root: ET.Element, path: str) -> str | None:
    el = root.find(path, NS)
    return el.text.strip() if el is not None and el.text else None


def parse_system_time(root: ET.Element) -> float | None:
    utc = root.find(".//tt:UTCDateTime", NS)
    if utc is None:
        return None
    try:
        d = {k: int(_find_text(utc, f"tt:{p}/tt:{k}") or 0)
             for p, keys in (("Date", ("Year", "Month", "Day")), ("Time", ("Hour", "Minute", "Second")))
             for k in keys}
        return datetime(d["Year"], d["Month"], d["Day"], d["Hour"], d["Minute"], d["Second"],
                        tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def parse_profiles(root: ET.Element) -> list[dict[str, Any]]:
    out = []
    for p in root.findall(".//trt:Profiles", NS):
        enc = p.find("tt:VideoEncoderConfiguration", NS)
        w = _find_text(enc, "tt:Resolution/tt:Width") if enc is not None else None
        h = _find_text(enc, "tt:Resolution/tt:Height") if enc is not None else None
        out.append({
            "token": p.get("token"),
            "name": _find_text(p, "tt:Name"),
            "source": _find_text(p, "tt:VideoSourceConfiguration/tt:SourceToken"),
            "encoding": _find_text(enc, "tt:Encoding") if enc is not None else None,
            "width": int(w) if w else None,
            "height": int(h) if h else None,
            "fps": _find_text(enc, "tt:RateControl/tt:FrameRateLimit") if enc is not None else None,
        })
    return out


class OnvifClient:
    def __init__(self, xaddr: str, username: str | None = None, password: str | None = None,
                 timeout: float = 5.0) -> None:
        u = urlparse(xaddr)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise OnvifError("invalid ONVIF address")
        ipaddress.ip_address(u.hostname)  # only literal IPs: no DNS surprises
        self.xaddr = xaddr
        self.username, self.password, self.timeout = username, password, timeout
        self.time_offset = 0.0
        self.media_xaddr: str | None = None

    async def call(self, url: str, body: str, auth: bool = True) -> ET.Element:
        header = security_header(self.username, self.password or "", self.time_offset) \
            if auth and self.username else ""
        try:
            async with http_client(timeout=self.timeout, follow_redirects=False) as c:
                r = await c.post(url, content=envelope(body, header),
                                 headers={"Content-Type": "application/soap+xml; charset=utf-8"})
        except httpx.HTTPError as exc:
            raise OnvifError(f"ONVIF request failed: {type(exc).__name__}") from exc
        text = r.text
        if r.status_code == 401 or (r.status_code != 200 and "NotAuthorized" in text):
            raise OnvifAuthError("ONVIF authentication failed (check camera username/password)")
        if r.status_code != 200:
            raise OnvifError(f"ONVIF HTTP {r.status_code}")
        return parse_xml(text)

    async def system_time(self) -> float | None:
        root = await self.call(self.xaddr, "<tds:GetSystemDateAndTime/>", auth=False)
        cam = parse_system_time(root)
        if cam is not None:
            self.time_offset = cam - time.time()
        return cam

    async def device_information(self) -> dict[str, str | None]:
        root = await self.call(self.xaddr, "<tds:GetDeviceInformation/>")
        return {k.lower(): _find_text(root, f".//tds:{k}")
                for k in ("Manufacturer", "Model", "FirmwareVersion", "SerialNumber")}

    async def media_address(self) -> str:
        if self.media_xaddr:
            return self.media_xaddr
        root = await self.call(self.xaddr, '<tds:GetCapabilities><tds:Category>Media</tds:Category></tds:GetCapabilities>')
        addr = _find_text(root, ".//tt:Media/tt:XAddr")
        if not addr:
            raise OnvifError("camera did not report a media service")
        # cameras behind NAT sometimes report a wrong host; keep our known host
        u, base = urlparse(addr), urlparse(self.xaddr)
        self.media_xaddr = u._replace(netloc=base.netloc).geturl()
        return self.media_xaddr

    async def profiles(self) -> list[dict[str, Any]]:
        return parse_profiles(await self.call(await self.media_address(), "<trt:GetProfiles/>"))

    async def stream_uri(self, token: str) -> str | None:
        body = ('<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>'
                '<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>'
                f"<trt:ProfileToken>{_xml_escape(token)}</trt:ProfileToken></trt:GetStreamUri>")
        return _find_text(await self.call(await self.media_address(), body), ".//tt:Uri")

    async def snapshot_uri(self, token: str) -> str | None:
        body = f"<trt:GetSnapshotUri><trt:ProfileToken>{_xml_escape(token)}</trt:ProfileToken></trt:GetSnapshotUri>"
        try:
            return _find_text(await self.call(await self.media_address(), body), ".//tt:Uri")
        except OnvifAuthError:
            raise
        except OnvifError:
            return None  # snapshot is optional in ONVIF Profile S


async def check_onvif(xaddr: str, timeout: float = 4.0) -> dict[str, Any]:
    """Unauthenticated ONVIF liveness (GetSystemDateAndTime is allowed without auth)."""
    start = time.monotonic()
    try:
        c = OnvifClient(xaddr, timeout=timeout)
        cam_time = await c.system_time()
        return {"ok": True, "response_ms": round((time.monotonic() - start) * 1000, 2),
                "clock_offset_s": round(c.time_offset, 1) if cam_time else None, "error": None}
    except (OnvifError, ValueError) as exc:
        return {"ok": False, "response_ms": None, "clock_offset_s": None, "error": str(exc)}


def video_sources(profiles: list[dict[str, Any]]) -> list[str]:
    """Distinct video source tokens in device order: one per channel on a DVR/NVR, one on a plain camera."""
    seen: list[str] = []
    for p in profiles:
        if p.get("source") and p["source"] not in seen:
            seen.append(p["source"])
    return seen


def select_channel(profiles: list[dict[str, Any]], channel: int | None) -> list[dict[str, Any]]:
    """Profiles of one channel. A multi-channel recorder without a channel number means channel 1 (never the
    largest/smallest profile across all channels)."""
    sources = video_sources(profiles)
    if len(sources) <= 1:
        if channel not in (None, 1):
            raise OnvifError(f"device has a single video source: channel {channel} does not exist")
        return profiles
    n = channel or 1
    if not 1 <= n <= len(sources):
        raise OnvifError(f"channel {n} does not exist (device has {len(sources)} channels)")
    return [p for p in profiles if p.get("source") == sources[n - 1]]


async def query_camera(xaddr: str, username: str, password: str, timeout: float = 6.0,
                       channel: int | None = None) -> dict[str, Any]:
    """Authenticated: device info + profiles + stream/snapshot URIs of one channel. Main = largest, sub = smallest."""
    c = OnvifClient(xaddr, username, password, timeout)
    await c.system_time()
    info = await c.device_information()
    all_profiles = await c.profiles()
    channels = len(video_sources(all_profiles)) or 1
    profiles = select_channel(all_profiles, channel)
    for p in profiles:
        if p["token"]:
            p["stream_uri"] = await c.stream_uri(p["token"])
    ranked = sorted([p for p in profiles if p.get("stream_uri")], key=lambda p: (p["width"] or 0) * (p["height"] or 0))
    snap = await c.snapshot_uri(ranked[0]["token"]) if ranked else None
    return {"info": info, "profiles": profiles, "channels": channels,
            "main": ranked[-1] if ranked else None, "sub": ranked[0] if len(ranked) > 1 else None,
            "snapshot_uri": snap, "clock_offset_s": round(c.time_offset, 1)}
