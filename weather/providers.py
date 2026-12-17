"""External data sources of the Live Location & Weather module. Every response is validated and normalised here;
the rest of NEXUS never sees raw third-party JSON/XML.

* Open-Meteo forecast API (no key)      current conditions (model analysis), 24 h hourly, 7 day daily
* BMKG public forecast (no key)         www.bmkg.go.id/publik/cuaca/{adm4}: 3-hourly forecast per desa/kelurahan,
                                        3 days. Terms: show "BMKG" as the source; max 60 requests/min/IP.
* BMKG nowcast early warnings (CAP)     RSS list + one CAP XML per warning (event, severity, period, polygon)
* Nominatim (OpenStreetMap)             reverse geocoding and place search; policy: max 1 request/s, identify the
                                        application, cache results
* OpenStreetMap tiles                   proxied map tiles (cached on disk by the service)

All hosts are fixed HTTPS constants (no user-supplied URLs), timeouts and size caps apply everywhere.
"""
from __future__ import annotations

import asyncio
import math
import re
import time
import xml.etree.ElementTree as ET  # nosec B405 - entity declarations are refused before parsing (safe_xml)
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from core import xml_safe
from core.http import client as http_client

USER_AGENT = "NEXUS-Network/1 (self-hosted network monitoring dashboard; weather module)"
TIMEOUT = 15.0
MAX_JSON = 2 * 1024 * 1024
MAX_TILE = 512 * 1024

OPEN_METEO = "https://api.open-meteo.com/v1/forecast"
BMKG_FORECAST = "https://www.bmkg.go.id/publik/cuaca/{adm4}"
BMKG_NOWCAST = "https://www.bmkg.go.id/alerts/nowcast/id"
BMKG_CAP_PREFIX = "https://www.bmkg.go.id/alerts/nowcast/id/"
NOMINATIM = "https://nominatim.openstreetmap.org"
OSM_TILE = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"

ADM4_RE = re.compile(r"^\d{2}\.\d{2}\.\d{2}\.\d{4}$")


class ProviderError(Exception):
    pass


# ------------------------------------------------------------------ HTTP
async def _get(url: str, params: dict | None = None, limit: int = MAX_JSON, transport=None,
               accept: str = "application/json") -> tuple[bytes, str, float]:
    t0 = time.perf_counter()
    try:
        async with http_client(timeout=httpx.Timeout(TIMEOUT), transport=transport, follow_redirects=True) as c:
            async with c.stream("GET", url, params=params, headers={"User-Agent": USER_AGENT, "Accept": accept}) as r:
                if not str(r.url).startswith("https://"):
                    raise ProviderError("redirect ke alamat non-HTTPS ditolak")
                if r.status_code != 200:
                    raise ProviderError(f"HTTP {r.status_code}" + (" (batas permintaan tercapai)" if r.status_code == 429 else ""))
                buf = bytearray()
                async for chunk in r.aiter_bytes():
                    buf += chunk
                    if len(buf) > limit:
                        raise ProviderError(f"respons terlalu besar (> {limit // 1024} KB)")
                return bytes(buf), r.headers.get("content-type", ""), round((time.perf_counter() - t0) * 1000, 1)
    except httpx.TimeoutException:
        raise ProviderError(f"timeout setelah {TIMEOUT:.0f} detik") from None
    except httpx.HTTPError as exc:
        raise ProviderError(f"{type(exc).__name__}: {str(exc)[:150] or 'koneksi gagal'}") from None


async def _get_json(url: str, params: dict | None = None, transport=None) -> tuple[Any, float]:
    body, ctype, ms = await _get(url, params, transport=transport)
    if "json" not in ctype:
        raise ProviderError(f"bukan JSON (content-type {ctype[:40] or 'kosong'})")
    try:
        import json
        return json.loads(body), ms
    except ValueError:
        raise ProviderError("JSON tidak valid") from None


def safe_xml(body: bytes):
    if re.search(rb"<!ENTITY", body, re.I):
        raise ProviderError("XML berisi deklarasi ENTITY (ditolak)")
    try:
        return xml_safe.fromstring(body)        # entity scan in the document's own encoding (UTF-16 too)
    except xml_safe.EntityDeclared:
        raise ProviderError("XML berisi deklarasi ENTITY (ditolak)") from None
    except ET.ParseError as exc:
        raise ProviderError(f"XML tidak valid: {exc}") from None


# ------------------------------------------------------------------ validation helpers
def check_coords(lat: Any, lon: Any) -> tuple[float, float]:
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        raise ProviderError("koordinat harus berupa angka") from None
    if not (math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180):
        raise ProviderError("koordinat di luar jangkauan (lat -90..90, lon -180..180)")
    return lat, lon


def _num(v: Any, lo: float, hi: float) -> float | None:
    """A plausible finite number, else None (never invent a value)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        return None
    return float(v)


def _iso_ts(s: Any) -> float | None:
    if not isinstance(s, str) or not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


COMPASS = ["U", "UTL", "TL", "TTL", "T", "TMg", "Tg", "SMg", "S", "SBD", "BD", "BBD", "B", "BBL", "BL", "UBL"]


def compass(deg: float | None) -> str | None:
    return None if deg is None else COMPASS[int((deg % 360) / 22.5 + 0.5) % 16]


# WMO weather interpretation codes (Open-Meteo) -> Indonesian text + icon key
WMO = {0: ("Cerah", "clear"), 1: ("Cerah berawan", "partly"), 2: ("Berawan sebagian", "partly"), 3: ("Mendung", "cloudy"),
       45: ("Berkabut", "fog"), 48: ("Kabut beku", "fog"), 51: ("Gerimis ringan", "drizzle"), 53: ("Gerimis", "drizzle"),
       55: ("Gerimis lebat", "drizzle"), 56: ("Gerimis beku", "drizzle"), 57: ("Gerimis beku lebat", "drizzle"),
       61: ("Hujan ringan", "rain"), 63: ("Hujan sedang", "rain"), 65: ("Hujan lebat", "heavy-rain"),
       66: ("Hujan beku", "rain"), 67: ("Hujan beku lebat", "heavy-rain"), 71: ("Salju ringan", "snow"),
       73: ("Salju", "snow"), 75: ("Salju lebat", "snow"), 77: ("Butiran salju", "snow"), 80: ("Hujan lokal ringan", "rain"),
       81: ("Hujan lokal", "rain"), 82: ("Hujan lokal lebat", "heavy-rain"), 85: ("Hujan salju", "snow"),
       86: ("Hujan salju lebat", "snow"), 95: ("Badai petir", "storm"), 96: ("Badai petir + es", "storm"),
       99: ("Badai petir + es lebat", "storm")}
# BMKG weather codes -> icon key (BMKG's own description text is shown, never replaced)
BMKG_ICON = {0: "clear", 1: "partly", 2: "partly", 3: "cloudy", 4: "cloudy", 5: "fog", 10: "fog", 45: "fog",
             60: "rain", 61: "rain", 63: "heavy-rain", 80: "rain", 95: "storm", 97: "storm"}


def wmo(code: Any) -> tuple[int | None, str, str]:
    if isinstance(code, bool) or not isinstance(code, (int, float)):
        return None, "Tidak diketahui", "unknown"
    c = int(code)
    text, icon = WMO.get(c, ("Tidak diketahui", "unknown"))
    return c, text, icon


# ------------------------------------------------------------------ Open-Meteo
CURRENT = ("temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,wind_speed_10m,wind_direction_10m,"
           "pressure_msl,cloud_cover,precipitation,uv_index,visibility,is_day")
HOURLY = "temperature_2m,precipitation_probability,precipitation,weather_code,wind_speed_10m,is_day"
DAILY = ("weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum,"
         "wind_speed_10m_max,wind_direction_10m_dominant,sunrise,sunset,uv_index_max")


def _local_ts(s: Any, offset: int) -> float | None:
    """Open-Meteo local ISO time without zone ('2026-12-16T05:00') + utc_offset_seconds -> epoch."""
    if not isinstance(s, str):
        return None
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d.replace(tzinfo=timezone.utc).timestamp() - offset


async def open_meteo(lat: float, lon: float, transport=None, now: float | None = None) -> dict[str, Any]:
    lat, lon = check_coords(lat, lon)
    data, ms = await _get_json(OPEN_METEO, {"latitude": f"{lat:.4f}", "longitude": f"{lon:.4f}", "current": CURRENT,
                                            "hourly": HOURLY, "daily": DAILY, "timezone": "auto", "forecast_days": 7,
                                            "wind_speed_unit": "kmh"}, transport)
    return parse_open_meteo(data, now) | {"ms": ms}


def parse_open_meteo(data: Any, now: float | None = None) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("error"):
        raise ProviderError(f"Open-Meteo: {data.get('reason') if isinstance(data, dict) else 'respons tidak valid'}")
    off = data.get("utc_offset_seconds")
    if not isinstance(off, int) or abs(off) > 14 * 3600:
        raise ProviderError("Open-Meteo: utc_offset_seconds tidak valid")
    cur = data.get("current")
    if not isinstance(cur, dict) or _local_ts(cur.get("time"), off) is None:
        raise ProviderError("Open-Meteo: data current tidak ada")
    code, text, icon = wmo(cur.get("weather_code"))
    wdir = _num(cur.get("wind_direction_10m"), 0, 360)
    current = {
        "time": _local_ts(cur.get("time"), off),
        "temperature": _num(cur.get("temperature_2m"), -90, 60),
        "feels_like": _num(cur.get("apparent_temperature"), -100, 80),
        "humidity": _num(cur.get("relative_humidity_2m"), 0, 100),
        "wind_speed": _num(cur.get("wind_speed_10m"), 0, 500),
        "wind_dir": wdir, "wind_dir_text": compass(wdir),
        "pressure": _num(cur.get("pressure_msl"), 800, 1100),
        "cloud_cover": _num(cur.get("cloud_cover"), 0, 100),
        "precipitation": _num(cur.get("precipitation"), 0, 1000),
        "uv_index": _num(cur.get("uv_index"), 0, 30),
        "visibility": _num(cur.get("visibility"), 0, 1_000_000),
        "is_day": cur.get("is_day") == 1, "code": code, "condition": text, "icon": icon,
    }
    if current["temperature"] is None:
        raise ProviderError("Open-Meteo: suhu tidak valid")

    def columns(block: Any):
        block = block if isinstance(block, dict) else {}

        def get(name: str, i: int) -> Any:
            arr = block.get(name)
            return arr[i] if isinstance(arr, list) and i < len(arr) else None
        return block, get

    hourly = []
    hr, hget = columns(data.get("hourly"))
    start = (now or time.time()) - 3600
    for i, t in enumerate(hr.get("time") if isinstance(hr.get("time"), list) else []):
        ts = _local_ts(t, off)
        if ts is None or ts < start:
            continue
        c, tx, ic = wmo(hget("weather_code", i))
        hourly.append({"time": ts, "temperature": _num(hget("temperature_2m", i), -90, 60),
                       "rain_prob": _num(hget("precipitation_probability", i), 0, 100),
                       "precipitation": _num(hget("precipitation", i), 0, 1000),
                       "wind_speed": _num(hget("wind_speed_10m", i), 0, 500),
                       "code": c, "condition": tx, "icon": ic, "is_day": hget("is_day", i) == 1})
        if len(hourly) == 25:
            break
    daily = []
    dl, dget = columns(data.get("daily"))
    for i, d in enumerate((dl.get("time") if isinstance(dl.get("time"), list) else [])[:7]):
        c, tx, ic = wmo(dget("weather_code", i))
        daily.append({"date": d if isinstance(d, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", d) else None,
                      "tmax": _num(dget("temperature_2m_max", i), -90, 60), "tmin": _num(dget("temperature_2m_min", i), -90, 60),
                      "rain_prob": _num(dget("precipitation_probability_max", i), 0, 100),
                      "rain_sum": _num(dget("precipitation_sum", i), 0, 2000),
                      "wind_max": _num(dget("wind_speed_10m_max", i), 0, 500),
                      "wind_dir_text": compass(_num(dget("wind_direction_10m_dominant", i), 0, 360)),
                      "uv_max": _num(dget("uv_index_max", i), 0, 30),
                      "sunrise": _local_ts(dget("sunrise", i), off), "sunset": _local_ts(dget("sunset", i), off),
                      "code": c, "condition": tx, "icon": ic})
    today = daily[0] if daily else {}
    current["sunrise"], current["sunset"] = today.get("sunrise"), today.get("sunset")
    current["rain_prob"] = hourly[0]["rain_prob"] if hourly else None
    return {"current": current, "hourly": hourly, "daily": daily, "timezone": str(data.get("timezone") or "")[:64],
            "utc_offset": off, "elevation": _num(data.get("elevation"), -500, 9000),
            "grid": {"lat": _num(data.get("latitude"), -90, 90), "lon": _num(data.get("longitude"), -180, 180)}}


# ------------------------------------------------------------------ BMKG forecast
async def bmkg_forecast(adm4: str, transport=None) -> dict[str, Any]:
    if not isinstance(adm4, str) or not ADM4_RE.match(adm4):
        raise ProviderError("kode wilayah BMKG (adm4) tidak valid, contoh 32.75.03.1001")
    data, ms = await _get_json(BMKG_FORECAST.format(adm4=adm4), None, transport)
    return parse_bmkg_forecast(data, adm4) | {"ms": ms}


def parse_bmkg_forecast(data: Any, adm4: str) -> dict[str, Any]:
    if not isinstance(data, dict) or not isinstance(data.get("lokasi"), dict) or not isinstance(data.get("data"), list):
        raise ProviderError("BMKG: format respons tidak dikenal")
    lok = data["lokasi"]
    if lok.get("adm4") != adm4:
        raise ProviderError("BMKG: wilayah respons tidak cocok dengan permintaan")
    txt = lambda k: str(lok.get(k) or "")[:100]
    loc = {"adm4": adm4, "desa": txt("desa"), "kecamatan": txt("kecamatan"), "kotkab": txt("kotkab"),
           "provinsi": txt("provinsi"), "lat": _num(lok.get("lat"), -90, 90), "lon": _num(lok.get("lon"), -180, 180)}
    entries, analysis = [], None
    for block in data["data"][:1]:
        groups = block.get("cuaca") if isinstance(block, dict) else None
        for group in groups if isinstance(groups, list) else []:
            for e in group if isinstance(group, list) else []:
                if not isinstance(e, dict):
                    continue
                ts = _iso_ts(e.get("datetime"))
                if ts is None:
                    continue
                code = e.get("weather") if isinstance(e.get("weather"), int) and not isinstance(e.get("weather"), bool) else None
                analysis = analysis or e.get("analysis_date")
                entries.append({"time": ts, "local": str(e.get("local_datetime") or "")[:19],
                                "temperature": _num(e.get("t"), -50, 60), "humidity": _num(e.get("hu"), 0, 100),
                                "cloud_cover": _num(e.get("tcc"), 0, 100), "precipitation": _num(e.get("tp"), 0, 1000),
                                "wind_speed": _num(e.get("ws"), 0, 300), "wind_dir": str(e.get("wd") or "")[:4] or None,
                                "visibility": str(e.get("vs_text") or "")[:20] or None, "code": code,
                                "condition": str(e.get("weather_desc") or "")[:60] or "—",
                                "icon": BMKG_ICON.get(code, "unknown")})
    if not entries:
        raise ProviderError("BMKG: tidak ada data prakiraan untuk wilayah ini")
    entries.sort(key=lambda x: x["time"])
    return {"location": loc, "entries": entries[:40], "analysis_date": str(analysis or "")[:19] or None}


# ------------------------------------------------------------------ BMKG early warnings (CAP)
async def bmkg_alert_list(transport=None) -> list[dict[str, Any]]:
    body, _, _ = await _get(BMKG_NOWCAST, transport=transport, accept="application/rss+xml, application/xml")
    root = safe_xml(body)
    out = []
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        if not link.startswith(BMKG_CAP_PREFIX) or not re.match(r"^[A-Za-z0-9_.-]+\.xml$", link[len(BMKG_CAP_PREFIX):]):
            continue
        pub = None
        try:
            pub = parsedate_to_datetime(it.findtext("pubDate") or "").timestamp()
        except (TypeError, ValueError, IndexError):
            pass
        out.append({"link": link, "title": (it.findtext("title") or "").strip()[:200], "published": pub,
                    "id": (it.findtext("guid") or link).strip()[:120]})
    return out


CAP = "{urn:oasis:names:tc:emergency:cap:1.2}"


async def bmkg_cap(link: str, transport=None) -> dict[str, Any]:
    if not link.startswith(BMKG_CAP_PREFIX):
        raise ProviderError("link CAP bukan dari BMKG")
    body, _, _ = await _get(link, transport=transport, accept="application/xml")
    return parse_cap(safe_xml(body), link)


def parse_cap(root, link: str) -> dict[str, Any]:
    if root.tag != CAP + "alert":
        raise ProviderError("bukan dokumen CAP")
    info = root.find(CAP + "info")
    if info is None:
        raise ProviderError("CAP tanpa <info>")
    t = lambda el, k: ((el.findtext(CAP + k) or "").strip() if el is not None else "")
    polygons, areas = [], []
    for area in info.findall(CAP + "area"):
        areas.append(t(area, "areaDesc")[:120])
        for poly in area.findall(CAP + "polygon"):
            pts = []
            for pair in (poly.text or "").split():
                try:
                    a, b = pair.split(",")
                    la, lo = float(a), float(b)
                except ValueError:
                    continue
                if -90 <= la <= 90 and -180 <= lo <= 180:
                    pts.append((la, lo))
            if len(pts) >= 3:
                polygons.append(pts[:5000])
    web = t(info, "web")
    return {"id": t(root, "identifier")[:120] or link, "link": link, "sent": _iso_ts(t(root, "sent")),
            "status": t(root, "status")[:20], "msg_type": t(root, "msgType")[:20],
            "event": t(info, "event")[:120], "headline": t(info, "headline")[:200],
            "description": re.sub(r"\s+", " ", t(info, "description"))[:1500],
            "severity": t(info, "severity")[:20], "urgency": t(info, "urgency")[:20],
            "certainty": t(info, "certainty")[:20],
            "effective": _iso_ts(t(info, "effective")), "expires": _iso_ts(t(info, "expires")),
            "areas": [a for a in areas if a], "polygons": polygons,
            "web": web if web.startswith("https://") and len(web) < 300 else None}


def point_in_polygon(lat: float, lon: float, poly: list[tuple[float, float]]) -> bool:
    inside, j = False, len(poly) - 1
    for i in range(len(poly)):
        yi, xi = poly[i]
        yj, xj = poly[j]
        if (yi > lat) != (yj > lat) and lon < (xj - xi) * (lat - yi) / ((yj - yi) or 1e-12) + xi:
            inside = not inside
        j = i
    return inside


# ------------------------------------------------------------------ Nominatim
class Nominatim:
    """Polite client: one request at a time, at least 1.1 s apart, results cached by the caller."""

    def __init__(self, transport=None, gap: float = 1.1) -> None:
        self.transport = transport
        self.gap = gap
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def _call(self, path: str, params: dict) -> Any:
        async with self._lock:
            wait = self._last + self.gap - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                data, _ = await _get_json(NOMINATIM + path, {**params, "format": "jsonv2", "addressdetails": 1,
                                                             "accept-language": "id"}, self.transport)
            finally:
                self._last = time.monotonic()
        return data

    async def reverse(self, lat: float, lon: float) -> dict[str, Any] | None:
        lat, lon = check_coords(lat, lon)
        data = await self._call("/reverse", {"lat": f"{lat:.5f}", "lon": f"{lon:.5f}", "zoom": 18})
        if isinstance(data, dict) and data.get("error"):
            return None
        return place(data, lat, lon)

    async def search(self, q: str) -> list[dict[str, Any]]:
        q = (q or "").strip()
        if not 2 <= len(q) <= 120:
            raise ProviderError("kata kunci lokasi harus 2-120 karakter")
        data = await self._call("/search", {"q": q, "limit": 8})
        if not isinstance(data, list):
            raise ProviderError("Nominatim: respons pencarian tidak valid")
        return [p for p in (place(d) for d in data[:8]) if p]


def place(d: Any, lat: float | None = None, lon: float | None = None) -> dict[str, Any] | None:
    if not isinstance(d, dict) or not isinstance(d.get("address"), dict):
        return None
    a = {k: str(v)[:100] for k, v in d["address"].items() if isinstance(v, (str, int))}
    try:
        plat, plon = check_coords(d.get("lat"), d.get("lon"))
    except ProviderError:
        return None
    first = lambda *ks: next((a[k] for k in ks if a.get(k)), None)
    return {
        "name": str(d.get("name") or "")[:120] or first("village", "suburb", "neighbourhood", "hamlet", "town", "city", "county"),
        "desa": first("village", "suburb", "neighbourhood", "hamlet", "quarter"),
        "kecamatan": first("city_district", "district", "municipality", "subdistrict"),
        "kotkab": first("city", "regency", "county", "town"),
        "provinsi": first("state", "province", "region"),
        "negara": first("country"), "country_code": (a.get("country_code") or "").lower()[:2] or None,
        "postcode": a.get("postcode"), "display_name": str(d.get("display_name") or "")[:300],
        "address": a, "lat": lat if lat is not None else plat, "lon": lon if lon is not None else plon,
        "place_lat": plat, "place_lon": plon,
    }


# ------------------------------------------------------------------ OSM tiles
async def osm_tile(z: int, x: int, y: int, transport=None) -> bytes:
    if not (0 <= z <= 19 and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
        raise ProviderError("koordinat tile tidak valid")
    body, ctype, _ = await _get(OSM_TILE.format(z=z, x=x, y=y), limit=MAX_TILE, transport=transport, accept="image/png")
    if not body.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ProviderError("tile bukan PNG")
    return body


def distance_km(a_lat: float, a_lon: float, b_lat: float, b_lon: float) -> float:
    r = math.radians
    h = math.sin(r(b_lat - a_lat) / 2) ** 2 + math.cos(r(a_lat)) * math.cos(r(b_lat)) * math.sin(r(b_lon - a_lon) / 2) ** 2
    return 6371.0 * 2 * math.asin(math.sqrt(h))
