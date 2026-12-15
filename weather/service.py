"""NEXUS Live Location & Weather service (engine module `weather`).

Two kinds of location, kept strictly apart:

* **NEXUS site location** (app_settings 'weather.site'): written only when an administrator explicitly saves it
  ("Jadikan lokasi NEXUS"). The background job keeps its weather fresh (Open-Meteo every interval_minutes,
  BMKG forecast every bmkg_minutes) and the dashboard's Environment Status, the ticker and notifications use it.
  Its last good responses are kept in table weather_cache, so after a restart they are shown - labelled STALE.
* **A browser's own location** (Detect My Location / manual search): coordinates arrive in a POST body, are rounded
  to 0.01 degree (~1 km) for the upstream request and the in-memory cache, and are never written to the database or
  the logs.

Every block carries fetched_at, age and stale: data is stale when the last refresh failed or when it is older than
twice its refresh interval. Old data is never presented as current.
BMKG early warnings (CAP nowcast) are refreshed every alerts_minutes for all of Indonesia; a warning whose polygon
contains the site location raises a NEXUS notification (category weather.alert) once.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any, Callable

from weather import providers as P
from weather import wilayah as W
from weather.providers import ProviderError

log = logging.getLogger("nexus.weather")

SITE_KEY = "weather.site"
PROVIDERS = {"open_meteo": "Open-Meteo (cuaca & prakiraan)", "bmkg": "BMKG prakiraan desa/kelurahan",
             "bmkg_alerts": "BMKG peringatan dini (CAP)", "nominatim": "OpenStreetMap Nominatim (alamat)",
             "osm_tiles": "OpenStreetMap (peta)"}
POINT_TTL = 600.0               # ad-hoc location: Open-Meteo cached 10 min in memory
POINT_BMKG_TTL = 3600.0
POINT_CACHE_MAX = 300
GEO_TTL = 7 * 86400.0           # reverse geocode / search results (memory only)
UPSTREAM_PER_MIN = {"open_meteo": 30, "bmkg": 20, "bmkg_alerts": 30, "nominatim": 40,   # BMKG allows 60/min/IP
                    "osm_tiles": 240}
CAP_PER_CYCLE = 25              # new CAP documents fetched per refresh (the rest on the next one)
TILE_TTL = 7 * 86400.0
TILE_CACHE_MAX_FILES = 6000


class WeatherError(ValueError):
    pass


class _Budget:
    """Upstream request budget per provider (sliding minute)."""

    def __init__(self) -> None:
        self.hits: dict[str, list[float]] = {}

    def take(self, name: str) -> None:
        now = time.monotonic()
        h = [t for t in self.hits.get(name, []) if now - t < 60]
        if len(h) >= UPSTREAM_PER_MIN[name]:
            raise ProviderError("batas permintaan NEXUS ke layanan ini tercapai, coba lagi sebentar")
        h.append(now)
        self.hits[name] = h


class WeatherService:
    name = "weather"

    def __init__(self, db, settings, data_dir: Path, interval: float = 600.0, bmkg_interval: float = 3600.0,
                 alerts_interval: float = 600.0, enabled: bool = True, transport=None,
                 clock: Callable[[], float] = time.time, notify: Callable | None = None, audit=None) -> None:
        self.db = db
        self.settings = settings
        self.tile_dir = Path(data_dir) / "tiles"
        self.interval = float(interval)
        self.bmkg_interval = float(bmkg_interval)
        self.alerts_interval = float(alerts_interval)
        self.enabled = enabled
        self.transport = transport
        self.clock = clock
        self.notify = notify
        self.audit = audit
        self.engine = None
        self.nominatim = P.Nominatim(transport)
        self.budget = _Budget()
        self.status: dict[str, dict[str, Any]] = {k: {"name": v, "state": "idle", "last_success": None, "last_error": None,
                                                     "last_attempt": None, "ms": None} for k, v in PROVIDERS.items()}
        self._mem: dict[str, tuple[float, Any]] = {}          # memory cache (ad-hoc points, geocoding)
        self._caps: dict[str, dict[str, Any]] = {}            # CAP documents by link (immutable)
        self._alerts: list[dict[str, Any]] = []
        self._alerts_at: float | None = None
        self._alerts_ok = False
        self._notified: set[str] = set()
        self._site_lock = asyncio.Lock()
        self._tile_sem = asyncio.Semaphore(4)
        self._tile_writes = 0
        self.wilayah_ready = False

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.engine = engine
        try:
            n = await asyncio.to_thread(W.ensure_loaded, self.db, self.settings)
            if n:
                log.info("weather: loaded %d region codes", n)
            self.wilayah_ready = True
        except Exception:
            log.exception("weather: could not load region codes (BMKG lookup unavailable)")
        if self.enabled and not engine.scheduler.has_job("weather_refresh"):
            engine.scheduler.add_job("weather_refresh", self.cycle, interval=60, timeout=120)

    async def stop(self) -> None:
        pass

    # ------------------------------------------------------------ helpers
    def _mark(self, name: str, ok: bool, err: str | None = None, ms: float | None = None) -> None:
        s = self.status[name]
        now = self.clock()
        s["last_attempt"] = now
        if ok:
            s.update(state="online", last_success=now, last_error=None, ms=ms)
        else:
            if s["state"] != "offline" or s["last_error"] != err:
                log.warning("weather provider %s failed: %s", name, err)
            s.update(state="offline", last_error=err)

    async def _call(self, name: str, coro_fn, *args):
        self.budget.take(name)
        try:
            res = await coro_fn(*args)
        except ProviderError as exc:
            self._mark(name, False, str(exc)[:300])
            raise
        self._mark(name, True, ms=res.get("ms") if isinstance(res, dict) else None)
        return res

    def _cache_get(self, key: str) -> tuple[Any, float] | None:
        r = self.db.query_one("SELECT value, fetched_at FROM weather_cache WHERE key = ?", (key,))
        return (json.loads(r["value"]), r["fetched_at"]) if r else None

    def _cache_put(self, key: str, value: Any, at: float) -> None:
        self.db.execute("INSERT INTO weather_cache(key, value, fetched_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE"
                        " SET value = excluded.value, fetched_at = excluded.fetched_at", (key, json.dumps(value), at))

    def _block(self, data: Any, fetched_at: float | None, interval: float, last_error: str | None) -> dict[str, Any]:
        now = self.clock()
        age = None if fetched_at is None else max(0.0, now - fetched_at)
        stale = data is not None and (age is None or age > 2 * interval or bool(last_error))
        return {"data": data, "fetched_at": fetched_at, "age_s": age, "stale": stale, "error": last_error,
                "refresh_s": interval}

    def _mem_get(self, key: str, ttl: float):
        hit = self._mem.get(key)
        if hit and self.clock() - hit[0] < ttl:
            return hit[1]
        return None

    def _mem_put(self, key: str, value: Any) -> None:
        if len(self._mem) >= POINT_CACHE_MAX:
            for k in sorted(self._mem, key=lambda k: self._mem[k][0])[:POINT_CACHE_MAX // 4]:
                del self._mem[k]
        self._mem[key] = (self.clock(), value)

    # ------------------------------------------------------------ site location
    def site(self) -> dict[str, Any] | None:
        s = self.settings.get(SITE_KEY)
        return s if isinstance(s, dict) and "lat" in s else None

    def save_site(self, raw: Any, username: str) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise WeatherError("body harus objek JSON")
        unknown = set(raw) - {"name", "lat", "lon", "adm4", "place"}
        if unknown:
            raise WeatherError(f"field tidak dikenal: {', '.join(sorted(unknown))}")
        try:
            lat, lon = P.check_coords(raw.get("lat"), raw.get("lon"))
        except ProviderError as exc:
            raise WeatherError(str(exc)) from None
        name = str(raw.get("name") or "").strip()[:120]
        if not name:
            raise WeatherError("nama lokasi wajib diisi")
        adm4 = raw.get("adm4")
        wil = None
        if adm4:
            if not isinstance(adm4, str) or not P.ADM4_RE.match(adm4):
                raise WeatherError("kode wilayah BMKG tidak valid")
            wil = W.path(self.db, adm4)
            if not wil or wil["level"] != 4:
                raise WeatherError("kode wilayah BMKG tidak ditemukan")
        place = raw.get("place") if isinstance(raw.get("place"), dict) else {}
        keep = {k: str(place.get(k))[:120] for k in ("desa", "kecamatan", "kotkab", "provinsi", "negara", "country_code",
                                                      "display_name") if place.get(k)}
        site = {"name": name, "lat": round(lat, 5), "lon": round(lon, 5), "adm4": adm4 or None, "wilayah": wil,
                "place": keep, "saved_by": username, "saved_at": self.clock()}
        self.settings.set(SITE_KEY, site)
        self.db.execute("DELETE FROM weather_cache")          # never show another place's weather for this one
        self._notified.clear()
        return site

    def clear_site(self) -> None:
        self.settings.set(SITE_KEY, None)
        self.db.execute("DELETE FROM weather_cache")

    # ------------------------------------------------------------ background refresh
    async def cycle(self, force: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {}
        now = self.clock()
        if force or self._alerts_at is None or now - self._alerts_at >= self.alerts_interval - 5:
            out["alerts"] = await self.refresh_alerts()
        site = await asyncio.to_thread(self.site)
        if not site:
            return out
        async with self._site_lock:
            om = await asyncio.to_thread(self._cache_get, "site.open_meteo")
            if force or not om or now - om[1] >= self.interval - 5:
                try:
                    data = await self._call("open_meteo", P.open_meteo, site["lat"], site["lon"], self.transport)
                    await asyncio.to_thread(self._cache_put, "site.open_meteo", data, self.clock())
                    out["open_meteo"] = True
                except ProviderError as exc:
                    out["open_meteo"] = str(exc)
            if site.get("adm4"):
                bm = await asyncio.to_thread(self._cache_get, "site.bmkg")
                if force or not bm or now - bm[1] >= self.bmkg_interval - 5:
                    try:
                        data = await self._call("bmkg", P.bmkg_forecast, site["adm4"], self.transport)
                        await asyncio.to_thread(self._cache_put, "site.bmkg", data, self.clock())
                        out["bmkg"] = True
                    except ProviderError as exc:
                        out["bmkg"] = str(exc)
        await self._notify_alerts(site)
        if self.engine and (out.get("open_meteo") is True or out.get("bmkg") is True or "alerts" in out):
            await self.engine.events.publish("weather.updated", await asyncio.to_thread(self.summary))
        return out

    async def refresh_alerts(self) -> int | str:
        try:
            self.budget.take("bmkg_alerts")
            items = await P.bmkg_alert_list(self.transport)
        except ProviderError as exc:
            self._mark("bmkg_alerts", False, str(exc)[:300])
            self._alerts_at = self.clock()
            self._alerts_ok = False
            return str(exc)
        sem = asyncio.Semaphore(2)
        new_links = [i["link"] for i in items[:60] if i["link"] not in self._caps][:CAP_PER_CYCLE]

        async def cap(it):
            if it["link"] in self._caps:
                return self._caps[it["link"]]
            if it["link"] not in new_links:
                return None                               # fetched on a later refresh
            async with sem:
                self.budget.take("bmkg_alerts")
                doc = await P.bmkg_cap(it["link"], self.transport)
            self._caps[it["link"]] = doc
            return doc
        docs, errors = [], 0
        for res in await asyncio.gather(*(cap(i) for i in items[:60]), return_exceptions=True):
            if isinstance(res, dict):
                docs.append(res)
            elif res is not None:
                errors += 1
        live = {i["link"] for i in items}
        self._caps = {k: v for k, v in self._caps.items() if k in live}
        now = self.clock()
        self._alerts = sorted([d for d in docs if not d["expires"] or d["expires"] > now],
                              key=lambda d: -(d["sent"] or 0))
        self._alerts_at = now
        self._alerts_ok = True
        self._mark("bmkg_alerts", True if not errors or docs else False,
                   None if not errors else f"{errors} dokumen CAP gagal diambil")
        return len(self._alerts)

    def alerts_for(self, lat: float | None = None, lon: float | None = None, provinsi: str | None = None) -> dict[str, Any]:
        now = self.clock()
        out = []
        for a in self._alerts:
            if a["expires"] and a["expires"] <= now:
                continue
            here = lat is not None and any(P.point_in_polygon(lat, lon, p) for p in a["polygons"])
            same_prov = bool(provinsi) and any(W.norm(provinsi) == W.norm(x) for x in a["areas"])
            item = {k: a[k] for k in ("id", "event", "headline", "description", "severity", "urgency", "certainty",
                                      "effective", "expires", "sent", "areas", "web", "link")}
            item.update(here=here, same_province=same_prov,
                        active=bool(a["effective"] is None or a["effective"] <= now))
            out.append(item)
        out.sort(key=lambda x: (not x["here"], not x["same_province"], -(x["sent"] or 0)))
        return {"items": out, "fetched_at": self._alerts_at, "ok": self._alerts_ok,
                "stale": self._alerts_at is None or not self._alerts_ok or now - self._alerts_at > 2 * self.alerts_interval,
                "error": self.status["bmkg_alerts"]["last_error"],
                "here": sum(1 for x in out if x["here"]), "source": "BMKG"}

    async def _notify_alerts(self, site: dict[str, Any]) -> None:
        if not self.notify:
            return
        from notifications.rules import Alert
        al = self.alerts_for(site["lat"], site["lon"])
        for a in al["items"]:
            if not a["here"] or a["id"] in self._notified:
                continue
            self._notified.add(a["id"])
            sev = "critical" if a["severity"] in ("Severe", "Extreme") else "warning"
            until = time.strftime("%d-%m %H:%M", time.localtime(a["expires"])) if a["expires"] else "-"
            try:
                await self.notify(Alert("weather.alert", sev, f"Peringatan dini BMKG: {a['event'] or a['headline']}",
                                        f"{a['headline']} — berlaku di lokasi NEXUS ({site['name']}) hingga {until}. "
                                        f"Sumber: BMKG.", "bmkg", dedup_key=f"bmkg:{a['id']}",
                                        detail={"id": a["id"], "severity": a["severity"], "link": a["link"]}))
            except Exception:
                log.exception("weather: could not raise BMKG alert notification")

    # ------------------------------------------------------------ bundles for the API
    def site_bundle(self) -> dict[str, Any]:
        site = self.site()
        if not site:
            return {"site": None, "alerts": self.alerts_for(), "providers": self.providers()}
        om = self._cache_get("site.open_meteo")
        bm = self._cache_get("site.bmkg") if site.get("adm4") else None
        om_err = self.status["open_meteo"]["last_error"]
        bm_err = self.status["bmkg"]["last_error"]
        prov = (site.get("wilayah") or {}).get("provinsi") or (site.get("place") or {}).get("provinsi")
        bmkg = self._block(bm[0] if bm else None, bm[1] if bm else None, self.bmkg_interval, bm_err)
        if bm and bm[0].get("location", {}).get("lat") is not None:
            bmkg["distance_km"] = round(P.distance_km(site["lat"], site["lon"], bm[0]["location"]["lat"],
                                                      bm[0]["location"]["lon"]), 1)
        return {"site": site, "open_meteo": self._block(om[0] if om else None, om[1] if om else None, self.interval, om_err),
                "bmkg": bmkg, "alerts": self.alerts_for(site["lat"], site["lon"], prov), "providers": self.providers()}

    async def point_bundle(self, lat: Any, lon: Any, adm4: str | None = None) -> dict[str, Any]:
        try:
            lat, lon = P.check_coords(lat, lon)
        except ProviderError as exc:
            raise WeatherError(str(exc)) from None
        rlat, rlon = round(lat, 2), round(lon, 2)
        key = f"om:{rlat:.2f},{rlon:.2f}"
        om, om_at, om_err = None, None, None
        hit = self._mem.get(key)
        if hit and self.clock() - hit[0] < POINT_TTL:
            om, om_at = hit[1], hit[0]
        else:
            try:
                om = await self._call("open_meteo", P.open_meteo, rlat, rlon, self.transport)
                om_at = self.clock()
                self._mem_put(key, om)
            except ProviderError as exc:
                om_err = str(exc)
                if hit:                                   # last good data, labelled stale by _block
                    om, om_at = hit[1], hit[0]
        bmkg = None
        if adm4:
            if not isinstance(adm4, str) or not P.ADM4_RE.match(adm4):
                raise WeatherError("kode wilayah BMKG tidak valid")
            bkey = f"bmkg:{adm4}"
            bhit = self._mem.get(bkey)
            b, b_at, b_err = None, None, None
            if bhit and self.clock() - bhit[0] < POINT_BMKG_TTL:
                b, b_at = bhit[1], bhit[0]
            else:
                try:
                    b = await self._call("bmkg", P.bmkg_forecast, adm4, self.transport)
                    b_at = self.clock()
                    self._mem_put(bkey, b)
                except ProviderError as exc:
                    b_err = str(exc)
                    if bhit:
                        b, b_at = bhit[1], bhit[0]
            bmkg = self._block(b, b_at, POINT_BMKG_TTL / 2, b_err)
            if b and b.get("location", {}).get("lat") is not None:
                bmkg["distance_km"] = round(P.distance_km(lat, lon, b["location"]["lat"], b["location"]["lon"]), 1)
        return {"open_meteo": self._block(om, om_at, POINT_TTL / 2 if not om_err else POINT_TTL, om_err),
                "bmkg": bmkg, "alerts": await asyncio.to_thread(self.alerts_for, lat, lon), "providers": self.providers()}

    async def reverse(self, lat: Any, lon: Any) -> dict[str, Any]:
        try:
            lat, lon = P.check_coords(lat, lon)
        except ProviderError as exc:
            raise WeatherError(str(exc)) from None
        key = f"rev:{lat:.4f},{lon:.4f}"
        place = self._mem_get(key, GEO_TTL)
        if place is None:
            self.budget.take("nominatim")
            try:
                place = await self.nominatim.reverse(lat, lon)
                self._mark("nominatim", True)
            except ProviderError as exc:
                self._mark("nominatim", False, str(exc)[:300])
                raise
            self._mem_put(key, place or {})
        place = dict(place or {}) or {"name": None, "lat": lat, "lon": lon}
        place["lat"], place["lon"] = lat, lon
        place["bmkg_candidates"] = await asyncio.to_thread(W.match, self.db, place) if self.wilayah_ready and place.get("address") else []
        return place

    async def search(self, q: Any) -> list[dict[str, Any]]:
        if not isinstance(q, str):
            raise WeatherError("kata kunci harus teks")
        key = "q:" + q.strip().lower()[:120]
        res = self._mem_get(key, GEO_TTL)
        if res is None:
            self.budget.take("nominatim")
            try:
                res = await self.nominatim.search(q)
                self._mark("nominatim", True)
            except ProviderError as exc:
                self._mark("nominatim", False, str(exc)[:300])
                raise
            self._mem_put(key, res)
        out = []
        for p in res:
            p = dict(p)
            p["bmkg_candidates"] = await asyncio.to_thread(W.match, self.db, p) if self.wilayah_ready else []
            out.append(p)
        return out

    def providers(self) -> list[dict[str, Any]]:
        return [{"key": k, **v} for k, v in self.status.items()]

    def summary(self) -> dict[str, Any]:
        """NEXUS Environment Status for the dashboard and the ticker."""
        site = self.site()
        al = self.alerts_for(site["lat"], site["lon"]) if site else self.alerts_for()
        base = {"configured": bool(site), "alerts_here": al["here"],
                "alerts_here_items": [{"event": a["event"], "headline": a["headline"], "expires": a["expires"],
                                       "severity": a["severity"]} for a in al["items"] if a["here"]][:5]}
        if not site:
            return base
        om = self._cache_get("site.open_meteo")
        blk = self._block(om[0] if om else None, om[1] if om else None, self.interval,
                          self.status["open_meteo"]["last_error"])
        cur = (om[0] if om else {}).get("current") or {}
        today = ((om[0] if om else {}).get("daily") or [{}])[0]
        return {**base, "location": site["name"], "wilayah": (site.get("wilayah") or {}).get("label"),
                "temperature": cur.get("temperature"), "feels_like": cur.get("feels_like"),
                "condition": cur.get("condition"), "icon": cur.get("icon"), "is_day": cur.get("is_day"),
                "rain_prob": cur.get("rain_prob"), "rain_prob_today": today.get("rain_prob"),
                "humidity": cur.get("humidity"), "updated_at": blk["fetched_at"], "stale": blk["stale"],
                "error": blk["error"] if blk["stale"] else None, "source": "Open-Meteo"}

    # ------------------------------------------------------------ map tiles
    async def tile(self, z: int, x: int, y: int) -> bytes:
        if not (0 <= z <= 19 and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
            raise WeatherError("tile tidak valid")
        path = self.tile_dir / str(z) / str(x) / f"{y}.png"
        try:
            st = path.stat()
            if self.clock() - st.st_mtime < TILE_TTL:
                return await asyncio.to_thread(path.read_bytes)
        except FileNotFoundError:
            st = None
        async with self._tile_sem:
            try:
                self.budget.take("osm_tiles")
                body = await P.osm_tile(z, x, y, self.transport)
                self._mark("osm_tiles", True)
            except ProviderError as exc:
                self._mark("osm_tiles", False, str(exc)[:300])
                if st:                                    # an old tile beats a hole in the map
                    return await asyncio.to_thread(path.read_bytes)
                raise
        await asyncio.to_thread(self._store_tile, path, body)
        return body

    def _store_tile(self, path: Path, body: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(body)
        tmp.replace(path)
        self._tile_writes += 1
        if self._tile_writes % 200:
            return
        files = list(self.tile_dir.rglob("*.png"))
        if len(files) > TILE_CACHE_MAX_FILES:
            for f in sorted(files, key=lambda f: f.stat().st_mtime)[:len(files) - TILE_CACHE_MAX_FILES]:
                f.unlink(missing_ok=True)
