"""Live Location & Weather: provider validation, region matching, site vs. browser location privacy, STALE data,
BMKG warnings + notification, map tile proxy, API permissions, security headers and log redaction.

No internet: all providers are served by httpx.MockTransport from real responses saved in tests/fixtures/weather.
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from database.database import Database
from database.models import SettingsRepo
from weather import providers as P
from weather import wilayah as W
from weather.providers import ProviderError
from weather.service import WeatherError, WeatherService
from tests.conftest import login

FIX = Path(__file__).parent / "fixtures" / "weather"
SITE = (-6.1622, 106.8438)              # Gunung Sahari Selatan, Jakarta Pusat (test location)
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 60


def cap_xml(ident: str, lat: float, lon: float, minutes: int = 120, severity: str = "Moderate") -> bytes:
    now = datetime.now(timezone(timedelta(hours=7)))
    d = 0.05
    poly = " ".join(f"{a:.3f},{b:.3f}" for a, b in ((lat - d, lon - d), (lat - d, lon + d), (lat + d, lon + d),
                                                    (lat + d, lon - d), (lat - d, lon - d)))
    return f"""<?xml version="1.0" ?><alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">
<identifier>{ident}</identifier><sender>cuaca.ekstrem@bmkg.go.id</sender><sent>{now.isoformat()}</sent>
<status>Actual</status><msgType>Alert</msgType><scope>Public</scope><info><language>id</language><category>Met</category>
<event>Hujan Lebat dan Petir</event><urgency>Immediate</urgency><severity>{severity}</severity><certainty>Observed</certainty>
<effective>{(now - timedelta(minutes=5)).isoformat()}</effective><expires>{(now + timedelta(minutes=minutes)).isoformat()}</expires>
<headline>Hujan Lebat disertai Petir di Jawa Barat</headline><description>Hujan lebat disertai petir.</description>
<web>https://nowcasting.bmkg.go.id/infografis/x.jpg</web>
<area><areaDesc>Jawa Barat</areaDesc><polygon>{poly}</polygon></area></info></alert>""".encode()


class Upstream:
    """Fake providers; `fail` = set of hosts answering 503; counts requests per host."""

    def __init__(self) -> None:
        self.fail: set[str] = set()
        self.calls: dict[str, int] = {}
        self.cap_here = True

    def __call__(self, req: httpx.Request) -> httpx.Response:
        host, path = req.url.host, req.url.path
        self.calls[host] = self.calls.get(host, 0) + 1
        if host in self.fail:
            return httpx.Response(503)
        if host == "api.open-meteo.com":
            return httpx.Response(200, content=(FIX / "open_meteo.json").read_bytes(), headers={"content-type": "application/json"})
        if host == "www.bmkg.go.id" and path.startswith("/publik/cuaca/"):
            adm4 = path.rsplit("/", 1)[1]
            d = json.loads((FIX / "bmkg_31.71.03.1001.json").read_text())
            d["lokasi"]["adm4"] = adm4
            d["lokasi"].update(lat=SITE[0] + 0.005, lon=SITE[1])
            return httpx.Response(200, json=d)
        if host == "www.bmkg.go.id" and path == "/alerts/nowcast/id":
            return httpx.Response(200, content=(FIX / "nowcast.xml").read_bytes(), headers={"content-type": "application/xml"})
        if host == "www.bmkg.go.id" and path.startswith("/alerts/nowcast/id/"):
            name = path.rsplit("/", 1)[1]
            here = self.cap_here and name.startswith("CKB")
            return httpx.Response(200, content=cap_xml(name, *(SITE if here else (2.0, 99.0))))
        if host == "nominatim.openstreetmap.org" and path == "/search":
            return httpx.Response(200, content=(FIX / "nominatim_search.json").read_bytes(), headers={"content-type": "application/json"})
        if host == "nominatim.openstreetmap.org" and path == "/reverse":
            return httpx.Response(200, json={"lat": str(SITE[0]), "lon": str(SITE[1]), "name": "", "display_name": "Gunung Sahari Selatan",
                                             "address": {"village": "Gunung Sahari Selatan", "city_district": "Kemayoran", "city": "Jakarta Pusat", "state": "Daerah Khusus Ibukota Jakarta",
                                                         "country": "Indonesia", "country_code": "id"}})
        if host == "tile.openstreetmap.org":
            return httpx.Response(200, content=PNG, headers={"content-type": "image/png"})
        return httpx.Response(404)


def make(tmp_path, up: Upstream | None = None, notes: list | None = None, clock=None):
    db = Database(tmp_path / "n.db")
    db.migrate()
    st = SettingsRepo(db)
    up = up or Upstream()

    async def notify(a):
        notes.append(a)
    w = WeatherService(db, st, tmp_path, transport=httpx.MockTransport(up), clock=clock or time.time,
                       notify=notify if notes is not None else None)
    w.nominatim.gap = 0
    W.ensure_loaded(db, st)
    w.wilayah_ready = True
    return db, w, up


# ------------------------------------------------------------------ providers
def test_open_meteo_parse_and_validation():
    data = json.loads((FIX / "open_meteo.json").read_text())
    first = P._local_ts(data["hourly"]["time"][0], data["utc_offset_seconds"])
    d = P.parse_open_meteo(data, now=first + 6 * 3600)
    c = d["current"]
    for k in ("temperature", "feels_like", "humidity", "wind_speed", "wind_dir", "pressure", "cloud_cover", "precipitation",
              "uv_index", "visibility", "sunrise", "sunset"):
        assert c[k] is not None, k
    assert c["condition"] and c["wind_dir_text"] and len(d["hourly"]) == 25 and len(d["daily"]) == 7
    assert all(d["hourly"][i]["time"] < d["hourly"][i + 1]["time"] for i in range(24))
    assert all(x["tmin"] <= x["tmax"] for x in d["daily"])
    # implausible values are dropped, never passed on; a missing temperature rejects the response
    data["current"]["relative_humidity_2m"] = 180
    assert P.parse_open_meteo(data)["current"]["humidity"] is None
    data["current"]["temperature_2m"] = "hot"
    with pytest.raises(ProviderError):
        P.parse_open_meteo(data)
    for bad in ({"error": True, "reason": "x"}, [], {"utc_offset_seconds": 25200}):
        with pytest.raises(ProviderError):
            P.parse_open_meteo(bad)


def test_bmkg_forecast_parse():
    d = json.loads((FIX / "bmkg_31.71.03.1001.json").read_text())
    f = P.parse_bmkg_forecast(d, "31.71.03.1001")
    assert f["location"]["desa"] == "Kemayoran" and f["entries"] and f["analysis_date"]
    assert all(e["condition"] for e in f["entries"])
    with pytest.raises(ProviderError, match="cocok"):
        P.parse_bmkg_forecast(d, "31.71.03.1005")
    with pytest.raises(ProviderError):
        asyncio.run(P.bmkg_forecast("31.71.03.1005/../../x"))


def test_cap_parse_polygon_and_xml_safety():
    doc = P.parse_cap(P.safe_xml((FIX / "cap.xml").read_bytes()), "https://www.bmkg.go.id/alerts/nowcast/id/x.xml")
    assert doc["event"] and doc["polygons"] and doc["areas"] == ["Kalimantan Barat"] and doc["expires"] > doc["effective"]
    square = [(0, 0), (0, 1), (1, 1), (1, 0)]
    assert P.point_in_polygon(0.5, 0.5, square) and not P.point_in_polygon(1.5, 0.5, square)
    with pytest.raises(ProviderError, match="ENTITY"):
        P.safe_xml(b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>')


def test_coordinates_validation():
    for lat, lon in (("x", 1), (91, 0), (0, 181), (float("nan"), 0), (None, None)):
        with pytest.raises(ProviderError):
            P.check_coords(lat, lon)
    assert P.check_coords("-6.2", "107") == (-6.2, 107.0)


# ------------------------------------------------------------------ region codes
def test_wilayah_match_search_children(tmp_path):
    db, w, _ = make(tmp_path)
    place = P.place(json.loads((FIX / "nominatim_search.json").read_text())[0])
    m = W.match(db, place)
    assert m[0]["kode"] == "31.71.03.1005" and m[0]["label"] == "Gunung Sahari Selatan, Kemayoran, Kota Administrasi Jakarta Pusat, Daerah Khusus Ibukota Jakarta"
    assert [r["label"] for r in W.search(db, "gunung sahari selatan")] == [m[0]["label"]]
    assert "Gunung Sahari Selatan" in [c["nama"] for c in W.children(db, "31.71.03")]
    assert len(W.children(db, None)) == 38
    for bad in ("x'; drop", "31.71.03.1005"):
        with pytest.raises(ValueError):
            W.children(db, bad)
    with pytest.raises(ValueError):
        W.search(db, "ab")
    assert W.ensure_loaded(db, w.settings) == 0           # loaded once, not on every start


# ------------------------------------------------------------------ service
def test_site_refresh_stale_and_privacy(tmp_path):
    t = [time.time()]
    db, w, up = make(tmp_path, clock=lambda: t[0])
    assert w.summary() == {"configured": False, "alerts_here": 0, "alerts_here_items": []}
    with pytest.raises(WeatherError):
        w.save_site({"name": "", "lat": 1, "lon": 1}, "admin")
    with pytest.raises(WeatherError):
        w.save_site({"name": "X", "lat": 1, "lon": 1, "adm4": "99.99.99.9999"}, "admin")
    with pytest.raises(WeatherError):
        w.save_site({"name": "X", "lat": 1, "lon": 1, "evil": 1}, "admin")
    site = w.save_site({"name": "Kantor Pusat", "lat": SITE[0], "lon": SITE[1], "adm4": "31.71.03.1005",
                        "place": {"provinsi": "DKI Jakarta", "secret": "dropped"}}, "admin")
    assert site["wilayah"]["kecamatan"] == "Kemayoran" and "secret" not in site["place"]
    res = asyncio.run(w.cycle(force=True))
    assert res["open_meteo"] is True and res["bmkg"] is True and isinstance(res["alerts"], int)
    b = w.site_bundle()
    assert not b["open_meteo"]["stale"] and not b["bmkg"]["stale"] and b["bmkg"]["distance_km"] < 1
    s = w.summary()
    assert s["location"] == "Kantor Pusat" and s["temperature"] is not None and s["condition"] and not s["stale"]
    # nothing due within the interval: no upstream calls
    calls = dict(up.calls)
    t[0] += 120
    asyncio.run(w.cycle())
    assert up.calls == calls
    # provider down: last good data stays, labelled STALE with the error - never shown as current
    up.fail.add("api.open-meteo.com")
    t[0] += 600
    assert "HTTP 503" in asyncio.run(w.cycle())["open_meteo"]
    s = w.summary()
    assert s["stale"] and "503" in s["error"] and s["temperature"] is not None
    assert {p["key"]: p for p in w.providers()}["open_meteo"]["state"] == "offline"
    # recovered
    up.fail.clear()
    t[0] += 600
    asyncio.run(w.cycle())
    assert not w.summary()["stale"]
    # old data without failures also becomes stale (older than 2x interval)
    t[0] += 2 * w.interval + 60
    assert w.summary()["stale"]
    # a browser's own location is never written to the database
    pb = asyncio.run(w.point_bundle(-6.15837, 106.85519, "31.71.03.1002"))
    assert pb["open_meteo"]["data"]["current"]["temperature"] is not None and pb["bmkg"]["data"]
    assert {r["key"] for r in db.query("SELECT key FROM weather_cache")} == {"site.open_meteo", "site.bmkg"}
    import sqlite3
    with sqlite3.connect(tmp_path / "n.db") as con:
        dump = "\n".join(con.iterdump())
    assert "106.855" not in dump and "-6.158" not in dump
    assert "om:-6.16,106.86" in w._mem                    # cached rounded to ~1 km, in memory only
    # clearing the site removes its cached weather
    w.clear_site()
    assert w.site() is None and not db.query("SELECT 1 FROM weather_cache")


def test_bmkg_warning_here_notifies_once(tmp_path):
    notes = []
    db, w, up = make(tmp_path, notes=notes)
    w.save_site({"name": "Kantor Pusat", "lat": SITE[0], "lon": SITE[1]}, "admin")
    asyncio.run(w.cycle(force=True))
    al = w.alerts_for(*SITE, "DKI Jakarta")
    assert al["here"] >= 1 and al["items"][0]["here"] and al["source"] == "BMKG"
    assert len(notes) == al["here"] and notes[0].category == "weather.alert" and "BMKG" in notes[0].message
    assert w.summary()["alerts_here"] == al["here"]
    cap_calls = up.calls["www.bmkg.go.id"]
    asyncio.run(w.cycle(force=True))
    assert len(notes) == al["here"]                       # not repeated
    assert up.calls["www.bmkg.go.id"] - cap_calls <= 2    # CAP documents are cached; only list + forecast again


def test_bmkg_warnings_far_away_and_down(tmp_path):
    up = Upstream()
    up.cap_here = False
    db, w, _ = make(tmp_path, up=up, notes=(notes := []))
    w.save_site({"name": "Kantor Pusat", "lat": SITE[0], "lon": SITE[1]}, "admin")
    asyncio.run(w.cycle(force=True))
    assert w.alerts_for(*SITE)["here"] == 0 and not notes
    up.fail.add("www.bmkg.go.id")
    w._alerts_at = None
    asyncio.run(w.cycle())
    al = w.alerts_for(*SITE)
    assert al["stale"] and al["error"] and al["items"]            # last list kept, labelled stale


def test_geocoding_tiles_and_budget(tmp_path):
    db, w, up = make(tmp_path)
    p = asyncio.run(w.reverse(*SITE))
    assert p["desa"] == "Gunung Sahari Selatan" and p["negara"] == "Indonesia"
    assert p["bmkg_candidates"][0]["kode"] == "31.71.03.1005"
    asyncio.run(w.reverse(*SITE))
    assert up.calls["nominatim.openstreetmap.org"] == 1             # cached
    r = asyncio.run(w.search("Gunung Sahari"))
    assert r[0]["bmkg_candidates"][0]["kode"] == "31.71.03.1005"
    with pytest.raises(ProviderError):
        asyncio.run(w.search("a"))
    with pytest.raises(WeatherError):
        asyncio.run(w.search(["x"]))
    assert asyncio.run(w.tile(12, 3285, 2122)) == PNG
    assert asyncio.run(w.tile(12, 3285, 2122)) == PNG and up.calls["tile.openstreetmap.org"] == 1   # disk cache
    for z, x, y in ((20, 0, 0), (2, 4, 0), (1, -1, 0)):
        with pytest.raises(WeatherError):
            asyncio.run(w.tile(z, x, y))
    from weather import service
    old = service.UPSTREAM_PER_MIN["nominatim"]
    service.UPSTREAM_PER_MIN["nominatim"] = 1
    try:
        with pytest.raises(ProviderError, match="batas"):
            asyncio.run(w.reverse(1.0, 1.0))
    finally:
        service.UPSTREAM_PER_MIN["nominatim"] = old


# ------------------------------------------------------------------ API
def test_api_permissions_privacy_and_headers(settings, caplog):
    from app import create_app
    app = create_app(settings)
    up = Upstream()
    with TestClient(app) as client:
        login(client, app)
        w = app.state.weather
        assert not w.enabled and not app.state.engine.scheduler.has_job("weather_refresh")
        w.transport = httpx.MockTransport(up)
        w.nominatim.transport, w.nominatim.gap = w.transport, 0
        r = client.get("/api/weather/summary")
        assert r.status_code == 200 and r.json()["configured"] is False
        assert r.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=(self)"
        assert client.post("/api/weather/point", json={"lat": 100, "lon": 0}).status_code == 400
        r = client.post("/api/weather/geocode/reverse", json={"lat": SITE[0], "lon": SITE[1]})
        assert r.status_code == 200 and r.json()["bmkg_candidates"][0]["kode"] == "31.71.03.1005"
        r = client.post("/api/weather/point", json={"lat": SITE[0], "lon": SITE[1], "adm4": "31.71.03.1005"})
        assert r.status_code == 200 and r.json()["open_meteo"]["data"]["current"]["temperature"] is not None
        assert client.get("/api/weather/wilayah", params={"parent": "32.75.03"}).json()["items"]
        assert client.get("/api/weather/wilayah", params={"q": "gunung sahari sel"}).json()["items"][0]["kode"] == "31.71.03.1005"
        assert client.get("/api/weather/wilayah", params={"parent": "bad"}).status_code == 400
        r = client.put("/api/weather/site", json={"name": "Kantor Pusat", "lat": SITE[0], "lon": SITE[1], "adm4": "31.71.03.1005"})
        assert r.status_code == 200 and r.json()["open_meteo"]["data"] and r.json()["bmkg"]["data"]
        assert client.get("/api/weather/summary").json()["location"] == "Kantor Pusat"
        assert client.get("/api/weather/tile/12/3285/2122.png").content == PNG
        assert client.get("/api/weather/tile/25/1/1.png").status_code == 400
        assert client.post("/api/weather/refresh").status_code == 200
        audit = app.state.engine.db.query("SELECT action, detail FROM audit_logs WHERE action LIKE 'weather.%'")
        assert {a["action"] for a in audit} >= {"weather.site", "weather.refresh"}
        assert not any("-6.16" in (a["detail"] or "") for a in audit)          # coordinates not in the audit log
        up.fail.add("api.open-meteo.com")
        w._mem.clear()
        r = client.post("/api/weather/point", json={"lat": 1.0, "lon": 1.0}).json()     # no data yet: error, no invention
        assert r["open_meteo"]["data"] is None and "503" in r["open_meteo"]["error"] and "items" in r["alerts"]

    with TestClient(app) as viewer:
        assert viewer.get("/api/weather/summary").status_code == 401
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/weather/site").status_code == 200
        assert viewer.get("/api/weather/alerts").status_code == 200
        assert viewer.put("/api/weather/site", json={"name": "X", "lat": 1, "lon": 1}).status_code == 403
        assert viewer.delete("/api/weather/site").status_code == 403
        assert viewer.post("/api/weather/refresh").status_code == 403


def test_tile_paths_are_redacted_from_logs():
    from core.logging_setup import redact
    assert redact('"GET /api/weather/tile/15/26180/16950.png HTTP/1.1" 200') == '"GET /api/weather/tile/* HTTP/1.1" 200'
