"""News aggregator: feed parsing, safety, categories, de-duplication, source status, API and permissions.

No test touches the internet: feeds are served by httpx.MockTransport and host resolution is skipped
(resolve=False), except the explicit private-address test which only resolves localhost names.
"""
from __future__ import annotations

import asyncio
import time
from email.utils import formatdate

import httpx
import pytest
from fastapi.testclient import TestClient

from database.database import Database
from news import feeds
from news.aggregator import NewsAggregator, NewsError
from news.feeds import FeedError, categorize, parse_feed
from tests.conftest import login

NOW = time.time()


def rss(items, channel="Portal Uji") -> bytes:
    out = [f'<?xml version="1.0" encoding="utf-8"?><rss version="2.0" '
           f'xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>{channel}</title>']
    for it in items:
        cats = "".join(f"<category>{c}</category>" for c in it.get("cats", []))
        out.append(f"<item><title>{it['title']}</title><link>{it['link']}</link>"
                   f"<description><![CDATA[{it.get('desc', '')}]]></description>{cats}"
                   f"<pubDate>{formatdate(it.get('ts', NOW - 60), localtime=True)}</pubDate></item>")
    out.append("</channel></rss>")
    return "".join(out).encode()


def make(tmp_path, handler, clock=None, **kw):
    db = Database(tmp_path / "n.db")
    db.migrate()
    db.execute("UPDATE news_sources SET enabled = 0")
    db.execute("UPDATE news_sources SET enabled = 1, url = 'https://feed.test/' || key, status = 'pending'"
               " WHERE key IN ('antara', 'detik', 'tribun')")
    agg = NewsAggregator(db, interval=600, transport=httpx.MockTransport(handler), resolve=False,
                         clock=clock or time.time, **kw)
    return db, agg


# ------------------------------------------------------------------ parsing
def test_parse_rss_strips_html_and_keeps_only_a_short_summary():
    body = rss([{"title": "Judul &amp; Berita", "link": "https://portal.test/berita/1",
                 "desc": '<img src="x.jpg"><p>Ringkasan <b>penting</b>.</p>' + " kata" * 200}])
    [it] = parse_feed(body)
    assert it.title == "Judul & Berita" and it.url == "https://portal.test/berita/1"
    assert it.summary.startswith("Ringkasan penting.") and len(it.summary) <= feeds.SUMMARY_MAX + 1
    assert it.summary.endswith("…") and "<" not in it.summary
    assert abs(it.published - (NOW - 60)) < 2


def test_parse_uses_article_text_when_description_is_only_an_image():
    body = (b'<rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><item><title>A</title>'
            b'<link>https://p.test/a</link><description><![CDATA[<img src="a.jpg">]]></description>'
            b'<content:encoded><![CDATA[<p>Isi singkat artikel yang cukup panjang untuk ringkasan berita.</p>]]>'
            b'</content:encoded></item></channel></rss>')
    assert parse_feed(body)[0].summary.startswith("Isi singkat artikel")


def test_parse_atom_and_relative_links():
    body = (b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Atom satu</title>'
            b'<link rel="alternate" href="/read/1"/><summary>Ringkas</summary>'
            b'<updated>2026-12-16T01:00:00+07:00</updated></entry></feed>')
    [it] = parse_feed(body, "https://atom.test/feed")
    assert it.url == "https://atom.test/read/1" and it.summary == "Ringkas"
    assert it.published == pytest.approx(1797357600.0)


def test_parse_rejects_entities_html_and_unsafe_links():
    with pytest.raises(FeedError, match="ENTITY"):
        parse_feed(b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel></channel></rss>')
    with pytest.raises(FeedError, match="HTML"):
        parse_feed(b"<!DOCTYPE html><html><body><p>404<br></body></html>")
    with pytest.raises(FeedError, match="format"):
        parse_feed(b"<urlset></urlset>")
    items = parse_feed(rss([{"title": "js", "link": "javascript:alert(1)"},
                            {"title": "ftp", "link": "ftp://x.test/a"},
                            {"title": "cred", "link": "https://u:p@x.test/a"},
                            {"title": "ok", "link": "https://x.test/a"}]))
    assert [i.title for i in items] == ["ok"]


def test_breaking_marker_is_recognised_and_removed_from_the_title():
    [a, b] = parse_feed(rss([{"title": "BREAKING NEWS: Gempa M6 guncang Banten", "link": "https://x.test/1"},
                             {"title": "Berita biasa", "link": "https://x.test/2", "cats": ["Breaking News"]}]))
    assert a.breaking and a.title == "Gempa M6 guncang Banten"
    assert b.breaking


@pytest.mark.parametrize("title,link,cats,expected", [
    ("Apa saja", "https://sport.detik.com/sepakbola/d-1/apa", [], "Olahraga"),
    ("Apa saja", "https://finance.detik.com/berita/d-1/apa", [], "Ekonomi"),
    ("Apa saja", "https://www.cnnindonesia.com/gaya-hidup/2026-1/apa", [], "Hiburan"),
    ("Apa saja", "https://www.cnnindonesia.com/teknologi/2026-1/apa", [], "Teknologi"),
    ("Apa saja", "https://x.test/a", ["Politik"], "Politik"),
    ("KPK tetapkan bupati tersangka korupsi", "https://x.test/berita/1", [], "Hukum"),
    ("Polisi tangkap begal di Bekasi", "https://x.test/berita/2", [], "Kriminal"),
    ("Banjir rendam 35 rumah di Bogor", "https://x.test/berita/3", [], "Lingkungan"),
    ("Timnas menang di Piala AFF", "https://x.test/berita/4", [], "Olahraga"),
    ("Rupiah menguat, IHSG naik", "https://x.test/berita/5", [], "Ekonomi"),
    ("Mahasiswa raih beasiswa", "https://x.test/berita/6", [], "Pendidikan"),
    ("Kasus DBD meningkat, rumah sakit penuh", "https://x.test/berita/7", [], "Kesehatan"),
    ("Pemerintah resmikan jembatan", "https://x.test/berita/8", [], "Nasional"),
    # words in the article slug never decide the category
    ("Pemerintah resmikan jembatan", "https://x.test/berita/teknologi-jembatan-sport", [], "Nasional"),
])
def test_categories(title, link, cats, expected):
    assert categorize(feeds.Item(title=title, url=link, summary="", published=None, tags=cats)) == expected


def test_normalized_url_ignores_tracking_and_fragments():
    assert feeds.url_hash("https://X.test/a/?utm_source=rss#top") == feeds.url_hash("https://x.test/a")
    assert feeds.url_hash("https://x.test/a?id=1") != feeds.url_hash("https://x.test/a?id=2")


def test_url_validation_and_private_hosts():
    for bad in ("ftp://x.test/rss", "javascript:alert(1)", "https://", "https://u:p@x.test/rss", "https://x.test/a b"):
        with pytest.raises(FeedError):
            feeds.check_url(bad)
    with pytest.raises(FeedError, match="lokal"):
        asyncio.run(feeds.check_public_host("http://localhost/rss"))
    with pytest.raises(FeedError, match="lokal"):
        asyncio.run(feeds.check_public_host("http://192.168.1.1/rss"))
    with pytest.raises(FeedError, match="lokal"):
        asyncio.run(feeds.check_public_host("http://[::ffff:127.0.0.1]/rss"))


def test_fetch_follows_redirects_checks_size_and_status():
    def handler(req):
        if req.url.path == "/old":
            return httpx.Response(301, headers={"location": "/new"})
        if req.url.path == "/new":
            return httpx.Response(200, content=b"<rss/>", headers={"etag": '"v1"'})
        if req.url.path == "/loop":
            return httpx.Response(302, headers={"location": "/loop"})
        if req.url.path == "/big":
            return httpx.Response(200, content=b"x" * (feeds.MAX_BYTES + 10))
        if req.url.path == "/evil":
            return httpx.Response(302, headers={"location": "file:///etc/passwd"})
        return httpx.Response(403)
    t = httpx.MockTransport(handler)
    r = asyncio.run(feeds.fetch("https://f.test/old", transport=t, resolve=False))
    assert r.status == 200 and r.etag == '"v1"' and r.final_url == "https://f.test/new"
    for path, msg in (("/loop", "redirect"), ("/big", "terlalu besar"), ("/evil", "http"), ("/x", "HTTP 403")):
        with pytest.raises(FeedError, match=msg):
            asyncio.run(feeds.fetch("https://f.test" + path, transport=t, resolve=False))


# ------------------------------------------------------------------ aggregator
def test_cycle_stores_dedupes_and_keeps_other_sources_running(tmp_path):
    calls = []

    def handler(req):
        calls.append(req.url.path)
        if req.url.path == "/tribun":
            return httpx.Response(403, text="<html>forbidden</html>")
        if req.url.path == "/antara":
            return httpx.Response(200, content=rss([
                {"title": "Berita A1", "link": "https://antara.test/a1?utm_source=rss", "ts": NOW - 300},
                {"title": "Berita A2", "link": "https://antara.test/a2", "ts": NOW - 100},
                {"title": "Berita lama", "link": "https://antara.test/old", "ts": NOW - 30 * 86400}]),
                headers={"etag": '"a"'})
        return httpx.Response(200, content=rss([
            {"title": "Berita D1", "link": "https://detik.test/d1", "ts": NOW - 200},
            {"title": "Berita A1 juga di detik", "link": "https://antara.test/a1", "ts": NOW - 50}]))
    db, agg = make(tmp_path, handler)
    res = asyncio.run(agg.cycle())
    assert res["fetched"] == 3 and res["new"] == 3                    # old item dropped, a1 counted once
    items = agg.list_items()["items"]
    # the same article (a1, also in detik's feed) is stored once, by whichever feed arrived first (fetched in parallel)
    assert [i["url"] for i in items].count("https://antara.test/a1?utm_source=rss") + \
        [i["url"] for i in items].count("https://antara.test/a1") == 1
    assert [i["published_at"] for i in items] == sorted((i["published_at"] for i in items), reverse=True)
    a2 = next(i for i in items if i["title"] == "Berita A2")
    assert a2["source_name"] == "ANTARA News" and a2["breaking"]                     # < 60 min old
    src = {s["key"]: s for s in agg.sources()}
    assert src["antara"]["status"] == "online" and src["antara"]["items_last"] == 3
    assert src["antara"]["stored"] + src["detik"]["stored"] == 3
    assert src["tribun"]["status"] == "offline" and "403" in src["tribun"]["last_error"]
    assert src["kompas"]["status"] == "disabled" and src["kompas"]["url"] == ""
    # second run: nothing is due yet
    calls.clear()
    assert asyncio.run(agg.cycle())["fetched"] == 0 and calls == []
    # forced: the same items are not stored twice
    res = asyncio.run(agg.cycle(force=True))
    assert res["new"] == 0 and db.query_one("SELECT COUNT(*) n FROM news_items")["n"] == 3


def test_conditional_get_backoff_and_recovery(tmp_path):
    t = [NOW]
    state = {"fail": False}

    def handler(req):
        if req.url.path == "/antara":
            if req.headers.get("if-none-match") == '"a"':
                return httpx.Response(304)
            return httpx.Response(200, content=rss([{"title": "A", "link": "https://a.test/1"}]), headers={"etag": '"a"'})
        if state["fail"]:
            raise httpx.ConnectError("no route")
        return httpx.Response(200, content=rss([{"title": "D", "link": "https://d.test/1"}]))
    db, agg = make(tmp_path, handler, clock=lambda: t[0])
    asyncio.run(agg.cycle())
    t[0] += 600
    state["fail"] = True
    res = {r["key"]: r for r in asyncio.run(agg.cycle())["results"]}
    assert res["antara"].get("not_modified") and res["detik"]["ok"] is False
    src = {s["key"]: s for s in agg.sources()}
    assert src["antara"]["status"] == "online" and src["antara"]["items_last"] == 1
    assert src["detik"]["status"] == "offline" and "ConnectError" in src["detik"]["last_error"]
    # backoff: a failed source waits 2x the interval
    t[0] += 600
    assert "detik" not in {r["key"] for r in asyncio.run(agg.cycle())["results"]}
    t[0] += 600
    state["fail"] = False
    assert "detik" in {r["key"] for r in asyncio.run(agg.cycle())["results"]}
    assert {s["key"]: s for s in agg.sources()}["detik"]["status"] == "online"


def test_filters_breaking_window_and_retention(tmp_path):
    def handler(req):
        return httpx.Response(200, content=rss([
            {"title": "Timnas juara Piala AFF", "link": f"https://{req.url.path[1:]}.test/1", "ts": NOW - 7200},
            {"title": "KPK periksa saksi korupsi", "link": f"https://{req.url.path[1:]}.test/2", "ts": NOW - 120}]))
    db, agg = make(tmp_path, handler)
    asyncio.run(agg.cycle())
    assert {i["category"] for i in agg.list_items(category="Olahraga")["items"]} == {"Olahraga"}
    assert len(agg.list_items(category="Breaking News")["items"]) == 3        # the 2-minute-old ones
    assert {i["source"] for i in agg.list_items(source="detik")["items"]} == {"detik"}
    assert [i["title"] for i in agg.list_items(q="kpk", source="antara")["items"]] == ["KPK periksa saksi korupsi"]
    assert agg.list_items(q="100%_")["items"] == []                          # LIKE wildcards are escaped
    page = agg.list_items(limit=2)
    assert page["more"] and len(agg.list_items(limit=2, before=page["next_before"])["items"]) >= 2
    with pytest.raises(NewsError):
        agg.list_items(category="Gosip")
    tick = agg.ticker()
    assert tick["breaking"] == 3 and all(i["breaking"] for i in tick["items"][:3])
    counts = agg.counts()
    assert counts["total"] == 6 and counts["by_category"]["Breaking News"] == 3
    # retention
    agg.clock = lambda: NOW + 8 * 86400
    assert agg.purge() == 6


def test_update_and_test_source(tmp_path):
    def handler(req):
        if req.url.host == "new.test":
            return httpx.Response(200, content=rss([{"title": "Kompas 1", "link": "https://kompas.test/1"}]))
        return httpx.Response(200, content=b"<html><body>bukan rss</body></html>")
    db, agg = make(tmp_path, handler)
    with pytest.raises(NewsError, match="URL"):
        agg.update_source("kompas", {"enabled": True})
    with pytest.raises(FeedError):
        agg.update_source("kompas", {"url": "javascript:alert(1)"})
    with pytest.raises(NewsError, match="unknown"):
        agg.update_source("kompas", {"name": "x"})
    with pytest.raises(KeyError):
        agg.update_source("nope", {"enabled": False})
    s = agg.update_source("kompas", {"url": " https://new.test/rss ", "enabled": True})
    assert s["url"] == "https://new.test/rss" and s["enabled"] and s["status"] == "pending"
    r = asyncio.run(agg.test_source("kompas"))
    assert r["ok"] and r["new"] == 1 and r["source"]["status"] == "online"
    with pytest.raises(NewsError, match="tunggu"):
        asyncio.run(agg.test_source("kompas"))
    # a test of a disabled source reports the error but leaves it disabled
    r = asyncio.run(agg.test_source("detik"))
    assert not r["ok"] and "HTML" in r["error"]
    agg.update_source("detik", {"enabled": False})
    agg._tested.clear()
    r = asyncio.run(agg.test_source("detik"))
    assert r["source"]["status"] == "disabled"
    assert agg.update_source("kompas", {"enabled": False})["status"] == "disabled"


def test_api_permissions_and_audit(settings):
    from app import create_app
    app = create_app(settings)

    def handler(req):
        return httpx.Response(200, content=rss([{"title": f"Berita {req.url.path}", "link": f"https://x.test{req.url.path}"}]))
    with TestClient(app) as client:
        login(client, app)
        news = app.state.news
        assert not news.enabled and not app.state.engine.scheduler.has_job("news_fetch")
        news.transport, news.resolve = httpx.MockTransport(handler), False
        assert client.get("/api/news/status").json()["sources"] == 15
        r = client.put("/api/news/sources/kompas", json={"url": "https://kompas.test/rss", "enabled": True})
        assert r.status_code == 200 and r.json()["status"] == "pending"
        assert client.put("/api/news/sources/kompas", json={"url": "ftp://x"}).status_code == 400
        assert client.put("/api/news/sources/zzz", json={"enabled": False}).status_code == 404
        r = client.post("/api/news/sources/kompas/test")
        assert r.status_code == 200 and r.json()["ok"]
        assert client.post("/api/news/sources/kompas/test").status_code == 429
        r = client.post("/api/news/refresh")
        assert r.status_code == 200 and r.json()["fetched"] == 15   # every enabled source with a URL (kompas now too)
        items = client.get("/api/news/items", params={"source": "kompas"}).json()["items"]
        assert items and items[0]["source_name"] == "Kompas.com"
        assert client.get("/api/news/items", params={"category": "Gosip"}).status_code == 400
        assert client.get("/api/news/ticker").json()["items"]
        acts = [r["action"] for r in app.state.engine.db.query("SELECT action FROM audit_logs WHERE action LIKE 'news.%'")]
        assert acts.count("news.source") == 2 and "news.test" in acts and "news.refresh" in acts

    with TestClient(app) as viewer:
        assert viewer.get("/api/news/items").status_code == 401
        login(viewer, app, username="viewer1", role="viewer")
        assert viewer.get("/api/news/items").status_code == 200
        assert viewer.get("/api/news/sources").status_code == 200
        assert viewer.put("/api/news/sources/kompas", json={"enabled": False}).status_code == 403
        assert viewer.post("/api/news/sources/kompas/test").status_code == 403
        assert viewer.post("/api/news/refresh").status_code == 403


def test_indonesian_dates_and_source_default_category(tmp_path):
    assert feeds.parse_date("15 Des 2026 11:33:15 +0000") == feeds.parse_date("Tue, 15 Dec 2026 11:33:15 +0000")
    assert feeds.parse_date("Selasa, 15 Des 2026 11:33:15 +0700") == feeds.parse_date("Tue, 15 Dec 2026 04:33:15 +0000")
    assert feeds.parse_date("1 Mei 2026 08:00:00 +0700") and feeds.parse_date("3 Agu 2026 08:00:00 +0700")
    plain_item = feeds.Item(title="Diplomasi buntu di konferensi", url="https://m.test/2026/12/x/", summary="", published=None)
    assert categorize(plain_item) == "Nasional" and categorize(plain_item, "Lingkungan") == "Lingkungan"
    assert categorize(plain_item, "Breaking News") == "Nasional"          # never a view as a stored category
    sport = feeds.Item(title="Timnas menang", url="https://m.test/x", summary="", published=None)
    assert categorize(sport, "Lingkungan") == "Olahraga"                  # a matching rule still wins

    def handler(req):
        return httpx.Response(200, content=rss([{"title": "Cerita masyarakat adat", "link": f"https://{req.url.path[1:]}.test/1"}]))
    db, agg = make(tmp_path, handler)
    db.execute("UPDATE news_sources SET enabled = 1, url = 'https://feed.test/mongabay' WHERE key = 'mongabay'")
    asyncio.run(agg.cycle())
    cats = {r["source_key"]: r["category"] for r in db.query("SELECT source_key, category FROM news_items")}
    assert cats["mongabay"] == "Lingkungan" and cats["antara"] == "Nasional"


def test_migration_sources_from_admin_list(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    src = {r["key"]: r for r in db.query("SELECT key, url, enabled, default_category FROM news_sources")}
    assert len(src) == 15
    assert src["detik"]["url"] == "https://news.detik.com/berita/rss"
    assert src["republika"]["url"] == "https://republika.co.id/rss"
    assert src["kontan"]["url"] == "https://nasional.kontan.co.id/rss" and src["kontan"]["default_category"] == "Ekonomi"
    assert src["mongabay"]["default_category"] == "Lingkungan" and src["rri"]["enabled"] and src["cna"]["enabled"]
