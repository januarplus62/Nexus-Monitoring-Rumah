"""NEXUS Indonesia News Aggregator: polls the RSS feeds of Indonesian news portals in the background.

* Each enabled source is fetched every `interval` seconds (config news.interval_minutes, 5-60, default 10), with
  a conditional GET (an unchanged feed costs one tiny request). A failing source backs off (x2 per failure, at most
  x6) and never stops the others; at most PARALLEL feeds are fetched at a time.
* New articles are stored once (normalised URL hash; also the same title from the same source); the newest first.
* Status per source: online / offline (with the error) / disabled / no_url, last attempt and success, counts.
* Retention: items older than retention_days (default 7) and beyond MAX_ROWS are deleted.
* Engine events: news.updated {new, sources} when new headlines arrived (the dashboard ticker refreshes).
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Callable

from news import feeds
from news.feeds import CATEGORIES, FeedError

log = logging.getLogger("nexus.news")

PARALLEL = 3
MAX_ROWS = 6000
MAX_BACKOFF = 6
TEST_GAP_S = 20.0           # manual "test now" at most every 20 s per source
FUTURE_SLACK = 600          # a publication time more than 10 min in the future is clamped to the fetch time
STATUSES = ("pending", "online", "offline", "disabled", "no_url")
# SQL text below is built only from these constant columns and fixed clauses; values are always bound (nosec B608)
SOURCE_COLS = ("key, name, url, homepage, enabled, note, status, last_attempt, last_success, last_error, "
               "consecutive_failures, items_last, items_new_last, items_total, response_ms, updated_at, default_category")


class NewsError(ValueError):
    pass


class NewsAggregator:
    name = "news"

    def __init__(self, db, interval: float = 600.0, retention_days: int = 7, breaking_minutes: int = 60,
                 enabled: bool = True, transport=None, resolve: bool = True, clock: Callable[[], float] = time.time,
                 audit: Callable[..., Any] | None = None) -> None:
        self.db = db
        self.interval = float(interval)
        self.retention = retention_days * 86400.0
        self.breaking_s = breaking_minutes * 60.0
        self.enabled = enabled
        self.transport = transport
        self.resolve = resolve
        self.clock = clock
        self.audit = audit
        self.engine = None
        self._lock = asyncio.Lock()
        self._tested: dict[str, float] = {}
        self.last_cycle: float | None = None
        self.last_new: float | None = None

    # ------------------------------------------------------------ lifecycle
    async def start(self, engine) -> None:
        self.engine = engine
        if self.enabled and not engine.scheduler.has_job("news_fetch"):
            # every minute: fetch whichever sources are due (each on its own interval / backoff)
            engine.scheduler.add_job("news_fetch", self.cycle, interval=60, timeout=180)

    async def stop(self) -> None:
        pass

    # ------------------------------------------------------------ fetching
    def _due(self, now: float) -> list[dict[str, Any]]:
        rows = self.db.query(f"SELECT {SOURCE_COLS} FROM news_sources WHERE enabled = 1 AND url != '' ORDER BY key")  # nosec B608
        due = []
        for r in rows:
            wait = self.interval * min(2 ** r["consecutive_failures"], MAX_BACKOFF) if r["consecutive_failures"] else self.interval
            if r["last_attempt"] is None or now - r["last_attempt"] >= wait - 5:
                due.append(r)
        return due

    async def cycle(self, force: bool = False) -> dict[str, Any]:
        """Fetch every due source (all enabled ones when force). Returns a summary."""
        async with self._lock:
            now = self.clock()
            await asyncio.to_thread(self.purge, now)
            if force:
                srcs = await asyncio.to_thread(self.db.query,
                                               f"SELECT {SOURCE_COLS} FROM news_sources WHERE enabled = 1 AND url != ''")  # nosec B608
            else:
                srcs = await asyncio.to_thread(self._due, now)
            gate = asyncio.Semaphore(PARALLEL)

            async def one(src):
                async with gate:
                    return await self.fetch_source(src)
            results = await asyncio.gather(*(one(s) for s in srcs))
            self.last_cycle = self.clock()
            new = sum(r.get("new", 0) for r in results)
            if new:
                self.last_new = self.clock()
                if self.engine:
                    await self.engine.events.publish("news.updated", {
                        "new": new, "sources": [r["key"] for r in results if r.get("new")]})
            return {"fetched": len(results), "new": new, "results": results}

    async def fetch_source(self, src: dict[str, Any]) -> dict[str, Any]:
        key, now = src["key"], self.clock()
        etag, lm = await asyncio.to_thread(self._validators, key, src["url"])
        try:
            res = await feeds.fetch(src["url"], etag, lm, transport=self.transport, resolve=self.resolve)
            if res.not_modified:
                await asyncio.to_thread(self._mark_ok, key, now, None, 0, res.ms, res.etag, res.last_modified)
                return {"key": key, "ok": True, "new": 0, "items": None, "not_modified": True}
            items = feeds.parse_feed(res.body, res.final_url)
            if not items:
                raise FeedError("feed valid tetapi tidak berisi berita")
            new = await asyncio.to_thread(self._store, key, items, now, src.get("default_category") or "Nasional")
            await asyncio.to_thread(self._mark_ok, key, now, len(items), res.ms, new, res.etag, res.last_modified)
            if src.get("status") == "offline":
                log.info("news source %s is back online (%d items, %d new)", key, len(items), new)
            return {"key": key, "ok": True, "new": new, "items": len(items)}
        except (FeedError, OSError, ValueError) as exc:
            msg = str(exc)[:300] or type(exc).__name__
            await asyncio.to_thread(self._mark_failed, key, now, msg)
            if src.get("status") != "offline" or src.get("last_error") != msg:      # log state changes, not every retry
                log.warning("news source %s failed: %s", key, msg)
            return {"key": key, "ok": False, "new": 0, "error": msg}

    def _validators(self, key: str, url: str) -> tuple[str | None, str | None]:
        r = self.db.query_one("SELECT etag, last_modified FROM news_sources WHERE key = ? AND url = ?", (key, url))
        return (r["etag"], r["last_modified"]) if r else (None, None)

    def _mark_ok(self, key, now, items, ms, new, etag, lm) -> None:
        # items None = 304 Not Modified (keep the previous count); `new` is 0 for 304
        self.db.execute(
            "UPDATE news_sources SET status = 'online', last_attempt = ?, last_success = ?, last_error = NULL,"
            " consecutive_failures = 0, items_last = COALESCE(?, items_last), items_new_last = ?,"
            " items_total = items_total + ?, response_ms = ?, etag = ?, last_modified = ?, updated_at = ? WHERE key = ?",
            (now, now, items, new or 0, new or 0, ms, etag, lm, now, key))

    def _mark_failed(self, key, now, msg) -> None:
        self.db.execute("UPDATE news_sources SET status = 'offline', last_attempt = ?, last_error = ?,"
                        " consecutive_failures = consecutive_failures + 1, updated_at = ? WHERE key = ?",
                        (now, msg, now, key))

    def _store(self, key: str, items: list[feeds.Item], now: float, default: str = "Nasional") -> int:
        new = 0
        with self.db.transaction() as c:
            for it in items:
                pub = it.published if it.published and it.published <= now + FUTURE_SLACK else now
                if now - pub > self.retention:
                    continue
                h = feeds.url_hash(it.url)
                if c.execute("SELECT 1 FROM news_items WHERE url_hash = ? OR (source_key = ? AND title = ?)",
                             (h, key, it.title)).fetchone():
                    continue
                c.execute("INSERT INTO news_items(source_key, url, url_hash, title, summary, category, breaking,"
                          " published_at, fetched_at) VALUES (?,?,?,?,?,?,?,?,?)",
                          (key, it.url, h, it.title, it.summary or None, feeds.categorize(it, default), int(it.breaking), pub, now))
                new += 1
        return new

    def purge(self, now: float | None = None) -> int:
        now = now or self.clock()
        n = self.db.execute("DELETE FROM news_items WHERE published_at < ?", (now - self.retention,))
        n += self.db.execute("DELETE FROM news_items WHERE id NOT IN (SELECT id FROM news_items"
                             " ORDER BY published_at DESC LIMIT ?)", (MAX_ROWS,))
        return n

    # ------------------------------------------------------------ queries
    def updated_at(self) -> float | None:
        """Last completed check: this run's, else the newest stored success (survives a restart)."""
        if self.last_cycle:
            return self.last_cycle
        r = self.db.query_one("SELECT MAX(last_success) t FROM news_sources")
        return r["t"] if r else None

    def _source_names(self) -> dict[str, str]:
        return {r["key"]: r["name"] for r in self.db.query("SELECT key, name FROM news_sources")}

    def _row(self, r: dict[str, Any], names: dict[str, str], now: float) -> dict[str, Any]:
        return {"id": r["id"], "title": r["title"], "summary": r["summary"], "url": r["url"],
                "source": r["source_key"], "source_name": names.get(r["source_key"], r["source_key"]),
                "category": r["category"], "published_at": r["published_at"],
                "breaking": bool(r["breaking"]) or now - r["published_at"] <= self.breaking_s}

    def list_items(self, category: str | None = None, source: str | None = None, q: str | None = None,
                   limit: int = 50, before: float | None = None) -> dict[str, Any]:
        now = self.clock()
        where, args = [], []
        if category:
            if category not in CATEGORIES:
                raise NewsError(f"kategori tidak dikenal: {category}")
            if category == "Breaking News":
                where.append("(breaking = 1 OR published_at >= ?)")
                args.append(now - self.breaking_s)
            else:
                where.append("category = ?")
                args.append(category)
        if source:
            where.append("source_key = ?")
            args.append(source)
        if q:
            q = q.strip()[:80]
            where.append("(title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
            like = "%" + re.sub(r"([%_\\])", r"\\\1", q) + "%"
            args += [like, like]
        if before:
            where.append("published_at < ?")
            args.append(before)
        sql = ("SELECT id, source_key, url, title, summary, category, breaking, published_at FROM news_items"  # nosec B608
               + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY published_at DESC, id DESC LIMIT ?")
        rows = self.db.query(sql, (*args, max(1, min(int(limit), 200)) + 1))
        names = self._source_names()
        more = len(rows) > limit
        items = [self._row(r, names, now) for r in rows[:limit]]
        return {"items": items, "more": more, "next_before": items[-1]["published_at"] if more and items else None,
                "updated_at": self.updated_at(), "categories": CATEGORIES}

    def ticker(self, limit: int = 30) -> dict[str, Any]:
        """Breaking (marked, or published in the last breaking_minutes) first, filled up with the latest."""
        now = self.clock()
        rows = self.db.query("SELECT id, source_key, url, title, summary, category, breaking, published_at"
                             " FROM news_items ORDER BY published_at DESC, id DESC LIMIT ?", (limit,))
        names = self._source_names()
        items = [self._row(r, names, now) for r in rows]
        items.sort(key=lambda x: (not x["breaking"], -x["published_at"]))
        return {"items": items, "updated_at": self.updated_at(),
                "breaking": sum(1 for i in items if i["breaking"])}

    def counts(self) -> dict[str, Any]:
        now = self.clock()
        by_cat = {r["category"]: r["n"] for r in self.db.query(
            "SELECT category, COUNT(*) n FROM news_items GROUP BY category")}
        by_cat["Breaking News"] = self.db.query_one(
            "SELECT COUNT(*) n FROM news_items WHERE breaking = 1 OR published_at >= ?", (now - self.breaking_s,))["n"]
        return {"total": sum(v for k, v in by_cat.items() if k != "Breaking News"), "by_category": by_cat}

    def sources(self) -> list[dict[str, Any]]:
        rows = self.db.query(f"SELECT {SOURCE_COLS} FROM news_sources ORDER BY name")  # nosec B608
        stored = {r["source_key"]: r["n"] for r in self.db.query(
            "SELECT source_key, COUNT(*) n FROM news_items GROUP BY source_key")}
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            d["status"] = "disabled" if not d["enabled"] else "no_url" if not d["url"] else d["status"]
            d["stored"] = stored.get(d["key"], 0)
            d["next_attempt"] = (None if d["status"] in ("disabled", "no_url") or d["last_attempt"] is None else
                                 d["last_attempt"] + self.interval * (min(2 ** d["consecutive_failures"], MAX_BACKOFF)
                                                                      if d["consecutive_failures"] else 1))
            out.append(d)
        return out

    def status(self) -> dict[str, Any]:
        src = self.sources()
        return {"enabled": self.enabled, "interval_s": self.interval, "retention_days": round(self.retention / 86400),
                "breaking_minutes": round(self.breaking_s / 60), "last_cycle": self.updated_at(), "last_new": self.last_new,
                "online": sum(1 for s in src if s["status"] == "online"),
                "offline": sum(1 for s in src if s["status"] == "offline"),
                "sources": len(src), **self.counts()}

    # ------------------------------------------------------------ administration
    def update_source(self, key: str, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise NewsError("body must be an object")
        unknown = set(raw) - {"url", "enabled"}
        if unknown:
            raise NewsError(f"unknown field(s): {', '.join(sorted(unknown))}")
        cur = self.db.query_one(f"SELECT {SOURCE_COLS} FROM news_sources WHERE key = ?", (key,))  # nosec B608
        if not cur:
            raise KeyError(key)
        url, enabled = cur["url"], bool(cur["enabled"])
        if "url" in raw:
            if not isinstance(raw["url"], str):
                raise NewsError("url must be text")
            url = feeds.check_url(raw["url"]) if raw["url"].strip() else ""
        if "enabled" in raw:
            if not isinstance(raw["enabled"], bool):
                raise NewsError("enabled must be true or false")
            enabled = raw["enabled"]
        if enabled and not url:
            raise NewsError("isi URL feed sebelum mengaktifkan sumber ini")
        changed_url = url != cur["url"]
        status = "disabled" if not enabled else "no_url" if not url else ("pending" if changed_url else cur["status"])
        self.db.execute(
            "UPDATE news_sources SET url = ?, enabled = ?, status = ?, updated_at = ?"  # nosec B608
            + (", etag = NULL, last_modified = NULL, consecutive_failures = 0, last_error = NULL, last_attempt = NULL"
               if changed_url or (enabled and not cur["enabled"]) else "") + " WHERE key = ?",
            (url, int(enabled), status, self.clock(), key))
        return next(s for s in self.sources() if s["key"] == key)

    async def test_source(self, key: str) -> dict[str, Any]:
        """Fetch one source now (the dashboard's 'Uji sekarang'), even when disabled; rate limited."""
        src = await asyncio.to_thread(self.db.query_one, f"SELECT {SOURCE_COLS} FROM news_sources WHERE key = ?", (key,))  # nosec B608
        if not src:
            raise KeyError(key)
        if not src["url"]:
            raise NewsError("sumber ini belum punya URL feed")
        now = self.clock()
        if now - self._tested.get(key, 0) < TEST_GAP_S:
            raise NewsError(f"tunggu {int(TEST_GAP_S - (now - self._tested[key])) + 1} detik sebelum menguji lagi")
        self._tested[key] = now
        # a test never uses the cached validators: it must prove the feed really answers with articles
        await asyncio.to_thread(self.db.execute, "UPDATE news_sources SET etag = NULL, last_modified = NULL WHERE key = ?", (key,))
        async with self._lock:
            res = await self.fetch_source(src)
        if res.get("new") and self.engine:
            await self.engine.events.publish("news.updated", {"new": res["new"], "sources": [key]})
        if not src["enabled"]:          # a test of a disabled source does not switch it on
            await asyncio.to_thread(self.db.execute, "UPDATE news_sources SET status = 'disabled' WHERE key = ?", (key,))
        return {**res, "source": next(s for s in await asyncio.to_thread(self.sources) if s["key"] == key)}
