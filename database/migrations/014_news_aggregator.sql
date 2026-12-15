-- NEXUS Indonesia News Aggregator: RSS sources and the headlines collected from them.
-- Only the title, a short summary (max ~280 characters), the category, the publication time and the link to the
-- original article are stored: never the full article. Sources and URLs are managed in the dashboard (Berita -> Sumber).

CREATE TABLE news_sources (
    key                  TEXT PRIMARY KEY CHECK (key GLOB '[a-z0-9]*' AND length(key) BETWEEN 2 AND 32),
    name                 TEXT NOT NULL,
    url                  TEXT NOT NULL DEFAULT '',          -- RSS/Atom feed; '' = no feed configured yet
    homepage             TEXT,
    enabled              INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    note                 TEXT,                              -- why a source has no working default feed
    status               TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'online', 'offline', 'disabled', 'no_url')),
    last_attempt         REAL,
    last_success         REAL,
    last_error           TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    items_last           INTEGER NOT NULL DEFAULT 0,        -- items in the feed at the last successful fetch
    items_new_last       INTEGER NOT NULL DEFAULT 0,        -- of which new
    items_total          INTEGER NOT NULL DEFAULT 0,        -- new items collected since the source was added
    response_ms          REAL,
    etag                 TEXT,                              -- conditional GET: unchanged feeds cost ~nothing
    last_modified        TEXT,
    updated_at           REAL
);

CREATE TABLE news_items (
    id           INTEGER PRIMARY KEY,
    source_key   TEXT NOT NULL REFERENCES news_sources(key) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    url_hash     TEXT NOT NULL UNIQUE,                      -- normalised article URL: one row per article
    title        TEXT NOT NULL,
    summary      TEXT,
    category     TEXT NOT NULL,
    breaking     INTEGER NOT NULL DEFAULT 0 CHECK (breaking IN (0, 1)),   -- marked breaking by the publisher
    published_at REAL NOT NULL,
    fetched_at   REAL NOT NULL
);
CREATE INDEX idx_news_items_published ON news_items(published_at DESC);
CREATE INDEX idx_news_items_category ON news_items(category, published_at DESC);
CREATE INDEX idx_news_items_source ON news_items(source_key, published_at DESC);
CREATE INDEX idx_news_items_title ON news_items(source_key, title);

-- Default sources (validated 2026-12-16). Kompas.com publishes no public RSS feed: it stays off until an
-- administrator enters a feed URL. Tribunnews answers automated requests with HTTP 403: it is kept with its known
-- feed URL so the dashboard shows the real status.
INSERT INTO news_sources (key, name, url, homepage, enabled, note, status) VALUES
 ('antara',    'ANTARA News',     'https://www.antaranews.com/rss/terkini.xml', 'https://www.antaranews.com', 1, NULL, 'pending'),
 ('detik',     'Detikcom',        'https://news.detik.com/rss',                  'https://www.detik.com',      1, NULL, 'pending'),
 ('kompas',    'Kompas.com',      '',                                            'https://www.kompas.com',     0,
  'Kompas.com tidak menyediakan RSS publik yang aktif (diuji 16-12-2026: semua alamat 404). Isi URL feed bila tersedia.', 'no_url'),
 ('cnn',       'CNN Indonesia',   'https://www.cnnindonesia.com/rss',            'https://www.cnnindonesia.com', 1, NULL, 'pending'),
 ('tempo',     'Tempo.co',        'https://rss.tempo.co/nasional',               'https://www.tempo.co',       1, NULL, 'pending'),
 ('cnbc',      'CNBC Indonesia',  'https://www.cnbcindonesia.com/news/rss',      'https://www.cnbcindonesia.com', 1, NULL, 'pending'),
 ('republika', 'Republika',       'https://www.republika.co.id/rss',             'https://www.republika.co.id', 1, NULL, 'pending'),
 ('liputan6',  'Liputan6',        'https://feed.liputan6.com/rss/news',          'https://www.liputan6.com',   1, NULL, 'pending'),
 ('kumparan',  'Kumparan',        'https://lapi.kumparan.com/v2.0/rss/',         'https://kumparan.com',       1, NULL, 'pending'),
 ('tribun',    'Tribunnews',      'https://www.tribunnews.com/rss',              'https://www.tribunnews.com', 1,
  'Tribunnews menolak permintaan otomatis dari server ini (HTTP 403, diuji 16-12-2026).', 'pending');
