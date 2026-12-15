-- More Indonesian news sources (list from the administrator, validated 2026-12-16) and a per-source fallback category:
-- an article that matches no category rule gets the source's own topic (Mongabay -> Lingkungan, Kontan -> Ekonomi)
-- instead of Nasional.
ALTER TABLE news_sources ADD COLUMN default_category TEXT NOT NULL DEFAULT 'Nasional'
    CHECK (default_category IN ('Nasional', 'Politik', 'Ekonomi', 'Bisnis', 'Teknologi', 'Kriminal', 'Hukum',
                                'Internasional', 'Olahraga', 'Hiburan', 'Kesehatan', 'Pendidikan', 'Lingkungan'));

-- feed URLs from the administrator's list; only where nobody changed the default yet
UPDATE news_sources SET url = 'https://news.detik.com/berita/rss', etag = NULL, last_modified = NULL
 WHERE key = 'detik' AND url = 'https://news.detik.com/rss';
UPDATE news_sources SET url = 'https://republika.co.id/rss', etag = NULL, last_modified = NULL
 WHERE key = 'republika' AND url = 'https://www.republika.co.id/rss';

INSERT OR IGNORE INTO news_sources (key, name, url, homepage, enabled, note, status, default_category) VALUES
 ('rri',      'RRI',           'https://www.rri.co.id/rss',                                 'https://www.rri.co.id',      1, NULL, 'pending', 'Nasional'),
 ('voi',      'VOI',           'https://www.voi.id/rss',                                    'https://www.voi.id',         1, NULL, 'pending', 'Nasional'),
 ('cna',      'CNA Indonesia', 'https://www.cna.id/api/v1/rss-outbound-feed?_format=xml',   'https://www.cna.id',         1, NULL, 'pending', 'Nasional'),
 ('mongabay', 'Mongabay',      'https://www.mongabay.co.id/feed',                           'https://www.mongabay.co.id', 1, NULL, 'pending', 'Lingkungan'),
 ('kontan',   'Kontan',        'https://nasional.kontan.co.id/rss',                         'https://www.kontan.co.id',   1,
  'www.kontan.co.id/rss mengembalikan halaman HTML (diuji 16-12-2026); dipakai feed rubrik nasional.kontan.co.id/rss.', 'pending', 'Ekonomi');
