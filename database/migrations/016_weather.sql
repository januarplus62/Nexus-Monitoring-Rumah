-- NEXUS Live Location & Weather.
--   wilayah        Indonesian region codes (Kepmendagri 2025) loaded from weather/data/wilayah.tsv.gz at start:
--                  the desa/kelurahan code (level 4) is the adm4 BMKG's forecast API expects.
--   weather_cache  last good provider responses for the NEXUS site location only (so a restart shows the last data,
--                  labelled STALE when old). Ad-hoc "my location" lookups from a browser are never written here.
-- The site location itself (name, coordinates, adm4) lives in app_settings 'weather.site' and is only written when an
-- administrator explicitly saves it.
CREATE TABLE wilayah (
    kode   TEXT PRIMARY KEY,
    nama   TEXT NOT NULL,
    level  INTEGER NOT NULL CHECK (level BETWEEN 1 AND 4),
    parent TEXT,
    norm   TEXT NOT NULL            -- lower-case letters/digits only, for name matching
);
CREATE INDEX idx_wilayah_parent ON wilayah(parent);
CREATE INDEX idx_wilayah_norm ON wilayah(level, norm);

CREATE TABLE weather_cache (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL CHECK (json_valid(value)),
    fetched_at REAL NOT NULL
);
