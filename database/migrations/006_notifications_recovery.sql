-- Tahap 12: notification engine, external delivery, auto recovery.

-- LAN devices the administrator has confirmed as known ("Perangkat tidak dikenal" alerts skip these).
ALTER TABLE devices ADD COLUMN is_known INTEGER NOT NULL DEFAULT 0 CHECK (is_known IN (0,1));
ALTER TABLE devices ADD COLUMN known_at REAL;

-- Repeated alerts with the same dedup_key inside the cool-down are folded into one row.
ALTER TABLE notifications ADD COLUMN detail TEXT NOT NULL DEFAULT '{}';
ALTER TABLE notifications ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE notifications ADD COLUMN last_ts REAL;
ALTER TABLE notifications ADD COLUMN read_by INTEGER REFERENCES users(id) ON DELETE SET NULL;
UPDATE notifications SET last_ts = ts WHERE last_ts IS NULL;
CREATE INDEX idx_notifications_category ON notifications(category, ts);

CREATE TABLE notification_deliveries (
    id              INTEGER PRIMARY KEY,
    notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    channel         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt    REAL NOT NULL,
    last_error      TEXT,
    created_at      REAL NOT NULL,
    sent_at         REAL
);
CREATE INDEX idx_deliveries_pending ON notification_deliveries(status, next_attempt);
CREATE INDEX idx_deliveries_created ON notification_deliveries(created_at);

CREATE TABLE recovery_events (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    target  TEXT NOT NULL,
    action  TEXT NOT NULL,
    result  TEXT NOT NULL CHECK (result IN ('ok','failed','skipped','gave_up','detected','recovered')),
    attempt INTEGER,
    detail  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_recovery_events_ts ON recovery_events(ts);
