-- Camera uptime per 30-minute slot (UTC-aligned), rolled up incrementally from camera_history so that 30/90-day
-- uptime views do not rescan millions of health-check rows. Seconds per state; unknown = 1800 - the rest.
-- starts = offline runs that began in the slot.
CREATE TABLE camera_uptime_slots (
    camera_id  INTEGER NOT NULL REFERENCES cameras(id) ON DELETE CASCADE,
    slot       REAL NOT NULL,
    online_s   REAL NOT NULL DEFAULT 0,
    degraded_s REAL NOT NULL DEFAULT 0,
    offline_s  REAL NOT NULL DEFAULT 0,
    starts     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (camera_id, slot)
);
CREATE INDEX idx_camera_uptime_slots_slot ON camera_uptime_slots(slot);
