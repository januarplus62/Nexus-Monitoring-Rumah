-- Automatic "known" marking: a device that stays online without a single disconnect for N days (network.known_after_days,
-- default 3) becomes known automatically. New devices remain "not known".
--   online_since  start of the current uninterrupted online period (NULL while offline / status not online)
--   known_source  NULL = no decision yet (auto promotion allowed), 'auto' = promoted by NEXUS,
--                 'manual' = set by an administrator (known or not known) - never overridden automatically
ALTER TABLE devices ADD COLUMN online_since REAL;
ALTER TABLE devices ADD COLUMN known_source TEXT CHECK (known_source IS NULL OR known_source IN ('auto', 'manual'));

-- devices already known were marked by an administrator
UPDATE devices SET known_source = 'manual' WHERE is_known = 1;

-- devices an administrator explicitly un-marked keep that decision
UPDATE devices SET known_source = 'manual'
 WHERE is_known = 0 AND EXISTS (SELECT 1 FROM device_history h WHERE h.device_id = devices.id AND h.event = 'updated'
                                  AND json_valid(h.detail) AND json_extract(h.detail, '$.is_known') = 0);

-- current uninterrupted online period: last time the device came online (or was first seen); if that history was
-- already purged by retention the device has been online at least since it was first seen
UPDATE devices
   SET online_since = COALESCE((SELECT MAX(h.ts) FROM device_history h
                                 WHERE h.device_id = devices.id AND h.event IN ('new', 'online')), first_seen)
 WHERE status = 'online';
