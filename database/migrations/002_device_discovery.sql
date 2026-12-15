-- Extra discovery attributes for devices.
ALTER TABLE devices ADD COLUMN ipv6 TEXT;
ALTER TABLE devices ADD COLUMN interface TEXT;
ALTER TABLE devices ADD COLUMN mac_random INTEGER NOT NULL DEFAULT 0 CHECK (mac_random IN (0,1));
ALTER TABLE devices ADD COLUMN open_ports TEXT;            -- JSON array, from TCP connect probes
ALTER TABLE devices ADD COLUMN ports_checked_at REAL;
ALTER TABLE devices ADD COLUMN category_reason TEXT;       -- why the auto-classifier chose the category
ALTER TABLE devices ADD COLUMN ttl INTEGER;                -- ICMP reply TTL (basis of os_guess)
ALTER TABLE devices ADD COLUMN miss_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN is_self INTEGER NOT NULL DEFAULT 0 CHECK (is_self IN (0,1));
ALTER TABLE devices ADD COLUMN hostname_checked_at REAL;

CREATE INDEX idx_devices_first_seen ON devices(first_seen);
CREATE INDEX idx_devices_last_seen ON devices(last_seen);
