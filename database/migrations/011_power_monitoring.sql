-- Power Monitoring (PLN prepaid electricity). Everything is additive: no existing table is changed except the
-- permission lists of the built-in roles, which gain the two new power permissions.
--
-- Values are never invented: a meter without readings has no balance. Every reading carries its source
-- (manual / device / pln_api), its validity and the time NEXUS received it.

CREATE TABLE electricity_meters (
    id                INTEGER PRIMARY KEY,
    code              TEXT NOT NULL UNIQUE,                 -- internal id shown in the UI, e.g. METER-001
    name              TEXT NOT NULL,                        -- location (Rumah, Kantor, Dapur, ...)
    meter_number_enc  BLOB,                                 -- PLN meter number, encrypted (Cipher, purpose power.meter_number)
    meter_number_hint TEXT,                                 -- masked form for display, e.g. ••••••••1234
    customer_id_enc   BLOB,                                 -- PLN customer id (ID pelanggan), encrypted
    customer_id_hint  TEXT,
    brand             TEXT,
    model             TEXT,
    tariff            TEXT,                                 -- golongan, e.g. R1/1300 VA
    power_va          INTEGER,
    capacity_kwh      REAL,                                 -- optional reference for the remaining-% display
    integration       TEXT NOT NULL DEFAULT 'manual' CHECK (integration IN ('manual', 'reader', 'pln_api')),
    enabled           INTEGER NOT NULL DEFAULT 1,
    notes             TEXT,
    created_at        REAL NOT NULL,
    updated_at        REAL NOT NULL
);

-- Meter reading devices (ESP32, optical heads, RS485/Modbus gateways, MQTT publishers, HTTP endpoints).
-- NEXUS polls them over the LAN (no inbound port is opened). Credentials are encrypted in secret_enc.
CREATE TABLE power_device_registry (
    id                   INTEGER PRIMARY KEY,
    meter_id             INTEGER REFERENCES electricity_meters(id) ON DELETE SET NULL,
    name                 TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('esp32', 'optical', 'rs485', 'modbus', 'mqtt', 'http')),
    transport            TEXT NOT NULL CHECK (transport IN ('http_json', 'modbus_tcp', 'mqtt')),
    config_json          TEXT NOT NULL DEFAULT '{}',
    secret_enc           BLOB,
    poll_interval        INTEGER NOT NULL DEFAULT 60,
    enabled              INTEGER NOT NULL DEFAULT 1,
    status               TEXT NOT NULL DEFAULT 'unknown',   -- unknown | online | error | offline
    last_seen            REAL,                              -- last successful read
    last_attempt         REAL,
    last_error           TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    created_at           REAL NOT NULL,
    updated_at           REAL NOT NULL
);
CREATE INDEX idx_power_devices_meter ON power_device_registry(meter_id);

CREATE TABLE meter_readings (
    id               INTEGER PRIMARY KEY,
    meter_id         INTEGER NOT NULL REFERENCES electricity_meters(id) ON DELETE CASCADE,
    ts               REAL NOT NULL,
    source           TEXT NOT NULL CHECK (source IN ('manual', 'device', 'pln_api')),
    device_id        INTEGER REFERENCES power_device_registry(id) ON DELETE SET NULL,
    remaining_kwh    REAL,                                  -- balance shown by the prepaid meter
    energy_total_kwh REAL,                                  -- cumulative counter of a (sub-)meter
    power_w          REAL,
    voltage_v        REAL,
    current_a        REAL,
    frequency_hz     REAL,
    power_factor     REAL,
    validity         TEXT NOT NULL DEFAULT 'valid' CHECK (validity IN ('valid', 'suspect', 'rejected')),
    validity_note    TEXT,
    note             TEXT,
    created_by       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at       REAL NOT NULL
);
CREATE INDEX idx_meter_readings_meter_ts ON meter_readings(meter_id, ts);
CREATE INDEX idx_meter_readings_ts ON meter_readings(ts);

-- Token purchases. kWh is the amount stated on the receipt (never derived from the price). Only the last 4 digits
-- of the 20-digit token are kept.
CREATE TABLE token_transactions (
    id          INTEGER PRIMARY KEY,
    meter_id    INTEGER NOT NULL REFERENCES electricity_meters(id) ON DELETE CASCADE,
    ts          REAL NOT NULL,                              -- when the token was entered into the meter
    kwh         REAL NOT NULL CHECK (kwh > 0),
    amount_rp   INTEGER CHECK (amount_rp IS NULL OR amount_rp >= 0),
    token_hint  TEXT,
    reference   TEXT,                                       -- receipt / transaction reference
    source      TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'pln_api')),
    note        TEXT,
    created_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX idx_token_transactions_meter_ts ON token_transactions(meter_id, ts);

-- Daily consumption per meter, rebuilt from readings. Kept after raw readings expire so that monthly history
-- survives retention. covered_s = seconds of the day backed by readings.
CREATE TABLE electricity_usage (
    meter_id   INTEGER NOT NULL REFERENCES electricity_meters(id) ON DELETE CASCADE,
    day        TEXT NOT NULL,                               -- local date YYYY-MM-DD
    kwh        REAL NOT NULL,
    covered_s  REAL NOT NULL,
    method     TEXT NOT NULL,                               -- counter | balance | mixed
    updated_at REAL NOT NULL,
    PRIMARY KEY (meter_id, day)
);

CREATE TABLE power_integration_logs (
    id        INTEGER PRIMARY KEY,
    ts        REAL NOT NULL,
    meter_id  INTEGER REFERENCES electricity_meters(id) ON DELETE SET NULL,
    device_id INTEGER REFERENCES power_device_registry(id) ON DELETE SET NULL,
    adapter   TEXT NOT NULL,
    level     TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error')),
    event     TEXT NOT NULL,
    detail    TEXT
);
CREATE INDEX idx_power_integration_logs_ts ON power_integration_logs(ts);

-- Built-in roles: viewers may read power data, operators may also manage it (admin has '*').
UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'power.view')
 WHERE name IN ('operator', 'viewer') AND json_valid(permissions)
   AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'power.view');
UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'power.manage')
 WHERE name = 'operator' AND json_valid(permissions)
   AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'power.manage');
