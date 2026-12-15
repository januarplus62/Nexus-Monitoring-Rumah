-- NEXUS initial schema. Timestamps are UNIX epoch seconds (REAL, UTC).

CREATE TABLE roles (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL DEFAULT '[]'          -- JSON array of permission strings
);

CREATE TABLE users (
    id                   INTEGER PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash        TEXT NOT NULL,             -- Argon2id encoded hash, never plaintext
    role_id              INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0,1)),
    failed_attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until         REAL,
    last_login           REAL,
    created_at           REAL NOT NULL,
    updated_at           REAL NOT NULL
);
CREATE INDEX idx_users_role ON users(role_id);

CREATE TABLE device_categories (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    is_builtin INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0,1))
);

CREATE TABLE devices (
    id               INTEGER PRIMARY KEY,
    mac              TEXT UNIQUE,                   -- NULL when only an IP is known
    ip               TEXT,
    hostname         TEXT,
    vendor           TEXT,
    custom_name      TEXT,
    category_id      INTEGER REFERENCES device_categories(id) ON DELETE SET NULL,
    category_manual  INTEGER NOT NULL DEFAULT 0 CHECK (category_manual IN (0,1)),
    os_guess         TEXT,
    notes            TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('online','offline','unknown')),
    detection_method TEXT,
    last_response_ms REAL,
    is_monitored     INTEGER NOT NULL DEFAULT 1 CHECK (is_monitored IN (0,1)),
    is_blocked       INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0,1)),
    first_seen       REAL NOT NULL,
    last_seen        REAL,
    updated_at       REAL NOT NULL
);
CREATE INDEX idx_devices_ip ON devices(ip);
CREATE INDEX idx_devices_status ON devices(status);
CREATE INDEX idx_devices_category ON devices(category_id);

CREATE TABLE device_history (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts          REAL NOT NULL,
    event       TEXT NOT NULL,                      -- online / offline / ip_change / new / updated
    ip          TEXT,
    status      TEXT,
    response_ms REAL,
    detail      TEXT
);
CREATE INDEX idx_device_history_dev_ts ON device_history(device_id, ts);
CREATE INDEX idx_device_history_ts ON device_history(ts);

CREATE TABLE network_interfaces (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    mac        TEXT,
    ipv4       TEXT,
    ipv6       TEXT,
    kind       TEXT,                                -- ethernet / wifi / tun / loopback / other
    is_up      INTEGER NOT NULL DEFAULT 0 CHECK (is_up IN (0,1)),
    speed_mbps INTEGER,
    mtu        INTEGER,
    updated_at REAL NOT NULL
);

CREATE TABLE wifi_history (
    id            INTEGER PRIMARY KEY,
    ts            REAL NOT NULL,
    interface     TEXT NOT NULL,
    status        TEXT NOT NULL,                    -- connected / disconnected / not_available
    ssid          TEXT,
    bssid         TEXT,
    signal_dbm    REAL,
    link_quality  REAL,
    frequency_mhz REAL,
    channel       INTEGER,
    rx_bitrate    REAL,
    tx_bitrate    REAL
);
CREATE INDEX idx_wifi_history_ts ON wifi_history(interface, ts);

CREATE TABLE traffic_history (
    id          INTEGER PRIMARY KEY,
    ts          REAL NOT NULL,
    scope       TEXT NOT NULL CHECK (scope IN ('interface','device')),
    interface   TEXT,
    device_id   INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,                      -- e.g. 'proc_net_dev', 'nft_counter'
    rx_bytes    INTEGER NOT NULL,
    tx_bytes    INTEGER NOT NULL,
    rx_rate_bps REAL,
    tx_rate_bps REAL
);
CREATE INDEX idx_traffic_iface_ts ON traffic_history(interface, ts);
CREATE INDEX idx_traffic_device_ts ON traffic_history(device_id, ts);
CREATE INDEX idx_traffic_ts ON traffic_history(ts);

CREATE TABLE cameras (
    id               INTEGER PRIMARY KEY,
    device_id        INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    name             TEXT NOT NULL,
    ip               TEXT NOT NULL,
    rtsp_port        INTEGER NOT NULL DEFAULT 554,
    http_port        INTEGER NOT NULL DEFAULT 80,
    onvif_port       INTEGER,
    main_stream_path TEXT,
    sub_stream_path  TEXT,
    snapshot_path    TEXT,
    username         TEXT,
    password_enc     BLOB,                          -- AES-256-GCM ciphertext, never plaintext
    location         TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    status           TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('online','offline','degraded','unknown')),
    rtsp_ok          INTEGER,
    onvif_ok         INTEGER,
    response_ms      REAL,
    last_checked     REAL,
    last_online      REAL,
    created_at       REAL NOT NULL,
    updated_at       REAL NOT NULL
);
CREATE INDEX idx_cameras_ip ON cameras(ip);

CREATE TABLE camera_history (
    id          INTEGER PRIMARY KEY,
    camera_id   INTEGER NOT NULL REFERENCES cameras(id) ON DELETE CASCADE,
    ts          REAL NOT NULL,
    status      TEXT NOT NULL,
    rtsp_ok     INTEGER,
    onvif_ok    INTEGER,
    response_ms REAL,
    error       TEXT
);
CREATE INDEX idx_camera_history_cam_ts ON camera_history(camera_id, ts);
CREATE INDEX idx_camera_history_ts ON camera_history(ts);

CREATE TABLE remote_connections (
    id           INTEGER PRIMARY KEY,
    method       TEXT NOT NULL UNIQUE CHECK (method IN ('tailscale','zerotier','wireguard','cloudflare','https')),
    enabled      INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    priority     INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'NOT CONFIGURED'
                 CHECK (status IN ('CONNECTED','DISCONNECTED','DEGRADED','NOT CONFIGURED','ERROR')),
    config_json  TEXT NOT NULL DEFAULT '{}',        -- non-secret settings only
    last_check   REAL,
    last_success REAL,
    last_error   TEXT,
    latency_ms   REAL,
    updated_at   REAL NOT NULL
);

CREATE TABLE remote_devices (
    id         INTEGER PRIMARY KEY,
    method     TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    name       TEXT,
    os         TEXT,
    ip         TEXT,
    is_online  INTEGER NOT NULL DEFAULT 0 CHECK (is_online IN (0,1)),
    authorized INTEGER,
    is_known   INTEGER NOT NULL DEFAULT 0 CHECK (is_known IN (0,1)),   -- approved by NEXUS admin
    expires_at REAL,
    first_seen REAL NOT NULL,
    last_seen  REAL,
    UNIQUE (method, node_id)
);
CREATE INDEX idx_remote_devices_method ON remote_devices(method);

CREATE TABLE remote_events (
    id     INTEGER PRIMARY KEY,
    ts     REAL NOT NULL,
    method TEXT NOT NULL,
    event  TEXT NOT NULL,
    status TEXT,
    detail TEXT
);
CREATE INDEX idx_remote_events_ts ON remote_events(method, ts);

CREATE TABLE firewall_rules (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('block','allow')),
    target_type TEXT NOT NULL CHECK (target_type IN ('mac','ip','cidr')),
    target      TEXT NOT NULL,
    direction   TEXT NOT NULL DEFAULT 'both' CHECK (direction IN ('in','out','forward','both')),
    enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    applied     INTEGER NOT NULL DEFAULT 0 CHECK (applied IN (0,1)),
    comment     TEXT NOT NULL DEFAULT '',
    created_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    UNIQUE (action, target_type, target, direction)
);

CREATE TABLE notifications (
    id        INTEGER PRIMARY KEY,
    ts        REAL NOT NULL,
    category  TEXT NOT NULL,
    severity  TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
    title     TEXT NOT NULL,
    message   TEXT NOT NULL DEFAULT '',
    source    TEXT,
    dedup_key TEXT,
    is_read   INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0,1)),
    read_at   REAL
);
CREATE INDEX idx_notifications_ts ON notifications(ts);
CREATE INDEX idx_notifications_unread ON notifications(is_read, ts);
CREATE INDEX idx_notifications_dedup ON notifications(dedup_key, ts);

CREATE TABLE audit_logs (
    id        INTEGER PRIMARY KEY,
    ts        REAL NOT NULL,
    user_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username  TEXT,
    action    TEXT NOT NULL,
    target    TEXT,
    detail    TEXT,
    client_ip TEXT,
    success   INTEGER NOT NULL DEFAULT 1 CHECK (success IN (0,1))
);
CREATE INDEX idx_audit_ts ON audit_logs(ts);
CREATE INDEX idx_audit_user ON audit_logs(user_id, ts);
CREATE INDEX idx_audit_action ON audit_logs(action, ts);

CREATE TABLE system_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE connection_tests (
    id             INTEGER PRIMARY KEY,
    ts             REAL NOT NULL,
    category       TEXT NOT NULL,
    test_name      TEXT NOT NULL,
    description    TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL CHECK (status IN ('PASS','FAIL','WARNING','NOT CONFIGURED')),
    expected       TEXT,
    actual         TEXT,
    error          TEXT,
    evidence       TEXT,
    recommendation TEXT,
    duration_ms    REAL
);
CREATE INDEX idx_connection_tests_ts ON connection_tests(category, ts);

-- Seed data ---------------------------------------------------------------

INSERT INTO roles (name, description, permissions) VALUES
    ('admin',    'Full administrative access',            '["*"]'),
    ('operator', 'Manage devices and cameras, view all',  '["view","devices.manage","cameras.manage","notifications.manage"]'),
    ('viewer',   'Read-only access',                      '["view"]');

INSERT INTO device_categories (name, is_builtin) VALUES
    ('CCTV',1),('IP Camera',1),('Smartphone',1),('Laptop',1),('Desktop',1),
    ('Router',1),('Switch',1),('Printer',1),('Server',1),('Unknown Device',1);

-- Default priority from the specification; all disabled until an administrator enables them.
INSERT INTO remote_connections (method, priority, updated_at) VALUES
    ('tailscale', 1, unixepoch()),
    ('zerotier', 2, unixepoch()),
    ('wireguard', 3, unixepoch()),
    ('cloudflare', 4, unixepoch()),
    ('https', 5, unixepoch());
