-- Server Security monitoring (server_security/monitor.py): SSH events, open ports, Fail2ban history,
-- security timeline, connection samples and learned outbound behaviour. Monitoring data only: nothing here
-- changes the server.

CREATE TABLE IF NOT EXISTS serversec_ssh_events (
    id           INTEGER PRIMARY KEY,
    ts           REAL NOT NULL,
    kind         TEXT NOT NULL,          -- success | failed | invalid_user | not_allowed | preauth_closed | max_auth | probe | connection | penalty
    username     TEXT,
    ip           TEXT,
    port         INTEGER,
    method       TEXT,
    key_type     TEXT,
    fingerprint  TEXT,
    invalid_user INTEGER NOT NULL DEFAULT 0,
    message      TEXT
);
CREATE INDEX IF NOT EXISTS ix_serversec_ssh_ts ON serversec_ssh_events(ts);
CREATE INDEX IF NOT EXISTS ix_serversec_ssh_ip ON serversec_ssh_events(ip, ts);

-- security timeline: every detection (also those that are not sent as notifications)
CREATE TABLE IF NOT EXISTS serversec_events (
    id        INTEGER PRIMARY KEY,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    title     TEXT NOT NULL,
    ip        TEXT,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS ix_serversec_events_ts ON serversec_events(ts);
CREATE INDEX IF NOT EXISTS ix_serversec_events_kind ON serversec_events(kind, ts);

CREATE TABLE IF NOT EXISTS serversec_ports (
    proto       TEXT NOT NULL,
    address     TEXT NOT NULL,
    port        INTEGER NOT NULL,
    process     TEXT,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    closed_at   REAL,
    known       INTEGER NOT NULL DEFAULT 0,   -- part of the accepted baseline
    PRIMARY KEY (proto, address, port)
);

CREATE TABLE IF NOT EXISTS serversec_bans (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    jail    TEXT NOT NULL,
    ip      TEXT NOT NULL,
    action  TEXT NOT NULL,                  -- ban | unban | found
    UNIQUE (ts, jail, ip, action)
);
CREATE INDEX IF NOT EXISTS ix_serversec_bans_ts ON serversec_bans(ts);

CREATE TABLE IF NOT EXISTS serversec_conn_samples (
    ts               REAL PRIMARY KEY,
    established      INTEGER NOT NULL,
    listening        INTEGER NOT NULL,
    inbound          INTEGER NOT NULL,
    outbound_public  INTEGER NOT NULL,
    remote_ips       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS serversec_outbound (
    process     TEXT NOT NULL,
    proto       TEXT NOT NULL,
    rport       INTEGER NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    PRIMARY KEY (process, proto, rport)
);
