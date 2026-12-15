-- Application authentication: sessions, API tokens, login history.

CREATE TABLE sessions (
    id          INTEGER PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,                 -- SHA-256 of the session token; token itself never stored
    csrf_hash   TEXT NOT NULL,                        -- SHA-256 of the CSRF token bound to this session
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    expires_at  REAL NOT NULL,                        -- absolute lifetime
    client_ip   TEXT,
    user_agent  TEXT,
    revoked     INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1))
);
CREATE INDEX idx_sessions_user ON sessions(user_id, revoked);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE api_tokens (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    prefix      TEXT NOT NULL,                        -- first characters, for identification only
    token_hash  TEXT NOT NULL UNIQUE,                 -- SHA-256; token shown once at creation
    role_id     INTEGER NOT NULL REFERENCES roles(id),-- may be lower than the owner's role (least privilege)
    created_at  REAL NOT NULL,
    expires_at  REAL,
    last_used   REAL,
    last_ip     TEXT,
    revoked     INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1))
);
CREATE INDEX idx_api_tokens_user ON api_tokens(user_id);

CREATE TABLE login_history (
    id          INTEGER PRIMARY KEY,
    ts          REAL NOT NULL,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL,
    client_ip   TEXT,
    user_agent  TEXT,
    success     INTEGER NOT NULL CHECK (success IN (0,1)),
    reason      TEXT                                  -- ok / bad_credentials / locked / disabled / rate_limited
);
CREATE INDEX idx_login_history_ts ON login_history(ts);
CREATE INDEX idx_login_history_user ON login_history(user_id, ts);
CREATE INDEX idx_login_history_ip ON login_history(client_ip, ts);

-- Least-privilege permission sets (replaces the initial seed).
UPDATE roles SET permissions = '["*"]' WHERE name = 'admin';
UPDATE roles SET permissions = '["view","cameras.live","network.scan","devices.manage","cameras.manage","notifications.manage"]'
    WHERE name = 'operator';
UPDATE roles SET permissions = '["view","cameras.live"]' WHERE name = 'viewer';
