-- WireGuard peers managed by NEXUS (Tahap 10). Only public material is stored in clear text; the preshared key is
-- AES-256-GCM encrypted (it is needed to render the server configuration). Device private keys are never stored.

CREATE TABLE wireguard_peers (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    public_key    TEXT NOT NULL UNIQUE,
    address       TEXT NOT NULL UNIQUE,                  -- tunnel IPv4 (/32 on the server side)
    psk_enc       BLOB,                                  -- encrypted preshared key (purpose bound to the peer)
    key_origin    TEXT NOT NULL CHECK (key_origin IN ('generated', 'device')),
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    notes         TEXT,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL,
    rotated_at    REAL
);
