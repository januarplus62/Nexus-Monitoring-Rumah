-- Two-factor authentication (TOTP) and one-time recovery codes.
-- Secrets are stored AES-256-GCM encrypted (security/encryption.py); recovery codes only as SHA-256 hashes.
ALTER TABLE users ADD COLUMN totp_secret_enc BLOB;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1));
ALTER TABLE users ADD COLUMN totp_enabled_at REAL;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;          -- last accepted 30 s step: a code works only once
ALTER TABLE users ADD COLUMN totp_pending_enc BLOB;           -- secret being enrolled, until the first code confirms it
ALTER TABLE users ADD COLUMN totp_pending_at REAL;

CREATE TABLE recovery_codes (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    created_at REAL NOT NULL,
    used_at    REAL,
    used_ip    TEXT
);
CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id, used_at);
