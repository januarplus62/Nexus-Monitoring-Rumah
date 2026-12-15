-- Camera probing details and the encrypted secret store.
ALTER TABLE cameras ADD COLUMN onvif_xaddr TEXT;
ALTER TABLE cameras ADD COLUMN manufacturer TEXT;
ALTER TABLE cameras ADD COLUMN model TEXT;
ALTER TABLE cameras ADD COLUMN firmware TEXT;
ALTER TABLE cameras ADD COLUMN serial TEXT;
ALTER TABLE cameras ADD COLUMN rtsp_server TEXT;
ALTER TABLE cameras ADD COLUMN auth_required INTEGER;
ALTER TABLE cameras ADD COLUMN auth_ok INTEGER;
ALTER TABLE cameras ADD COLUMN video_codec TEXT;
ALTER TABLE cameras ADD COLUMN resolution_main TEXT;
ALTER TABLE cameras ADD COLUMN resolution_sub TEXT;
ALTER TABLE cameras ADD COLUMN snapshot_uri TEXT;
ALTER TABLE cameras ADD COLUMN profiles_json TEXT;
ALTER TABLE cameras ADD COLUMN ptz INTEGER;
ALTER TABLE cameras ADD COLUMN last_error TEXT;
ALTER TABLE cameras ADD COLUMN miss_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cameras ADD COLUMN onvif_checked_at REAL;
CREATE UNIQUE INDEX idx_cameras_device ON cameras(device_id) WHERE device_id IS NOT NULL;

ALTER TABLE camera_history ADD COLUMN detail TEXT;

CREATE TABLE secrets (
    name       TEXT PRIMARY KEY,
    value_enc  BLOB NOT NULL,          -- AES-256-GCM, see security/encryption.py
    updated_at REAL NOT NULL
);
