-- DVR/NVR channels: several cameras can share one recorder IP and RTSP port, one per video source (channel).
-- NULL = a camera on its own IP (single video source).
ALTER TABLE cameras ADD COLUMN channel INTEGER CHECK (channel IS NULL OR channel BETWEEN 1 AND 256);
