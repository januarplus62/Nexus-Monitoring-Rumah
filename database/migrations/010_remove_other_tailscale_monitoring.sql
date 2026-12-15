-- NEXUS no longer reads any other tailscaled on the host (the system instance belongs to another organisation).
-- Drop the old monitor-only setting from the stored Tailscale configuration.
UPDATE remote_connections SET config_json = json_remove(config_json, '$.monitor_sockets')
 WHERE method = 'tailscale' AND json_valid(config_json) AND json_type(config_json, '$.monitor_sockets') IS NOT NULL;
