-- Power Monitoring removed at the administrator's request (2026-12-15): no official PLN integration exists and the
-- module would have needed daily manual input. Undo everything migration 011 and the module added.

DROP TABLE IF EXISTS power_integration_logs;
DROP TABLE IF EXISTS electricity_usage;
DROP TABLE IF EXISTS token_transactions;
DROP TABLE IF EXISTS meter_readings;
DROP TABLE IF EXISTS power_device_registry;
DROP TABLE IF EXISTS electricity_meters;

-- built-in roles lose the two power permissions
UPDATE roles SET permissions = (SELECT json_group_array(j.value) FROM json_each(roles.permissions) AS j
                                WHERE j.value NOT IN ('power.view', 'power.manage'))
 WHERE json_valid(permissions)
   AND EXISTS (SELECT 1 FROM json_each(roles.permissions) AS j WHERE j.value IN ('power.view', 'power.manage'));

-- alerts the module created, its settings and alert state
DELETE FROM notifications WHERE category LIKE 'power.%';
DELETE FROM system_settings WHERE key LIKE 'power.%';

-- channel category filters must not name categories that no longer exist (they would invalidate the settings)
UPDATE system_settings
   SET value = json_set(value, '$.channels.telegram.categories',
                        json((SELECT json_group_array(j.value) FROM json_each(system_settings.value,
                              '$.channels.telegram.categories') AS j WHERE j.value NOT LIKE 'power.%')))
 WHERE key = 'notifications.settings' AND json_valid(value)
   AND json_type(value, '$.channels.telegram.categories') = 'array';
UPDATE system_settings
   SET value = json_set(value, '$.channels.webhook.categories',
                        json((SELECT json_group_array(j.value) FROM json_each(system_settings.value,
                              '$.channels.webhook.categories') AS j WHERE j.value NOT LIKE 'power.%')))
 WHERE key = 'notifications.settings' AND json_valid(value)
   AND json_type(value, '$.channels.webhook.categories') = 'array';
