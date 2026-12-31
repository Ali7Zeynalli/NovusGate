-- Rollback for 029_heartbeat.sql. Run manually with psql. The server stops
-- giving a sign of life, so the outside monitor reports it as down: pause
-- the check there first. Roll back only together with a control plane that
-- does not know these columns.
BEGIN;
ALTER TABLE notification_settings
    DROP COLUMN IF EXISTS heartbeat_enabled,
    DROP COLUMN IF EXISTS heartbeat_url_enc;
DELETE FROM schema_migrations WHERE version = '029_heartbeat.sql';
COMMIT;
