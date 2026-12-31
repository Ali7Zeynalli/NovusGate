-- Rollback for 031_web_down.sql. Run manually with psql, only together with a
-- control plane that does not know this column.
BEGIN;
ALTER TABLE notification_settings
    DROP COLUMN IF EXISTS web_down;
DELETE FROM schema_migrations WHERE version = '031_web_down.sql';
COMMIT;
