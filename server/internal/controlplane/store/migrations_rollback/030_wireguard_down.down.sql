-- Rollback for 030_wireguard_down.sql. Run manually with psql, only together
-- with a control plane that does not know this column.
BEGIN;
ALTER TABLE notification_settings
    DROP COLUMN IF EXISTS wireguard_down;
DELETE FROM schema_migrations WHERE version = '030_wireguard_down.sql';
COMMIT;
