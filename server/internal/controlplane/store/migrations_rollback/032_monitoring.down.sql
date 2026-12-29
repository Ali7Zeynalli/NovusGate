-- Rollback for 032_monitoring.sql. Run manually with psql, only together with
-- a control plane that does not know this table. It removes the settings and
-- the token (after a new migration a new token must be created); the empty
-- table stays, no older control plane reads it and the migration can run
-- again over it.
BEGIN;
DELETE FROM monitoring_settings;
DELETE FROM schema_migrations WHERE version = '032_monitoring.sql';
COMMIT;
