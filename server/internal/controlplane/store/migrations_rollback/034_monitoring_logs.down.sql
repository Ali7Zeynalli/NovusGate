-- Rollback for 034_monitoring_logs.sql. Run manually with psql, only together
-- with a control plane that does not know these columns. The address and the
-- keys of the log service are lost; the other two modules stay.
BEGIN;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS logs_enabled;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS logs_url;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS logs_headers_enc;
DELETE FROM schema_migrations WHERE version = '034_monitoring_logs.sql';
COMMIT;
