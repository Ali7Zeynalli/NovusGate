-- Rollback for 033_monitoring_otlp.sql. Run manually with psql, only together
-- with a control plane that does not know these columns. The address and the
-- keys of the OpenTelemetry service are lost; the Prometheus module stays.
BEGIN;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS otlp_enabled;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS otlp_url;
ALTER TABLE monitoring_settings DROP COLUMN IF EXISTS otlp_headers_enc;
DELETE FROM schema_migrations WHERE version = '033_monitoring_otlp.sql';
COMMIT;
