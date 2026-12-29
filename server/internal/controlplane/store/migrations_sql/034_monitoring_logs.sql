-- Migration: 034_monitoring_logs.sql
-- Purpose: the third monitoring module (2026-12-29) sends the server's own
-- log to a log service such as Loki (OTLP). Off by default. logs_url holds no
-- secret and is shown in the panel; logs_headers_enc holds the keys, sealed
-- with the master key.
-- rollback: internal/controlplane/store/migrations_rollback/034_monitoring_logs.down.sql
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS logs_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS logs_url TEXT NOT NULL DEFAULT '';
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS logs_headers_enc TEXT;
