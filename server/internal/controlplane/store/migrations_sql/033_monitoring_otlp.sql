-- Migration: 033_monitoring_otlp.sql
-- Purpose: the second monitoring module (2026-12-29) sends the server's
-- numbers to a service that speaks OpenTelemetry (OTLP). Off by default.
-- otlp_url holds no secret and is shown in the panel; otlp_headers_enc holds
-- the keys, sealed with the master key like the notification secrets.
-- rollback: internal/controlplane/store/migrations_rollback/033_monitoring_otlp.down.sql
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS otlp_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS otlp_url TEXT NOT NULL DEFAULT '';
ALTER TABLE monitoring_settings ADD COLUMN IF NOT EXISTS otlp_headers_enc TEXT;
