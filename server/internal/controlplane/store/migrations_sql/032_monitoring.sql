-- Migration: 032_monitoring.sql
-- Purpose: monitoring modules (2026-12-29); the first one lets Prometheus
-- read the server's numbers from /api/v1/metrics. Off by default. One row.
-- prometheus_token_hash is the SHA-256 of the token (like a session's): the
-- token itself is shown once and cannot be read back. device_metrics adds
-- numbers of every device, with its name.
-- rollback: internal/controlplane/store/migrations_rollback/032_monitoring.down.sql
CREATE TABLE IF NOT EXISTS monitoring_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    prometheus_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    prometheus_token_hash TEXT NOT NULL DEFAULT '',
    prometheus_token_at TIMESTAMPTZ,
    device_metrics BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
