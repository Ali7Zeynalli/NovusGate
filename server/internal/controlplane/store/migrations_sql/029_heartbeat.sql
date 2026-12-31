-- Migration: 029_heartbeat.sql
-- Purpose: the sign of life an outside monitor waits for (2026-12-28). The
-- address is sealed like webhook_url_enc: whoever knows it could keep the
-- monitor quiet while the server is down.
-- rollback: internal/controlplane/store/migrations_rollback/029_heartbeat.down.sql
ALTER TABLE notification_settings
    ADD COLUMN IF NOT EXISTS heartbeat_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS heartbeat_url_enc TEXT;
