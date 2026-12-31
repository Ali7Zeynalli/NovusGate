-- Migration: 031_web_down.sql
-- Purpose: a message when the web panel does not answer (2026-12-28); on by
-- default like the other events.
-- rollback: internal/controlplane/store/migrations_rollback/031_web_down.down.sql
ALTER TABLE notification_settings
    ADD COLUMN IF NOT EXISTS web_down BOOLEAN NOT NULL DEFAULT TRUE;
