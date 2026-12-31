-- Migration: 030_wireguard_down.sql
-- Purpose: a message when the WireGuard interface of a network does not run
-- (2026-12-28); on by default like the other events.
-- rollback: internal/controlplane/store/migrations_rollback/030_wireguard_down.down.sql
ALTER TABLE notification_settings
    ADD COLUMN IF NOT EXISTS wireguard_down BOOLEAN NOT NULL DEFAULT TRUE;
