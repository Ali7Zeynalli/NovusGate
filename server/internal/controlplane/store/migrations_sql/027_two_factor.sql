-- Migration: 027_two_factor.sql
-- Purpose: two-step login for panel users (2026-12-23). A user's
-- authenticator secret is stored sealed with the master key (like node
-- private keys); totp_pending_enc holds a secret that was shown but not yet
-- confirmed with a code. totp_last_step is the period of the last accepted
-- code, so a code cannot be used twice. Recovery codes are stored as
-- SHA-256 hashes and work once. security_settings has one row: whether
-- every user must set up the second step.
-- rollback: internal/controlplane/store/migrations_rollback/027_two_factor.down.sql
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS user_recovery_codes (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS security_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    require_two_factor BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
