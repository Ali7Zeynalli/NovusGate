-- Migration: 028_notification_channels.sql
-- Purpose: email and webhook beside Telegram, and events of the server
-- itself (2026-12-28). enabled stays the switch of the Telegram channel.
-- smtp_password_enc, webhook_url_enc (a Slack or Discord URL lets anyone
-- post) and webhook_secret_enc are sealed with NOVUSGATE_MASTER_KEY like
-- bot_token_enc. email_to is a comma-separated list. The thresholds are
-- percent of use.
-- rollback: internal/controlplane/store/migrations_rollback/028_notification_channels.down.sql
ALTER TABLE notification_settings
    ADD COLUMN IF NOT EXISTS email_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS smtp_host TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS smtp_port INTEGER NOT NULL DEFAULT 587 CHECK (smtp_port BETWEEN 1 AND 65535),
    ADD COLUMN IF NOT EXISTS smtp_security TEXT NOT NULL DEFAULT 'starttls' CHECK (smtp_security IN ('starttls', 'tls', 'none')),
    ADD COLUMN IF NOT EXISTS smtp_username TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS smtp_password_enc TEXT,
    ADD COLUMN IF NOT EXISTS email_from TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS email_to TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS webhook_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS webhook_url_enc TEXT,
    ADD COLUMN IF NOT EXISTS webhook_secret_enc TEXT,
    ADD COLUMN IF NOT EXISTS webhook_format TEXT NOT NULL DEFAULT 'json' CHECK (webhook_format IN ('json', 'slack', 'discord')),
    ADD COLUMN IF NOT EXISTS disk_full BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS memory_high BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS cpu_high BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS reboot_required BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS security_updates BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS disk_threshold INTEGER NOT NULL DEFAULT 85 CHECK (disk_threshold BETWEEN 50 AND 99),
    ADD COLUMN IF NOT EXISTS memory_threshold INTEGER NOT NULL DEFAULT 90 CHECK (memory_threshold BETWEEN 50 AND 99),
    ADD COLUMN IF NOT EXISTS cpu_threshold INTEGER NOT NULL DEFAULT 90 CHECK (cpu_threshold BETWEEN 50 AND 99);
