-- Rollback for 028_notification_channels.sql. Run manually with psql. The
-- email and webhook channels and their stored secrets are gone afterwards;
-- Telegram keeps working. Roll back only together with a control plane that
-- does not know these columns.
BEGIN;
ALTER TABLE notification_settings
    DROP COLUMN IF EXISTS email_enabled,
    DROP COLUMN IF EXISTS smtp_host,
    DROP COLUMN IF EXISTS smtp_port,
    DROP COLUMN IF EXISTS smtp_security,
    DROP COLUMN IF EXISTS smtp_username,
    DROP COLUMN IF EXISTS smtp_password_enc,
    DROP COLUMN IF EXISTS email_from,
    DROP COLUMN IF EXISTS email_to,
    DROP COLUMN IF EXISTS webhook_enabled,
    DROP COLUMN IF EXISTS webhook_url_enc,
    DROP COLUMN IF EXISTS webhook_secret_enc,
    DROP COLUMN IF EXISTS webhook_format,
    DROP COLUMN IF EXISTS disk_full,
    DROP COLUMN IF EXISTS memory_high,
    DROP COLUMN IF EXISTS cpu_high,
    DROP COLUMN IF EXISTS reboot_required,
    DROP COLUMN IF EXISTS security_updates,
    DROP COLUMN IF EXISTS disk_threshold,
    DROP COLUMN IF EXISTS memory_threshold,
    DROP COLUMN IF EXISTS cpu_threshold;
DELETE FROM schema_migrations WHERE version = '028_notification_channels.sql';
COMMIT;
