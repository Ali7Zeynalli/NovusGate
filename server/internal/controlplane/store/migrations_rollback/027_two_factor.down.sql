-- Rollback for 027_two_factor.sql. Run manually with psql. It turns the
-- second login step off for every user: they sign in with the password
-- alone again, and their authenticator entries and recovery codes stop
-- meaning anything. Roll back only together with a control plane that
-- does not know two-step login.
BEGIN;
DROP TABLE IF EXISTS security_settings;
DROP TABLE IF EXISTS user_recovery_codes;
ALTER TABLE users DROP COLUMN IF EXISTS totp_last_step;
ALTER TABLE users DROP COLUMN IF EXISTS totp_enabled_at;
ALTER TABLE users DROP COLUMN IF EXISTS totp_pending_enc;
ALTER TABLE users DROP COLUMN IF EXISTS totp_secret_enc;
DELETE FROM schema_migrations WHERE version = '027_two_factor.sql';
COMMIT;
