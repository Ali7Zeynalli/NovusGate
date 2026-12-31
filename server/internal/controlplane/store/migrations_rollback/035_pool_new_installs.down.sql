-- Rollback for 035_pool_new_installs.sql. Run manually with psql. Only the
-- default of a new row goes back. The pool in use stays: the networks made in
-- it and the configs handed out would no longer match. It is changed in the
-- panel (Settings > System > VPN address pool).
BEGIN;
ALTER TABLE vpn_settings ALTER COLUMN pool SET DEFAULT '10.0.0.0/8';
DELETE FROM schema_migrations WHERE version = '035_pool_new_installs.sql';
COMMIT;
