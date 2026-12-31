-- Rollback for 036_container_rules.sql. Run manually with psql. VPN rules
-- that name the containers are DELETED (the older schema cannot hold them);
-- with nftables the containers are closed to VPN devices again.
BEGIN;
DELETE FROM firewall_rules WHERE source_type = 'containers' OR dest_type = 'containers';
ALTER TABLE firewall_rules DROP CONSTRAINT IF EXISTS firewall_rules_source_type_check;
ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_source_type_check
    CHECK (source_type IN ('any', 'network', 'node', 'custom', 'group'));
ALTER TABLE firewall_rules DROP CONSTRAINT IF EXISTS firewall_rules_dest_type_check;
ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_dest_type_check
    CHECK (dest_type IN ('any', 'network', 'node', 'custom', 'group'));
DELETE FROM schema_migrations WHERE version = '036_container_rules.sql';
COMMIT;
