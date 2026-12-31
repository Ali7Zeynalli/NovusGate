-- Migration: 036_container_rules.sql
-- Purpose: a VPN rule can name the Docker containers on the NovusGate server
-- as one of its sides (2026-12-30). With nftables their published ports are
-- closed to VPN devices, and the only way to open them was the address range
-- of the Docker network, which every device config then routed: a device with
-- Docker of its own lost its containers.
-- rollback: internal/controlplane/store/migrations_rollback/036_container_rules.down.sql
ALTER TABLE firewall_rules DROP CONSTRAINT IF EXISTS firewall_rules_source_type_check;
ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_source_type_check
    CHECK (source_type IN ('any', 'network', 'node', 'custom', 'group', 'containers'));
ALTER TABLE firewall_rules DROP CONSTRAINT IF EXISTS firewall_rules_dest_type_check;
ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_dest_type_check
    CHECK (dest_type IN ('any', 'network', 'node', 'custom', 'group', 'containers'));
