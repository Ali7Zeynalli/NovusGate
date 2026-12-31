-- Migration: 035_pool_new_installs.sql
-- Purpose: the address pool of a new installation is 100.64.0.0/10
-- (2026-12-30). Every device config sends the pool into the VPN, and the
-- private networks of clouds are mostly 10.x: a server in an Azure VNet that
-- joined the VPN lost the other subnets of its own network. An installation
-- that already has a network keeps its pool; an admin changes it in the panel.
-- rollback: internal/controlplane/store/migrations_rollback/035_pool_new_installs.down.sql
INSERT INTO vpn_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
UPDATE vpn_settings SET pool = '100.64.0.0/10', updated_at = NOW()
    WHERE id = 1 AND pool = '10.0.0.0/8' AND NOT EXISTS (SELECT 1 FROM networks);
ALTER TABLE vpn_settings ALTER COLUMN pool SET DEFAULT '100.64.0.0/10';
