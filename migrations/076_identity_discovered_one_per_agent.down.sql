-- 076_identity_discovered_one_per_agent.down.sql
-- Drops the one-discovered-row-per-agent index. The rows the up migration
-- merged are not restored: each loser's last state is in identity_audit_logs
-- (its DELETE row, and the identity.merged row naming the winner).
SET LOCAL lock_timeout = '3s';

DROP INDEX IF EXISTS identities_discovered_account_origin_external_uq;
