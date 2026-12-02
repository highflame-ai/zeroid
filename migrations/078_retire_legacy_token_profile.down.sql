-- 078_retire_legacy_token_profile.down.sql
-- Widens tenant_settings_token_profile_check back to the two values migration
-- 048 created it with, so a rolled-back deployment can store 'legacy' again.
--
-- This only restores what the column may hold. It writes no row: nothing was
-- rewritten going up (the up-migration refuses rather than converting), so
-- there is nothing to put back. The column default stays 'rfc8693' — that
-- belongs to migration 054, which has its own down.
SET LOCAL lock_timeout = '5s';

ALTER TABLE tenant_settings
    DROP CONSTRAINT IF EXISTS tenant_settings_token_profile_check;

ALTER TABLE tenant_settings
    ADD CONSTRAINT tenant_settings_token_profile_check
    CHECK (token_profile IN ('legacy', 'rfc8693'));
