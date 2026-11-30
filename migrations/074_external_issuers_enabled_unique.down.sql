-- 074_external_issuers_enabled_unique.down.sql
-- Fails if two rows that are now allowed (disabled ones in several accounts)
-- collide; delete or re-key them first.
DROP INDEX IF EXISTS external_issuers_issuer_kind_constraints_uq;
CREATE UNIQUE INDEX IF NOT EXISTS external_issuers_issuer_kind_constraints_uq
    ON external_issuers (rtrim(issuer, '/'), kind, constraints_key) WHERE deleted_at IS NULL;
