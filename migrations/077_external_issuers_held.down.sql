-- 077_external_issuers_held.down.sql
-- Fails if rows now allowed side by side (never-enabled ones in several
-- accounts) collide; delete or re-key them first.
DROP INDEX IF EXISTS external_issuers_issuer_kind_constraints_uq;
CREATE UNIQUE INDEX IF NOT EXISTS external_issuers_issuer_kind_constraints_uq
    ON external_issuers (rtrim(issuer, '/'), kind, constraints_key) WHERE deleted_at IS NULL;
ALTER TABLE external_issuers DROP COLUMN IF EXISTS held_since;
