-- 077_external_issuers_held.up.sql
-- Only a row that is or has been enabled holds an issuer (ADR 0042 open
-- question 8). A row never enabled matches no token, so it no longer
-- occupies the issuer, or a shared issuer's pinned values, against other
-- accounts: an account that writes a row naming someone else's issuer, and
-- cannot prove control of it, leaves it disabled and blocks no one. Enabling
-- a row is what claims the issuer, and held_since records when. A row that
-- has been enabled keeps its issuer while disabled, so disabling it never
-- hands the issuer to another account. The writer checks overlapping
-- shared-issuer constraints under the advisory lock; this index backs it for
-- identical ones.
ALTER TABLE external_issuers ADD COLUMN IF NOT EXISTS held_since TIMESTAMPTZ;
-- Every existing row held its issuer before this change; it keeps it.
UPDATE external_issuers SET held_since = created_at WHERE held_since IS NULL;
DROP INDEX IF EXISTS external_issuers_issuer_kind_constraints_uq;
CREATE UNIQUE INDEX IF NOT EXISTS external_issuers_issuer_kind_constraints_uq
    ON external_issuers (rtrim(issuer, '/'), kind, constraints_key)
    WHERE deleted_at IS NULL AND (enabled OR held_since IS NOT NULL);
