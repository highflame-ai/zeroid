-- 074_external_issuers_enabled_unique.up.sql
-- Only enabled rows hold an issuer (ADR 0042 open question 8). A disabled
-- row matches no token, so it no longer occupies the issuer, or a shared
-- issuer's pinned values, against other accounts: an account that writes a
-- row naming someone else's issuer, and cannot prove control of it, leaves
-- it disabled and blocks no one. Enabling a row is what claims the issuer;
-- the writer checks overlapping shared-issuer constraints under the advisory
-- lock, and this index backs it for identical ones.
DROP INDEX IF EXISTS external_issuers_issuer_kind_constraints_uq;
CREATE UNIQUE INDEX IF NOT EXISTS external_issuers_issuer_kind_constraints_uq
    ON external_issuers (rtrim(issuer, '/'), kind, constraints_key) WHERE deleted_at IS NULL AND enabled;
