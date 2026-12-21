-- 086_cimd_admission_policies.up.sql
-- Per-account CIMD admission: which Client ID Metadata Document clients a
-- person of the account may authorize. docs/cimd.md ("Per-account admission")
-- describes the model; this file only states the constraints the database
-- holds itself.
--
-- One row per account. No row means mode 'any', so an account that never
-- chose a policy behaves exactly as before this migration. The policy belongs
-- to the account, not to a project, like the trusted-issuer rows (056).
--
-- Numbering: 082-085 are taken by pull requests that were open when this was
-- written. golang-migrate never applies a version below the current one, so
-- whichever of these lands later must be renumbered above the other at merge.
--
-- A new, empty table: no rewrite and no backfill. A lock_timeout failure leaves
-- (86, dirty): recover with `migrate force` to the version applied before 086,
-- then retry.
SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS cimd_admission_policies (
    account_id  VARCHAR(255) PRIMARY KEY,
    mode        VARCHAR(16)  NOT NULL CHECK (mode IN ('any', 'listed')),
    -- Normalized entries: lower-case hosts and '*.domain' wildcards. The
    -- service validates their shape; the database bounds only the count.
    domains     TEXT[]       NOT NULL DEFAULT '{}' CHECK (cardinality(domains) <= 100),
    updated_by  VARCHAR(255) NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
