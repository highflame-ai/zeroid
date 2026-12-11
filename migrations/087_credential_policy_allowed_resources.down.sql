-- 087_credential_policy_allowed_resources.down.sql
-- Reverses 087. Policies no longer restrict which resources a token may be
-- bound to.
SET LOCAL lock_timeout = '5s';

ALTER TABLE credential_policies
    DROP COLUMN IF EXISTS allowed_resources;
