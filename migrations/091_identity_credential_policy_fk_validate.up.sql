-- 091_identity_credential_policy_fk_validate.up.sql
-- Validates the foreign key 090 added NOT VALID.
--
-- A file of its own so that it runs in its own transaction, after 090's
-- ACCESS EXCLUSIVE lock is released. VALIDATE CONSTRAINT reads every row of
-- identities under a SHARE UPDATE EXCLUSIVE lock, which lets reads and
-- writes continue, and takes only a ROW SHARE lock on credential_policies.
-- A constraint that is already valid makes this a no-op.
SET LOCAL lock_timeout = '5s';

ALTER TABLE identities
    VALIDATE CONSTRAINT identities_credential_policy_id_fkey;
