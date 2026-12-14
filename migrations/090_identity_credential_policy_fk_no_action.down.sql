-- 090_identity_credential_policy_fk_no_action.down.sql
-- Reverses 090: the foreign key goes back to ON DELETE SET NULL (009).
-- NOT VALID, for the same short lock as the up migration. The constraint
-- still enforces every write and its delete action; only the check of the
-- rows already there is skipped, and they satisfy it.
SET LOCAL lock_timeout = '5s';

ALTER TABLE identities
    DROP CONSTRAINT IF EXISTS identities_credential_policy_id_fkey;

ALTER TABLE identities
    ADD CONSTRAINT identities_credential_policy_id_fkey
    FOREIGN KEY (credential_policy_id) REFERENCES credential_policies (id)
    ON DELETE SET NULL
    NOT VALID;
