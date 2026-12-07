-- 084_service_keys_policy_fk_set_null.down.sql
-- Back to 006's foreign key, with no ON DELETE action: a policy that any key
-- row names, a revoked key's too, cannot be deleted again.
--
-- A key whose policy a delete cleared keeps credential_policy_id NULL: the
-- policy row is gone, and nothing can restore it. NULL satisfies the key. Each
-- such key is revoked (the guard refused while an active key named the
-- policy), and a rolled-back binary reads it as a key with no policy of its
-- own. The UPDATE_KEY_POLICY audit rows stay; only the trigger that writes
-- them, and its function, are dropped.
--
-- NOT VALID, as in 084, so the swap scans no row while it holds ACCESS
-- EXCLUSIVE on both tables (same lock order and lock_timeout as 084). Every
-- row already satisfies the key. To record that, run on its own, outside the
-- migration, with reads and writes continuing:
--   ALTER TABLE service_keys VALIDATE CONSTRAINT service_keys_credential_policy_id_fkey;
SET LOCAL lock_timeout = '3s';

LOCK TABLE service_keys, credential_policies IN ACCESS EXCLUSIVE MODE;

DROP TRIGGER IF EXISTS service_key_audit_policy_trigger ON service_keys;
DROP FUNCTION IF EXISTS create_service_key_policy_audit_log();

ALTER TABLE service_keys
    DROP CONSTRAINT IF EXISTS service_keys_credential_policy_id_fkey,
    ADD CONSTRAINT service_keys_credential_policy_id_fkey
        FOREIGN KEY (credential_policy_id) REFERENCES credential_policies (id)
        NOT VALID;
