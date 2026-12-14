-- 089_service_keys_credential_policy_index.down.sql
-- Reverses 089. Not CONCURRENTLY: the runner sends this file as one
-- transaction. Dropping an index is catalog-only, so the lock is held briefly
-- once acquired; lock_timeout keeps it from queueing behind long transactions.
-- Policy deletes go back to reading the whole service_keys table.
SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS idx_service_keys_credential_policy_id;
