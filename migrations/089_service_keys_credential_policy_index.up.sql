-- 089_service_keys_credential_policy_index.up.sql
-- Index the keys that name a credential policy.
--
-- service_keys.credential_policy_id (006) has had no index. A policy delete
-- reads the keys that name the policy three times: the count of active keys,
-- the clear of revoked keys (clearRevokedKeyPolicies), and the foreign key's
-- own check when the policy row goes. With no index, each one read the whole
-- table, so the delete's cost grew with every key in every tenant.
--
-- Partial on credential_policy_id IS NOT NULL: a key with no policy of its
-- own (the common case, and every revoked key whose policy was deleted) is
-- never looked up by policy, and adds nothing to the index.
--
-- LOCK POSTURE (cf. 059/068/072). Non-CONCURRENT inside golang-migrate's
-- implicit transaction (the runner sends each file as one statement string),
-- so writes to service_keys (key creation, revocation, last-used updates)
-- wait for one scan of the table; reads, and so key validation, do not.
-- lock_timeout bounds the wait for the lock, not the build. Large
-- installations can build it out of band first, from one session, with
--   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_service_keys_credential_policy_id
--       ON service_keys (credential_policy_id)
--       WHERE credential_policy_id IS NOT NULL;
-- check it finished (a failed concurrent build leaves an INVALID index that
-- IF NOT EXISTS would then skip: drop it and build it again)
--   SELECT i.indisvalid FROM pg_index i
--   JOIN pg_class c ON c.oid = i.indexrelid
--   WHERE c.relname = 'idx_service_keys_credential_policy_id';
-- and this migration becomes a no-op. A failed run leaves (89, dirty):
-- recover with `migrate force 88`.
SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS idx_service_keys_credential_policy_id
    ON service_keys (credential_policy_id)
    WHERE credential_policy_id IS NOT NULL;
