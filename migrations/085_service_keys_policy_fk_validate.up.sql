-- 085_service_keys_policy_fk_validate.up.sql
-- Validate the foreign key 084 added NOT VALID. Every row already satisfies
-- it (006's key held them to the same rule), so this only records that, which
-- the planner and pg_dump read.
--
-- LOCK POSTURE. A file of its own, so a transaction of its own: VALIDATE
-- CONSTRAINT takes SHARE UPDATE EXCLUSIVE on service_keys and ROW SHARE on
-- credential_policies, so key and policy reads and writes go on while it
-- scans service_keys once. Inside 084's transaction the same scan would have
-- held ACCESS EXCLUSIVE on both tables. Waiting for its locks queues only
-- other DDL and VACUUM; lock_timeout bounds that wait. A failed run leaves
-- (85, dirty): recover with `migrate force 84` and run it again.
--
-- Only a deployment whose service_keys table predates 006 without this key
-- (see 084) can hold a key that names a policy that no longer exists. The
-- validation then fails, naming one such policy id. That key cannot mint
-- today: its policy lookup fails. List them with
--   SELECT id, state FROM service_keys sk
--    WHERE credential_policy_id IS NOT NULL
--      AND NOT EXISTS (SELECT 1 FROM credential_policies cp WHERE cp.id = sk.credential_policy_id);
-- revoke any that is active (POST /api-keys/{id}/revoke), set their
-- credential_policy_id to NULL, then `migrate force 84` and run it again. Do
-- not set NULL on an active key: a key with no policy is bounded by its
-- identity's policy alone.
SET LOCAL lock_timeout = '5s';

ALTER TABLE service_keys VALIDATE CONSTRAINT service_keys_credential_policy_id_fkey;
