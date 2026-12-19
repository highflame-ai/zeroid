-- 090_identity_credential_policy_fk_no_action.up.sql
-- The database refuses to delete a credential policy that an identity names.
--
-- 009 added identities.credential_policy_id with ON DELETE SET NULL. An
-- identity with no policy is governed by its tenant's default policy, so
-- deleting a policy moved every identity that named it onto the default: a
-- silent change of its authority. The policy delete path already refuses
-- such a delete with a 409; this makes the foreign key refuse any delete
-- too, as service_keys.credential_policy_id (006) already does for keys.
--
-- PostgreSQL cannot change a foreign key's action in place, so the
-- constraint is dropped and added again, with no ON DELETE action, under the
-- same name: the service matches that name to map a write naming a deleted
-- policy to credential_policy_not_found.
--
-- LOCK POSTURE. Dropping the constraint takes an ACCESS EXCLUSIVE lock on
-- identities until this file commits. NOT VALID keeps that short: the new
-- constraint enforces every write from now on, and no existing row is read
-- here. Every row already satisfies it, since the old constraint held until
-- this transaction dropped it. 091 validates it in its own transaction,
-- under a lock that lets reads and writes continue. lock_timeout bounds the
-- wait for the locks. A failed run leaves (90, dirty): recover with
-- `migrate force 89`.
SET LOCAL lock_timeout = '5s';

ALTER TABLE identities
    DROP CONSTRAINT IF EXISTS identities_credential_policy_id_fkey;

ALTER TABLE identities
    ADD CONSTRAINT identities_credential_policy_id_fkey
    FOREIGN KEY (credential_policy_id) REFERENCES credential_policies (id)
    NOT VALID;
