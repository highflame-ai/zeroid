-- 084_service_keys_policy_fk_set_null.up.sql
-- Deleting a credential policy clears it from the revoked API keys that name
-- it, instead of being refused for as long as any key row names it (#536).
--
-- service_keys.credential_policy_id (006) is a foreign key with no ON DELETE
-- action, and a revoked key keeps its row for the audit trail, so a policy
-- that any key ever named could never be deleted. The delete guard
-- (CredentialPolicyRepository.Delete) now counts only active keys, expired or
-- not: a revoked key never authenticates again, so it no longer holds its
-- policy. ON DELETE SET NULL lets the delete through, and each revoked key
-- that named the policy keeps its row with credential_policy_id NULL. The
-- guard refuses while any active key names the policy, so through the API
-- the action only ever reaches revoked keys.
--
-- AUDIT. The SET NULL is an UPDATE of the key row, and neither key audit
-- trigger (047, 066) fires on it: one is for INSERT, the other for an UPDATE
-- OF state. A third trigger records every change of a key's
-- credential_policy_id as UPDATE_KEY_POLICY, with the policy the key had in
-- old_data, so the key's history still names it once the policy row is gone.
-- The caller is the transaction's zeroid.audit_actor, which the policy delete
-- sets: whoever deleted the policy. As 066, a failed audit insert fails the
-- change.
--
-- THE NAME. 006 declares the key inline, so PostgreSQL named it
-- service_keys_credential_policy_id_fkey. A deployment whose service_keys
-- table predates 006 kept that table as it was (CREATE TABLE IF NOT EXISTS,
-- #196), and its key may be named otherwise, or missing. So every foreign key
-- from this column to credential_policies is dropped by its catalog entry,
-- whatever its name, and the new one takes the default name.
--
-- LOCK POSTURE (cf. 047/066). golang-migrate runs this file as one implicit
-- transaction, so the locks are held until it commits. Dropping the old key
-- takes ACCESS EXCLUSIVE on service_keys and on credential_policies (its
-- action triggers live there), so the file takes both up front, service_keys
-- first, the order a key insert takes them (its row, then the policy its
-- foreign key checks). Everything after is catalog-only: the new key is NOT
-- VALID, so it checks every new write and scans no existing row. Every
-- existing row already satisfies it, since the old key held them to the same
-- rule, and 085 records that in its own transaction, under locks that let
-- reads and writes continue. Once acquired, the locks are held for well under
-- a millisecond; while the LOCK waits for in-flight transactions, new reads of
-- both tables (every API key check, every policy read) queue behind it, so
-- lock_timeout is short. One race is left: a policy delete holds
-- credential_policies and then reads service_keys, so if it meets this
-- migration, PostgreSQL's deadlock detector aborts one of the two. A failed
-- run leaves (84, dirty): recover with `migrate force 83` and run it again.
SET LOCAL lock_timeout = '3s';

LOCK TABLE service_keys, credential_policies IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    fk TEXT;
BEGIN
    FOR fk IN
        SELECT c.conname
          FROM pg_constraint c
          JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
         WHERE c.conrelid = 'service_keys'::regclass
           AND c.contype = 'f'
           AND c.confrelid = 'credential_policies'::regclass
           AND cardinality(c.conkey) = 1
           AND a.attname = 'credential_policy_id'
    LOOP
        EXECUTE format('ALTER TABLE service_keys DROP CONSTRAINT %I', fk);
    END LOOP;
END
$$;

ALTER TABLE service_keys
    ADD CONSTRAINT service_keys_credential_policy_id_fkey
    FOREIGN KEY (credential_policy_id) REFERENCES credential_policies (id)
    ON DELETE SET NULL
    NOT VALID;

-- Never copy key_hash.
CREATE OR REPLACE FUNCTION create_service_key_policy_audit_log()
RETURNS trigger
LANGUAGE plpgsql
AS $BODY$
BEGIN
    IF TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'create_service_key_policy_audit_log() may only run as an AFTER trigger';
    END IF;

    INSERT INTO identity_audit_logs (
        account_id, project_id, caller_user_id, identity_id,
        table_name, action, status, old_data, new_data, created_at
    ) VALUES (
        NEW.account_id,
        COALESCE(NEW.project_id, ''),
        LEFT(COALESCE(current_setting('zeroid.audit_actor', true), ''), 255),
        COALESCE(NEW.identity_id::text, ''),
        TG_TABLE_NAME,
        'UPDATE_KEY_POLICY',
        'SUCCESS',
        jsonb_build_object('key_id', OLD.id, 'credential_policy_id', OLD.credential_policy_id),
        jsonb_build_object(
            'key_id', NEW.id,
            'name', NEW.name,
            'key_prefix', NEW.key_prefix,
            'product', NEW.product,
            'state', NEW.state,
            'credential_policy_id', NEW.credential_policy_id
        ),
        current_timestamp
    );

    RETURN NULL;
END;
$BODY$;

-- UPDATE OF the column: usage bookkeeping and revocation never write it, so
-- they never reach this trigger.
DROP TRIGGER IF EXISTS service_key_audit_policy_trigger ON service_keys;
CREATE TRIGGER service_key_audit_policy_trigger
    AFTER UPDATE OF credential_policy_id ON service_keys
    FOR EACH ROW
    WHEN (OLD.credential_policy_id IS DISTINCT FROM NEW.credential_policy_id)
    EXECUTE FUNCTION create_service_key_policy_audit_log();
