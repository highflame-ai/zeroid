-- 100_service_keys_inherit_identity_policy.down.sql
-- Reverses 100 for the code before it, which stored a policy on every key:
-- each active key that stores no policy and is linked to an identity stores
-- the policy that governs its identity today (the identity's own, or its
-- tenant's default). No key gains or loses anything now. Keys that 100
-- cleared and keys created since are treated alike. The audit rows 100 wrote
-- are kept. A tenant with more than one active policy named default gets the
-- oldest, so the script does not fail on it.
SET LOCAL lock_timeout = '5s';

UPDATE service_keys AS sk
SET credential_policy_id = COALESCE(i.credential_policy_id, (
        SELECT cp.id FROM credential_policies AS cp
        WHERE cp.account_id = i.account_id
          AND cp.project_id = i.project_id
          AND cp.name = 'default'
          AND cp.is_active
        ORDER BY cp.created_at, cp.id
        LIMIT 1
    )),
    updated_at = NOW()
FROM identities AS i
WHERE i.id = sk.identity_id
  AND i.account_id = sk.account_id
  AND i.project_id = sk.project_id
  AND sk.state = 'active'
  AND sk.credential_policy_id IS NULL;
