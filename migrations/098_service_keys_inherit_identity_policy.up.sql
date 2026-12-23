-- 098_service_keys_inherit_identity_policy.up.sql
-- An API key follows its identity's current credential policy.
--
-- Until now every key stored a credential policy, and a key created without
-- one stored a copy of its identity's policy at that moment. Token issuance
-- holds a key to its stored policy and to its identity's, so after an
-- identity moved to another policy its old keys stayed bound to the old one:
-- a move to a wider policy did not reach them. A key now stores a policy only
-- when it was given one of its own, narrower than its identity's.
--
-- This clears the stored policy of each active key linked to an identity
-- where the stored policy is the one that governs the identity today: the
-- identity's own policy, or, for an identity that names none, its tenant's
-- default. Such a key is governed by that same policy before and after, so no
-- key gains or loses anything now; it only follows its identity from here on.
--
-- A key whose stored policy differs from its identity's is left as it is.
-- Nothing recorded tells a key that was given a narrower policy on purpose
-- from a copy made before its identity moved. Both stay bound to their stored
-- policy and to their identity's, which is the narrower of the two; rotating
-- such a key gives it its identity's policy alone. Keys with no identity, and
-- revoked keys, are left as they are.
--
-- Each cleared key gets an UPDATE_KEY_POLICY audit row, as a policy delete
-- writes for the keys it clears: old_data names the policy the key stored.
SET LOCAL lock_timeout = '5s';

WITH target AS (
    SELECT sk.id, sk.credential_policy_id AS policy_id
    FROM service_keys AS sk
    JOIN identities AS i
      ON i.id = sk.identity_id
     AND i.account_id = sk.account_id
     AND i.project_id = sk.project_id
    WHERE sk.state = 'active'
      AND sk.credential_policy_id IS NOT NULL
      AND (
            sk.credential_policy_id = i.credential_policy_id
         OR (i.credential_policy_id IS NULL AND sk.credential_policy_id = (
                SELECT cp.id FROM credential_policies AS cp
                WHERE cp.account_id = i.account_id
                  AND cp.project_id = i.project_id
                  AND cp.name = 'default'
                  AND cp.is_active
            ))
      )
    FOR UPDATE OF sk
),
cleared AS (
    UPDATE service_keys AS sk
    SET credential_policy_id = NULL,
        updated_at = NOW()
    FROM target
    WHERE sk.id = target.id
    RETURNING sk.id, sk.account_id, sk.project_id, sk.identity_id, sk.name,
              sk.key_prefix, sk.product, sk.state, target.policy_id
)
INSERT INTO identity_audit_logs (
    account_id, project_id, caller_user_id, identity_id,
    table_name, action, status, old_data, new_data
)
SELECT account_id, project_id, '', identity_id::text,
       'service_keys', 'UPDATE_KEY_POLICY', 'SUCCESS',
       jsonb_build_object('key_id', id, 'credential_policy_id', policy_id),
       jsonb_build_object('key_id', id, 'name', name, 'key_prefix', key_prefix,
                          'product', product, 'state', state,
                          'credential_policy_id', NULL)
FROM cleared;
