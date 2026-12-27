-- 100_service_keys_inherit_identity_policy.up.sql
-- An API key follows its identity's current credential policy.
--
-- Until now every key stored a credential policy, and a key created without
-- one stored a copy of its identity's policy at that moment. Token issuance
-- holds a key to its stored policy and to its identity's, so after an
-- identity moved to another policy its old keys stayed bound to the old one:
-- a move to a wider policy did not reach them. A key now stores a policy only
-- when it was given one of its own, other than its identity's.
--
-- A stored policy is equal to the identity's today for two kinds of key: a
-- key that got a copy of (or named) its identity's policy, which should now
-- follow the identity, and a key narrowed on purpose to a policy its
-- identity moved to later, which must keep it: cleared, it would widen with
-- the identity's next move. Only the audit log tells them apart, so this
-- clears the stored policy of an active key linked to an identity only when
-- the log shows that the policy is the one that governed the identity when
-- the key was created and that nothing changed which policy governs it since:
--
--   * The key's creation is in the log after 066 (its CREATE_KEY row has a
--     transaction id; 067 gave rows written before 066 the id 0, and keys
--     from before 047 have no such row). Before 066 a failed audit insert
--     did not fail the change, so an older key's history may have gaps.
--   * No update of the identity changed its credential_policy_id at or after
--     an hour before the key was created. A row carries the start time of the
--     transaction that wrote it, so a change that committed after the key
--     can carry an earlier time; the hour covers that. CREATE rows are not
--     changes: an identity is created before its first key.
--   * For an identity that names no policy, and so follows its tenant's
--     default: the key stores the tenant's one active policy named default,
--     and in the same window no policy named default (before or after) was
--     renamed, turned on or off, or deleted. Credential policies are in the
--     log from 066. A tenant with more than one active policy named default
--     has no single default, so its keys are left as they are.
--
-- Such a key is governed by the same policy before and after, so no key
-- gains or loses anything now; it only follows its identity from here on.
-- Every other key keeps its stored policy and stays bound to it and to its
-- identity's, the narrower of the two; rotating a key gives it its
-- identity's policy alone. Keys with no identity, and revoked keys, are left
-- as they are.
--
-- Each cleared key gets an UPDATE_KEY_POLICY audit row, as a policy delete
-- writes for the keys it clears: old_data names the policy the key stored.
--
-- COST. The log is read by the three subqueries below, a pass each, before
-- any key is locked. Nested loops are off for this file: the planner cannot
-- estimate the join on the log's text key ids, takes it for one row, and a
-- nested loop then reads a whole side again for each key. Under EXPLAIN
-- ANALYZE on PostgreSQL 17, with 200,000 keys and a 1.7 GB log of 1.2
-- million rows, the statement took 20 s with hash joins and 97 s with nested
-- loops allowed, and the 93,000 keys it cleared were locked for its last
-- 14 s, until the commit.
SET LOCAL lock_timeout = '5s';
SET LOCAL enable_nestloop = off;

WITH tenant_default AS (
    SELECT account_id, project_id, (array_agg(id))[1] AS id
    FROM credential_policies
    WHERE name = 'default'
      AND is_active
    GROUP BY account_id, project_id
    HAVING count(*) = 1
),
created_after_066 AS (
    SELECT DISTINCT new_data->>'key_id' AS key_id
    FROM identity_audit_logs
    WHERE table_name = 'service_keys'
      AND action = 'CREATE_KEY'
      AND txid <> '0'::xid8
),
policy_moved AS (
    SELECT identity_id, max(created_at) AS last_at
    FROM identity_audit_logs
    WHERE table_name = 'identities'
      AND action = 'UPDATE'
      AND (old_data->>'credential_policy_id') IS DISTINCT FROM (new_data->>'credential_policy_id')
    GROUP BY identity_id
),
default_changed AS (
    SELECT account_id, project_id, max(created_at) AS last_at
    FROM identity_audit_logs
    WHERE table_name = 'credential_policies'
      AND action IN ('UPDATE', 'DELETE')
      AND 'default' IN (old_data->>'name', new_data->>'name')
      AND (    action = 'DELETE'
            OR (old_data->>'name') IS DISTINCT FROM (new_data->>'name')
            OR (old_data->>'is_active') IS DISTINCT FROM (new_data->>'is_active'))
    GROUP BY account_id, project_id
),
target AS (
    SELECT sk.id, sk.credential_policy_id AS policy_id
    FROM service_keys AS sk
    JOIN identities AS i
      ON i.id = sk.identity_id
     AND i.account_id = sk.account_id
     AND i.project_id = sk.project_id
    JOIN created_after_066 AS c
      ON c.key_id = sk.id::text
    LEFT JOIN policy_moved AS pm
      ON pm.identity_id = sk.identity_id::text
    LEFT JOIN tenant_default AS d
      ON d.account_id = i.account_id
     AND d.project_id = i.project_id
    LEFT JOIN default_changed AS dc
      ON dc.account_id = i.account_id
     AND dc.project_id = i.project_id
    WHERE sk.state = 'active'
      AND sk.credential_policy_id IS NOT NULL
      AND (pm.last_at IS NULL OR pm.last_at < sk.created_at - INTERVAL '1 hour')
      AND (
            sk.credential_policy_id = i.credential_policy_id
         OR (    i.credential_policy_id IS NULL
             AND sk.credential_policy_id = d.id
             AND (dc.last_at IS NULL OR dc.last_at < sk.created_at - INTERVAL '1 hour'))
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
