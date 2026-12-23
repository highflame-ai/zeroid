-- 098_aauth_ps_conformance.up.sql
-- AAuth Protocol 1.0 conformance for the Person Server.
--
-- Account binding: a resource token's `account` names which of the
-- person's accounts at the resource a grant is for, and different accounts
-- yield different auth tokens. A pending request and a remembered decision
-- are therefore for one account ('' for none, and for person tokens).
--
-- ROLLOUT. Only deployments with aauth.person_server enabled are affected.
-- Once the keys below are replaced, a pod on the previous release answers 500
-- to an agent whose request needs a person, and to every decision, until it is
-- replaced: its ON CONFLICT clauses name the old keys. Rolling the application
-- back past this release means running this migration down first.
SET LOCAL lock_timeout = '3s';

ALTER TABLE aauth_ps_pending ADD COLUMN IF NOT EXISTS account TEXT NOT NULL DEFAULT '';
-- A waiting auth request already holds its account in the verified request
-- it keeps; the person must see it, and the decision is remembered for it.
-- Accounts had no length limit before (now 256 bytes, so the index entry
-- stays bounded): a waiting request with a longer one is expired, and the
-- agent asks again, rather than its account truncated.
UPDATE aauth_ps_pending SET status = 'expired'
    WHERE kind = 'auth' AND status = 'pending' AND octet_length(auth_request->>'account') > 256;
UPDATE aauth_ps_pending SET account = auth_request->>'account'
    WHERE kind = 'auth' AND status = 'pending' AND COALESCE(auth_request->>'account', '') <> '';
DROP INDEX IF EXISTS idx_aauth_ps_pending_open;
CREATE UNIQUE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
    ON aauth_ps_pending (identity_id, kind, resource, scope, account) WHERE status = 'pending';

ALTER TABLE aauth_ps_consents ADD COLUMN IF NOT EXISTS account TEXT NOT NULL DEFAULT '';
-- An auth approval remembered before now did not record which account it
-- was for, so none can be read as any one account's: the agent asks again.
DELETE FROM aauth_ps_consents WHERE kind = 'auth' AND approved;
ALTER TABLE aauth_ps_consents DROP CONSTRAINT IF EXISTS aauth_ps_consents_pkey;
ALTER TABLE aauth_ps_consents ADD PRIMARY KEY (identity_id, person_user_id, resource, kind, scope, account);

-- Interaction codes are single-use: the person's arrival with a code
-- consumes it and is recorded here, so a poll says
-- "interacting", and a request that then expires undecided is "abandoned".
ALTER TABLE aauth_ps_pending ADD COLUMN IF NOT EXISTS interacting_at TIMESTAMPTZ;

-- A Person Server records each person token's jti, aud and exp ("Person
-- Token", Retention); issued_credentials had no aud. Set for AAuth tokens
-- only. Nullable, so adding it rewrites nothing.
ALTER TABLE issued_credentials ADD COLUMN IF NOT EXISTS audience TEXT[];
