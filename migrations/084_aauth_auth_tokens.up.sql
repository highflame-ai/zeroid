-- 084_aauth_auth_tokens.up.sql
-- AAuth Person Server auth tokens (POST /ps/token): a pending request and a
-- remembered decision are for a kind of token, person or auth, and an auth
-- token's for a scope. A pending auth request keeps what its verified
-- resource token and presented token said (auth_request), so its token is
-- issued as the request was verified.
SET LOCAL lock_timeout = '3s';

ALTER TABLE aauth_ps_pending
    ADD COLUMN IF NOT EXISTS kind VARCHAR(8) NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'auth')),
    ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auth_request JSONB;
-- One open request per agent, kind, resource and scope.
DROP INDEX IF EXISTS idx_aauth_ps_pending_open;
CREATE UNIQUE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
    ON aauth_ps_pending (identity_id, kind, resource, scope) WHERE status = 'pending';

ALTER TABLE aauth_ps_consents
    ADD COLUMN IF NOT EXISTS kind VARCHAR(8) NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'auth')),
    ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '';
ALTER TABLE aauth_ps_consents DROP CONSTRAINT IF EXISTS aauth_ps_consents_pkey;
ALTER TABLE aauth_ps_consents ADD PRIMARY KEY (identity_id, person_user_id, resource, kind, scope);

-- Resource scopes the agents a policy governs get an auth token for with
-- no prompt, at a resource their person has approved them for.
ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS aauth_preapproved_scopes TEXT[];
