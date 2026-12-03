-- 083_aauth_auth_tokens.down.sql
SET LOCAL lock_timeout = '3s';
ALTER TABLE credential_policies DROP COLUMN IF EXISTS aauth_preapproved_scopes;

DELETE FROM aauth_ps_consents WHERE kind <> 'person';
ALTER TABLE aauth_ps_consents DROP CONSTRAINT IF EXISTS aauth_ps_consents_pkey;
ALTER TABLE aauth_ps_consents ADD PRIMARY KEY (identity_id, person_user_id, resource);
ALTER TABLE aauth_ps_consents DROP COLUMN IF EXISTS scope, DROP COLUMN IF EXISTS kind;

DELETE FROM aauth_ps_pending WHERE kind <> 'person';
DROP INDEX IF EXISTS idx_aauth_ps_pending_open;
CREATE UNIQUE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
    ON aauth_ps_pending (identity_id, resource) WHERE status = 'pending';
ALTER TABLE aauth_ps_pending DROP COLUMN IF EXISTS auth_request, DROP COLUMN IF EXISTS scope, DROP COLUMN IF EXISTS kind;
