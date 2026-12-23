-- 098_aauth_ps_conformance.down.sql
SET LOCAL lock_timeout = '3s';

ALTER TABLE aauth_ps_pending DROP COLUMN IF EXISTS interacting_at;
ALTER TABLE issued_credentials DROP COLUMN IF EXISTS audience;

-- Rows for a named account would collide once the column goes.
DELETE FROM aauth_ps_consents WHERE account <> '';
ALTER TABLE aauth_ps_consents DROP CONSTRAINT IF EXISTS aauth_ps_consents_pkey;
ALTER TABLE aauth_ps_consents ADD PRIMARY KEY (identity_id, person_user_id, resource, kind, scope);
ALTER TABLE aauth_ps_consents DROP COLUMN IF EXISTS account;

UPDATE aauth_ps_pending SET status = 'expired' WHERE account <> '' AND status = 'pending';
DROP INDEX IF EXISTS idx_aauth_ps_pending_open;
CREATE UNIQUE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
    ON aauth_ps_pending (identity_id, kind, resource, scope) WHERE status = 'pending';
ALTER TABLE aauth_ps_pending DROP COLUMN IF EXISTS account;
