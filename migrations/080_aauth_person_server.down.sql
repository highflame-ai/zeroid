-- 080_aauth_person_server.down.sql
ALTER TABLE credential_policies DROP COLUMN IF EXISTS aauth_consent_ttl_seconds;
DROP TABLE IF EXISTS aauth_ps_consents;
DROP TABLE IF EXISTS aauth_ps_pending;
