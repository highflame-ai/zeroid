-- 082_aauth_person_server.down.sql
SET LOCAL lock_timeout = '3s';
DELETE FROM external_issuer_bindings WHERE issuer_id IN (SELECT id FROM external_issuers WHERE kind = 'aauth_agent_provider');
DELETE FROM external_issuers WHERE kind = 'aauth_agent_provider';
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_first_contact_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_first_contact_check CHECK (
    first_contact IN ('off', 'discover', 'adopt')
    AND (first_contact = 'off' OR first_contact_project_id <> '')
    AND (first_contact <> 'adopt' OR first_contact_owner_user_id <> '')
    AND (first_contact = 'adopt' OR first_contact_credential_policy_id = '')
);
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_audiences_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_check
    CHECK (kind = 'person' OR cardinality(audiences) > 0);
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_kind_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_kind_check CHECK (kind IN ('person', 'workload'));
ALTER TABLE external_issuers ALTER COLUMN kind TYPE VARCHAR(16);
ALTER TABLE credential_policies DROP COLUMN IF EXISTS aauth_consent_ttl_seconds;
DROP TABLE IF EXISTS aauth_ps_rate_limits;
DROP TABLE IF EXISTS aauth_ps_remote_issued;
DROP TABLE IF EXISTS aauth_ps_revocations_received;
DROP TABLE IF EXISTS aauth_ps_consents;
DROP TABLE IF EXISTS aauth_ps_pending;
