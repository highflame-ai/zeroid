-- 080_aauth_person_server.down.sql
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
DROP TABLE IF EXISTS aauth_ps_remote_issued;
DROP TABLE IF EXISTS aauth_ps_revocations_received;
DROP TABLE IF EXISTS aauth_ps_consents;
DROP TABLE IF EXISTS aauth_ps_pending;

-- The revoke cascade without the sweep: migration 031's, with 060's pin.
CREATE OR REPLACE FUNCTION revoke_credential_cascade(
    p_id         UUID,
    p_account_id TEXT,
    p_project_id TEXT,
    p_revoked_at TIMESTAMPTZ,
    p_reason     TEXT
) RETURNS TABLE(
    jti         VARCHAR(255),
    identity_id UUID,
    account_id  VARCHAR(255),
    project_id  VARCHAR(255),
    expires_at  TIMESTAMPTZ
) AS $$
BEGIN
    RETURN QUERY
    WITH RECURSIVE chain(id, jti, depth) AS (
        SELECT ic.id, ic.jti, 0
        FROM issued_credentials ic
        WHERE ic.id         = p_id
          AND ic.account_id = p_account_id
          AND ic.project_id = p_project_id
        UNION ALL
        SELECT ic.id, ic.jti, chain.depth + 1
        FROM issued_credentials ic
        JOIN chain ON ic.parent_jti = chain.jti
        WHERE chain.depth < 50
    )
    CYCLE jti SET is_cycle TO TRUE DEFAULT FALSE USING cycle_path
    , revoked AS (
        UPDATE issued_credentials ic
        SET is_revoked    = TRUE,
            revoked_at    = p_revoked_at,
            revoke_reason = p_reason
        WHERE ic.id IN (SELECT c.id FROM chain c WHERE NOT c.is_cycle)
          AND ic.is_revoked = FALSE
          AND ic.expires_at > p_revoked_at
        RETURNING ic.jti, ic.identity_id, ic.account_id, ic.project_id, ic.expires_at
    )
    SELECT r.jti, r.identity_id, r.account_id, r.project_id, r.expires_at
    FROM revoked r;
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION revoke_credential_cascade(uuid, text, text, timestamptz, text)
    SET enable_hashjoin = off
    SET enable_mergejoin = off;
