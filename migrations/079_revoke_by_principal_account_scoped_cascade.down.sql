-- 079_revoke_by_principal_account_scoped_cascade.down.sql
-- Restores migration 073's function body: the recursive step descends on the
-- parent link alone, so the cascade can leave the account it started in. Only
-- run this to go back to 073; the boundary it drops is the point of 079.
-- Dropping the function instead would break the route that calls it, so this
-- replaces the body rather than removing it.

CREATE OR REPLACE FUNCTION revoke_credentials_by_principal(
    p_account_id     TEXT,
    p_principal_iss  TEXT,
    p_principal_sub  TEXT,
    p_revoked_at     TIMESTAMPTZ,
    p_reason         TEXT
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
        WHERE ic.account_id    = p_account_id
          AND ic.principal_iss = p_principal_iss
          AND ic.principal_sub = p_principal_sub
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
