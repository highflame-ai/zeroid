-- Revokes the credentials issued from one API key, with everything delegated
-- from them. The walk is migration 079's: it crosses dead intermediates, holds
-- the account boundary on every step, and returns exactly the rows that were
-- live and are now revoked.
--
-- It starts only from the key's tokens that are live or expired within the last
-- hour. A token exchanged from an api_key token never outlives it, so older ones
-- have nothing live below them, and a busy key has a great many (audit rows).
-- The hour is margin.
--
-- LOCK POSTURE: as in migration 073, the index build is not CONCURRENT, so
-- writes to issued_credentials wait for one scan of the table (the index
-- itself starts empty). A large installation can apply 102, build the index by
-- hand, then deploy, and the statement below does nothing:
--
--     CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_issued_credentials_api_key_id
--         ON issued_credentials (api_key_id) WHERE api_key_id IS NOT NULL;
--
-- Check pg_index.indisvalid afterwards: a failed concurrent build leaves an
-- invalid index that IF NOT EXISTS would skip.
SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS idx_issued_credentials_api_key_id
    ON issued_credentials (api_key_id)
    WHERE api_key_id IS NOT NULL;

CREATE OR REPLACE FUNCTION revoke_credentials_by_api_key(
    p_api_key_id  UUID,
    p_account_id  TEXT,
    p_revoked_at  TIMESTAMPTZ,
    p_reason      TEXT
) RETURNS TABLE(
    jti         VARCHAR(255),
    identity_id UUID,
    account_id  VARCHAR(255),
    project_id  VARCHAR(255),
    expires_at  TIMESTAMPTZ
) AS $$
BEGIN
    -- Twice, as in migration 092: the first pass waits on the lock a delegated
    -- child's insert holds on its parent, but does not see that child. The
    -- second takes a fresh snapshot and does. Rows already revoked are skipped.
    FOR pass IN 1..2 LOOP
        RETURN QUERY
        WITH RECURSIVE chain(id, jti, depth) AS (
            SELECT ic.id, ic.jti, 0
            FROM issued_credentials ic
            WHERE ic.api_key_id = p_api_key_id
              AND ic.account_id = p_account_id
              AND ic.expires_at > p_revoked_at - interval '1 hour'
            UNION ALL
            SELECT ic.id, ic.jti, chain.depth + 1
            FROM issued_credentials ic
            JOIN chain ON ic.parent_jti = chain.jti
            WHERE chain.depth < 50
              AND ic.account_id = p_account_id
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
    END LOOP;
END;
$$ LANGUAGE plpgsql;
