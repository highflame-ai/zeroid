-- 073_revoke_by_principal.up.sql
-- Human-rooted delegation, phase 2 (highflame-architecture#359; zeroid work is
-- tracked in highflame-authn#226). This is the second half of migration 048,
-- which stored every credential's principal as an RFC 9493 issuer-plus-subject
-- pair and said: "No index on the principal columns yet: nothing in this
-- release queries them... The index lands with the per-user revocation query
-- that reads it." This is that query.
--
-- WHY THIS EXISTS. Today the only cascade keyed to a human is
-- revoke_credentials_by_owner (migration 041), which anchors on
-- identities.owner_user_id — the agent's OWNER. A chain rooted in a person's
-- own session has that person as its `sub`, not as any identity's owner, so
-- offboarding Alice revokes every agent Alice owns and nothing that was acting
-- FOR Alice. Those are different sets, and the second one is the one that
-- matters when a person leaves. This function closes that gap.
--
-- Scoped by (account_id, principal_iss, principal_sub) for tenant safety, and
-- because the issuer is load-bearing: two IdPs' `alice` are different people,
-- and matching on the subject alone would revoke across them. A caller that
-- cannot name the issuer must not reach this function.
--
-- Traversal/return semantics are 041's, which are in turn 031's: the recursive
-- walk crosses dead intermediates (no liveness filter in the traversal), the
-- final UPDATE alone decides which visited rows flip (only not-yet-revoked,
-- not-yet-expired), and the returned set is exactly the rows that were live
-- and are now revoked — so the RevocationNotifier fan-out stays accurate and
-- already-dead rows emit no events. Cycle guard plus depth cap 50 match the
-- identity, credential and owner cascades.
--
-- Rows written before migration 048 have NULL principal columns. They are
-- unreachable here by construction (NULL = NULL is never true), which is the
-- documented behaviour from 048: owner revocation keeps working for them.
--
-- LOCK POSTURE (cf. 059/068/072). issued_credentials keeps rows for the whole
-- audit-retention window (migration 037), so it is the largest table here, and
-- 048 anticipated building this index CONCURRENTLY. golang-migrate applies each
-- file in one transaction and CONCURRENTLY cannot run inside a transaction
-- block, so the statement below is non-CONCURRENT: writes to
-- issued_credentials wait for one scan of the table. A large installation
-- builds it by hand first, then deploys, and this migration becomes a no-op:
--
--   1. Build the index, on its own, from one session:
--        CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_issued_credentials_principal
--            ON issued_credentials (account_id, principal_iss, principal_sub)
--            WHERE principal_sub IS NOT NULL;
--        CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_refresh_tokens_principal
--            ON refresh_tokens (account_id, principal_iss, user_id)
--            WHERE principal_iss IS NOT NULL;
--   2. Check that both finished:
--        SELECT c.relname, i.indisvalid FROM pg_index i
--        JOIN pg_class c ON c.oid = i.indexrelid
--        WHERE c.relname IN ('idx_issued_credentials_principal',
--                            'idx_refresh_tokens_principal');
--      A concurrent build that failed leaves an INVALID index that IF NOT
--      EXISTS would then skip: drop it (DROP INDEX CONCURRENTLY <name>) and
--      build it again.
--   3. Deploy. This migration then only creates the function (catalog-only).
--
-- A failed run of this migration leaves (73, dirty): recover with
-- `migrate force 72`.
SET LOCAL lock_timeout = '5s';

-- Partial: only credentials whose principal was recorded. Every row before 048
-- is NULL and can never match the query, so it adds nothing to the index.
CREATE INDEX IF NOT EXISTS idx_issued_credentials_principal
    ON issued_credentials (account_id, principal_iss, principal_sub)
    WHERE principal_sub IS NOT NULL;

-- A refresh family is revoked by (issuer, user), per 048. Partial for the same
-- reason: pre-048 families carry no issuer.
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_principal
    ON refresh_tokens (account_id, principal_iss, user_id)
    WHERE principal_iss IS NOT NULL;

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
        -- The seed is the indexed lookup migration 048 deferred: every
        -- credential whose principal IS this person, in this account.
        SELECT ic.id, ic.jti, 0
        FROM issued_credentials ic
        WHERE ic.account_id    = p_account_id
          AND ic.principal_iss = p_principal_iss
          AND ic.principal_sub = p_principal_sub
        UNION ALL
        -- Descendants. A delegated child carries its own principal (RFC 8693
        -- fixes `sub` for the life of a chain, so it is the same person), but
        -- the walk does not re-check it: a chain reached from a seed row dies
        -- with its root whatever it claims.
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
