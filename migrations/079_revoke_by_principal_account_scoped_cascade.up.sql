-- 079_revoke_by_principal_account_scoped_cascade.up.sql
-- Human-rooted delegation (highflame-architecture#359). Holds the account
-- boundary in the per-principal cascade's recursive step, not only in its seed.
--
-- WHAT WAS WRONG. Migration 073 seeds the walk inside one account:
--
--     WHERE ic.account_id    = p_account_id
--       AND ic.principal_iss = p_principal_iss
--       AND ic.principal_sub = p_principal_sub
--
-- and then descends on the parent link alone:
--
--     JOIN chain ON ic.parent_jti = chain.jti
--     WHERE chain.depth < 50
--
-- Nothing in that step reads account_id. A credential in ANOTHER account whose
-- parent_jti names a revoked root is therefore visited, and the final UPDATE
-- revokes it. One tenant's offboarding reaches into another tenant's live
-- tokens. The integration test TestRevokeUserChains_CascadeStaysInsideTheAccount
-- seeds exactly that row and fails against 073.
--
-- HOW REACHABLE IT IS TODAY. Not, through token exchange: that path refuses an
-- exchange whose subject_token and actor_token are in different tenants
-- ("subject_token and actor_token must belong to the same tenant"), so it
-- cannot write a child whose parent lives elsewhere. This migration is defence
-- in depth. It matters because the guard lives in ONE of several mint paths
-- while the cascade is shared by all of them, and because a cascade that can
-- cross tenants is one bad INSERT away from doing so. The platform rule is
-- that every query carries its tenant; this one did not.
--
-- WHY A PREDICATE AND NOT A FILTER ON THE UPDATE. Stopping the traversal is
-- stronger than discarding its results: a foreign row cannot then act as a
-- bridge back into this account through its own children, and the walk does
-- less work. The composite index (account_id, principal_iss, principal_sub)
-- does not serve this join — parent_jti has its own index — so the predicate
-- is a cheap filter on rows the join already found.
--
-- SCOPE. This changes 073's function only. revoke_credentials_by_owner
-- (migration 041) and the credential cascade (031) descend the same unfiltered
-- way, and 073 copied them. Those are tracked separately: changing a cascade
-- that the identity, credential and owner paths all share is not a change to
-- make inside a revocation fix.
--
-- Catalog-only: no table is read or rewritten, nothing locks, and re-running it
-- is harmless. A failed run leaves (79, dirty): recover with `migrate force 78`.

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
        -- Unchanged from 073: every credential whose principal IS this person,
        -- in this account.
        SELECT ic.id, ic.jti, 0
        FROM issued_credentials ic
        WHERE ic.account_id    = p_account_id
          AND ic.principal_iss = p_principal_iss
          AND ic.principal_sub = p_principal_sub
        UNION ALL
        -- Descendants, inside this account. The walk still does not re-check
        -- the principal — RFC 8693 fixes `sub` for the life of a chain, so a
        -- row reached from a seed dies with its root whatever it claims — but
        -- it now refuses to leave the tenant it started in.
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
END;
$$ LANGUAGE plpgsql;
