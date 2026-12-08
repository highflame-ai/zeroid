-- 080_cascades_stay_inside_the_account.up.sql
-- Holds the account boundary in the descendant walk of every remaining
-- recursive revocation cascade, as 079 did for the per-principal one.
--
-- WHAT WAS WRONG. Each cascade seeds inside one account and then descends on
-- the parent link alone (JOIN chain ON ic.parent_jti = chain.jti). Nothing in
-- that step read account_id, so a credential in ANOTHER account whose
-- parent_jti named a revoked root was visited, and the final UPDATE revoked
-- it. Proven per function in tests/integration/cascade_account_boundary_test.go,
-- which seeds exactly that row and fails against 031 and 043.
--
-- HOW REACHABLE IT IS TODAY. Not, through token exchange: that path refuses a
-- subject_token and actor_token in different tenants, so it cannot write a
-- child whose parent lives elsewhere. Defence in depth, for the same reason as
-- 079: the guard lives in one mint path, the cascades are shared by all of
-- them, and the platform rule is that every query carries its tenant.
--
-- THE THREE FUNCTIONS, each redefined from its latest version:
--   revoke_credentials_cascade  (031) — keyed by identity, with no account
--     parameter. The seed row's own account is carried down the walk instead,
--     so no caller changes: one identity lives in one account.
--   revoke_credential_cascade   (031) — compares to its p_account_id.
--   revoke_credentials_by_owner (043) — compares to its p_account_id; 043's
--     input guards are kept word for word.
--
-- WHY A PREDICATE ON THE WALK, as in 079: stopping the traversal is stronger
-- than discarding its results, because a foreign row cannot then bridge back
-- into the account through its own children.
--
-- THE PLAN PIN. 060 pins revoke_credential_cascade to index nested loops with
-- function-level settings, and CREATE OR REPLACE FUNCTION silently drops
-- those. 060's ALTER is repeated below, after the redefinition, so the pin
-- survives (TestCascadeFunctionsPinIndexWalk checks it). The two bulk
-- cascades carry no such settings, by design, and get none here.
--
-- Catalog-only: no table is read or rewritten, nothing locks, and re-running
-- it is harmless. A failed run leaves (80, dirty): recover with
-- `migrate force 79`.

CREATE OR REPLACE FUNCTION revoke_credentials_cascade(
    p_identity_id UUID,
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
    RETURN QUERY
    WITH RECURSIVE chain(id, jti, account_id, depth) AS (
        -- The seed carries its own account: one identity lives in one account,
        -- and this function takes no account parameter to compare against.
        SELECT ic.id, ic.jti, ic.account_id, 0
        FROM issued_credentials ic
        WHERE ic.identity_id = p_identity_id
        UNION ALL
        SELECT ic.id, ic.jti, ic.account_id, chain.depth + 1
        FROM issued_credentials ic
        JOIN chain ON ic.parent_jti = chain.jti
                  AND ic.account_id = chain.account_id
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

ALTER FUNCTION revoke_credential_cascade(uuid, text, text, timestamptz, text)
    SET enable_hashjoin = off
    SET enable_mergejoin = off;

CREATE OR REPLACE FUNCTION revoke_credentials_by_owner(
    p_owner_user_id TEXT,
    p_account_id    TEXT,
    p_revoked_at    TIMESTAMPTZ,
    p_reason        TEXT
) RETURNS TABLE(
    jti         VARCHAR(255),
    identity_id UUID,
    account_id  VARCHAR(255),
    project_id  VARCHAR(255),
    expires_at  TIMESTAMPTZ
) AS $$
BEGIN
    IF p_owner_user_id IS NULL
       OR btrim(p_owner_user_id, E' \t\n\r\f\v') = ''
       OR p_owner_user_id <> btrim(p_owner_user_id, E' \t\n\r\f\v') THEN
        RAISE EXCEPTION
            'revoke_credentials_by_owner: p_owner_user_id must be trimmed and non-empty (an empty owner matches every ownerless identity in the account; a padded one silently matches nothing)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_account_id IS NULL
       OR btrim(p_account_id, E' \t\n\r\f\v') = ''
       OR p_account_id <> btrim(p_account_id, E' \t\n\r\f\v') THEN
        RAISE EXCEPTION
            'revoke_credentials_by_owner: p_account_id must be trimmed and non-empty (tenant scope is required)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH RECURSIVE chain(id, jti, depth) AS (
        SELECT ic.id, ic.jti, 0
        FROM issued_credentials ic
        JOIN identities i ON i.id = ic.identity_id
        WHERE i.owner_user_id = p_owner_user_id
          AND i.account_id    = p_account_id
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
END;
$$ LANGUAGE plpgsql;
