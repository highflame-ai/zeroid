-- 082_revoke_cascade_children_in_flight.up.sql
-- A child token issued while its parent is being revoked must not outlive
-- it. Issuance locks the parent row FOR SHARE while it inserts the child and
-- refuses a revoked parent (CredentialRepository.Create); this redefinition
-- runs the subtree walk a second time, which revokes children committed
-- while the first walk waited on that lock. The walk itself is unchanged
-- (migration 081's, which holds the account boundary on every step), and the
-- index-walk pin of migration 060 is reapplied, since CREATE OR REPLACE
-- drops it.
--
-- What neither pass catches (a child of an expired, unrevoked token in the
-- subtree, which the walk does not lock; a credential issued during an
-- identity, owner or principal cascade, which take no lock at all) the
-- service sweeps up after a delay (CredentialService.sweepLater).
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
    -- Twice. The statement walks the subtree in one snapshot, so a child
    -- whose insert committed after it began is missed, even though its
    -- UPDATE waited on that insert's FOR SHARE lock on the parent
    -- (CredentialRepository.Create). The second pass takes a fresh snapshot,
    -- finds such a child and revokes it; rows the first pass revoked are
    -- skipped (is_revoked), so each row is returned once. Once the first
    -- pass holds a parent's row, no new child can be inserted under it: the
    -- insert waits, then sees the parent revoked and is refused.
    FOR pass IN 1..2 LOOP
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
    END LOOP;
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION revoke_credential_cascade(uuid, text, text, timestamptz, text)
    SET enable_hashjoin = off
    SET enable_mergejoin = off;

-- When a credential's row was written, by the database's clock: its
-- inserting transaction's start. A bulk revocation sweeps, a little later,
-- the live credentials inserted before it ended (in flight while it ran)
-- and leaves those inserted after, with no clock comparison between
-- replicas. Existing rows take the time of this migration.
ALTER TABLE issued_credentials ADD COLUMN IF NOT EXISTS inserted_at TIMESTAMPTZ NOT NULL DEFAULT now();
