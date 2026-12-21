-- 080_identity_discovered_one_per_agent.up.sql
-- At most one discovered identity per (account_id, origin, external_id), in
-- any project of the account (ADR 0009 Amendment 2 (b), INV-DSC-004), and an
-- account-wide index on (account_id, origin, source_id) for the source sweeps
-- and locate, which now span the account's projects.
-- docs/identity-lifecycle.md ("One discovered row per agent") describes the
-- behaviour; this file merges the duplicates that exist today and adds the
-- partial unique index that keeps them from coming back.
--
-- MERGE RULE, per group of discovered rows sharing the key:
--   * winner: the row refreshed most recently (updated_at DESC), then the
--     oldest (created_at ASC), then the lowest id. It stays in its project;
--     moving it to an organization inbox is the relocation endpoint's job.
--   * each loser's live bindings (external_issuer_bindings) are re-pointed to
--     the winner where the winner has none for the same (issuer_id,
--     subject_key), and deleted where it has. A loser's bindings are all
--     disabled (a discovered row's binding is never enabled), so no enabled
--     binding changes.
--   * one identity_audit_logs row per loser, action identity.merged, naming
--     the winner. The loser's earlier audit rows are kept (identity_id is not
--     a foreign key), and the delete itself is audited by the trigger.
--   * a winner without a source_id takes the source_id of its most recently
--     refreshed loser that has one, so source sweeps and locate by source
--     still find the agent (the application's merges do the same).
--   * the losers are deleted, as purge-source deletes discovered rows.
--   * a loser holding any credential (an active service key, an unrevoked
--     issued credential or refresh token, an OAuth client), which a
--     discovered row should never have, is not merged: the migration aborts
--     and names it, so a person looks. So does a loser with an enabled
--     binding or with a parent or children in the registration tree, which
--     a discovered row should never have either: deleting it would drop a
--     binding that authenticates traffic, drop a registered child out of its
--     parent's tree, or orphan the children (parent_identity_id has no
--     foreign key). So does a loser that is an approval channel (sub_type
--     approval_channel), or a winner that is one and has losers: nothing
--     merges an approval channel away or merges into one. The application's
--     merges refuse the same rows. Recover
--     with `migrate force 79`, fix or retire the row, and run it again. Run
--     the PREFLIGHT query below first, so an abort never surprises a deploy.
--   * what else goes with a loser: revoked service keys, proof tokens and
--     attestation records cascade away (the service key trigger audits the
--     keys); revoked issued credentials, refresh tokens and CAE signals keep
--     their rows with identity_id set to NULL.
--
-- LOCK POSTURE. golang-migrate sends the whole file as one statement batch,
-- which PostgreSQL runs as one implicit transaction. It begins with
-- LOCK TABLE identities IN SHARE ROW EXCLUSIVE MODE: reads go on, every
-- write to identities waits until the file commits, so no pod on the old
-- code can insert a duplicate between the merge and the index build. The
-- mode conflicts with itself, so two runners serialize. The losers' rows,
-- and their winners' (whose bindings and source_id the merge writes), are
-- then locked FOR UPDATE in one pass in id order before the losers'
-- credentials are checked: an insert
-- into service_keys, oauth_clients, issued_credentials or refresh_tokens
-- that names a loser takes a key-share lock on it, so it either committed
-- before the check (and aborts the migration) or waits and then fails its
-- foreign key. The data is small (48 groups on prod), so the lock is short.
-- For a large identities table, build the index in a separate
-- CREATE INDEX CONCURRENTLY step as docs/identity-tree.md describes.
-- lock_timeout bounds the wait for the table lock, and statement_timeout how
-- long any one statement holds writes up once it has it: on a table too
-- large for that, the migration aborts instead of stalling writes, and the
-- by-hand path in docs/identity-tree.md applies. A timeout or an abort
-- leaves (80, dirty): recover with `migrate force 79` and run it again.
--
-- ROLLOUT. Once the index exists, a pod on the previous release that ingests
-- an agent already discovered in another project of the account gets a
-- unique violation and answers 409 for that agent (it used to create a
-- duplicate) until it is replaced. Rolling the application back past this
-- release means running this migration down first.
--
-- PREFLIGHT. AuthN runs this migration as it boots and stops on an error,
-- so an abort keeps every new AuthN pod from starting. Before the deploy,
-- run this read-only query against the database: every row it returns is a
-- loser the migration would abort on, with the reasons. Zero rows means the
-- merge goes through. (The test suite runs the query between the markers.)
-- PREFLIGHT BEGIN
--   WITH ranked AS (
--       SELECT i.id, i.account_id, i.project_id, i.parent_identity_id, i.sub_type,
--              first_value(i.id) OVER w AS winner_id,
--              first_value(i.sub_type) OVER w AS winner_sub_type,
--              row_number() OVER w AS rn
--       FROM identities i
--       WHERE i.status = 'discovered'
--       WINDOW w AS (PARTITION BY i.account_id, i.origin, i.external_id
--                    ORDER BY i.updated_at DESC, i.created_at ASC, i.id ASC)
--   ), losers AS (
--       SELECT r.id AS loser_id, r.account_id, r.project_id, r.winner_id,
--              EXISTS (SELECT 1 FROM service_keys sk WHERE sk.identity_id = r.id AND sk.state = 'active') AS active_service_key,
--              EXISTS (SELECT 1 FROM issued_credentials ic WHERE ic.identity_id = r.id AND NOT ic.is_revoked) AS unrevoked_issued_credential,
--              EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.identity_id = r.id AND rt.state = 'active') AS active_refresh_token,
--              EXISTS (SELECT 1 FROM oauth_clients oc WHERE oc.identity_id = r.id) AS oauth_client,
--              EXISTS (SELECT 1 FROM external_issuer_bindings b
--                      WHERE b.identity_id = r.id AND b.enabled AND b.deleted_at IS NULL) AS enabled_binding,
--              r.parent_identity_id IS NOT NULL AS has_parent,
--              r.sub_type IS NOT DISTINCT FROM 'approval_channel' AS loser_is_approval_channel,
--              r.winner_sub_type IS NOT DISTINCT FROM 'approval_channel' AS winner_is_approval_channel,
--              EXISTS (SELECT 1 FROM identities c
--                      WHERE c.account_id = r.account_id AND c.project_id = r.project_id
--                        AND c.parent_identity_id = r.id) AS has_children
--       FROM ranked r
--       WHERE r.rn > 1
--   )
--   SELECT * FROM losers
--   WHERE active_service_key OR unrevoked_issued_credential OR active_refresh_token
--      OR oauth_client OR enabled_binding OR has_parent OR has_children
--      OR loser_is_approval_channel OR winner_is_approval_channel
--   ORDER BY account_id, loser_id;
-- PREFLIGHT END
--
-- NUMBERING. First written as 076; renumbered to 080 when main took 076 to
-- 079 (zeroid#512's 076_aauth and 077_external_issuers_held, then 078 and
-- 079). A database that ran a pre-merge build of this branch as 076 is
-- recorded at a version main now uses for 076_aauth: reset it before
-- deploying (migrate force to the last version it really ran).
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '60s';

LOCK TABLE identities IN SHARE ROW EXCLUSIVE MODE;

-- An index someone built by hand with CONCURRENTLY and that failed is left
-- INVALID, and IF NOT EXISTS below would accept it: refuse to start on one,
-- before anything is merged.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = current_schema()
          AND c.relname IN ('identities_discovered_account_origin_external_uq', 'idx_identities_account_origin_source')
          AND NOT i.indisvalid
    ) THEN
        RAISE EXCEPTION 'migration 080: an index it needs exists but is INVALID (a failed CREATE INDEX CONCURRENTLY); drop it and run the migration again';
    END IF;
END $$;

-- Every write below is attributed to the migration: the identity and binding
-- audit triggers read zeroid.audit_actor (migration 066).
SELECT set_config('zeroid.audit_actor', 'system:migration_080', true);

CREATE TEMP TABLE identity_discovered_merge ON COMMIT DROP AS
SELECT ranked.id AS loser_id, ranked.account_id, ranked.project_id, ranked.winner_id
FROM (
    SELECT i.id, i.account_id, i.project_id,
           first_value(i.id) OVER w AS winner_id,
           row_number() OVER w AS rn
    FROM identities i
    WHERE i.status = 'discovered'
    WINDOW w AS (PARTITION BY i.account_id, i.origin, i.external_id
                 ORDER BY i.updated_at DESC, i.created_at ASC, i.id ASC)
) ranked
WHERE ranked.rn > 1;

DO $$
DECLARE
    bad RECORD;
BEGIN
    -- Hold the losers and their winners against a concurrent credential
    -- insert or write (LOCK POSTURE), in one pass in id order.
    PERFORM 1 FROM identities i
    WHERE i.id IN (SELECT loser_id FROM identity_discovered_merge
                   UNION SELECT winner_id FROM identity_discovered_merge)
    ORDER BY i.id FOR UPDATE OF i;

    SELECT m.loser_id, m.account_id, m.project_id, m.winner_id INTO bad
    FROM identity_discovered_merge m
    WHERE EXISTS (SELECT 1 FROM service_keys sk WHERE sk.identity_id = m.loser_id AND sk.state = 'active')
       OR EXISTS (SELECT 1 FROM issued_credentials ic WHERE ic.identity_id = m.loser_id AND NOT ic.is_revoked)
       OR EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.identity_id = m.loser_id AND rt.state = 'active')
       OR EXISTS (SELECT 1 FROM oauth_clients oc WHERE oc.identity_id = m.loser_id)
    ORDER BY m.loser_id
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'migration 080: discovered identity % (account %, project %) holds a credential and cannot be merged into %; a discovered identity should hold none, so retire or fix it and run the migration again',
            bad.loser_id, bad.account_id, bad.project_id, bad.winner_id;
    END IF;

    SELECT m.loser_id, m.account_id, m.project_id, m.winner_id INTO bad
    FROM identity_discovered_merge m
    WHERE EXISTS (SELECT 1 FROM external_issuer_bindings b
                  WHERE b.identity_id = m.loser_id AND b.enabled AND b.deleted_at IS NULL)
       OR EXISTS (SELECT 1 FROM identities l
                  WHERE l.id = m.loser_id AND l.parent_identity_id IS NOT NULL)
       OR EXISTS (SELECT 1 FROM identities c
                  WHERE c.account_id = m.account_id AND c.project_id = m.project_id
                    AND c.parent_identity_id = m.loser_id)
    ORDER BY m.loser_id
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'migration 080: discovered identity % (account %, project %) has an enabled binding, a parent or children in the registration tree and cannot be merged into %; a discovered identity should have none of them, so fix it and run the migration again',
            bad.loser_id, bad.account_id, bad.project_id, bad.winner_id;
    END IF;

    SELECT m.loser_id, m.account_id, m.project_id, m.winner_id INTO bad
    FROM identity_discovered_merge m
    JOIN identities l ON l.id = m.loser_id
    JOIN identities w ON w.id = m.winner_id
    WHERE l.sub_type = 'approval_channel' OR w.sub_type = 'approval_channel'
    ORDER BY m.loser_id
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'migration 080: discovered identity % (account %, project %) cannot be merged into %: one of them is an approval channel, and nothing merges an approval channel away or into one; retire the duplicate or change the sub_type with a trusted write, and run the migration again',
            bad.loser_id, bad.account_id, bad.project_id, bad.winner_id;
    END IF;
END $$;

-- Bindings: one live binding per (winner, issuer, subject) survives. A
-- loser's binding goes where the winner already has one for the same key,
-- or where another loser of the group keeps an earlier one.
WITH loser_bindings AS (
    SELECT b.id,
           row_number() OVER (PARTITION BY m.winner_id, b.issuer_id, b.subject_key
                              ORDER BY b.created_at, b.id) AS rn,
           EXISTS (SELECT 1 FROM external_issuer_bindings w
                   WHERE w.identity_id = m.winner_id AND w.issuer_id = b.issuer_id
                     AND w.subject_key = b.subject_key AND w.deleted_at IS NULL) AS winner_has
    FROM external_issuer_bindings b
    JOIN identity_discovered_merge m ON m.loser_id = b.identity_id
    WHERE b.deleted_at IS NULL
)
DELETE FROM external_issuer_bindings b
USING loser_bindings lb
WHERE b.id = lb.id AND (lb.winner_has OR lb.rn > 1);

UPDATE external_issuer_bindings b
SET identity_id = m.winner_id, updated_by = 'system:migration_080', updated_at = now()
FROM identity_discovered_merge m
WHERE b.identity_id = m.loser_id AND b.deleted_at IS NULL;

INSERT INTO identity_audit_logs (
    account_id, project_id, caller_user_id, identity_id,
    table_name, action, status, old_data, new_data, created_at
)
SELECT m.account_id, m.project_id, 'system:migration_080', m.loser_id::text,
       'identities', 'identity.merged', 'SUCCESS',
       NULL,
       jsonb_build_object('merged_into', m.winner_id, 'winner_project_id', w.project_id, 'reason', 'migration_080'),
       current_timestamp
FROM identity_discovered_merge m
JOIN identities w ON w.id = m.winner_id;

-- A winner without a source_id takes its most recently refreshed loser's
-- (the merge rule's order), as MergeDiscoveredInto does.
UPDATE identities w
SET source_id = s.source_id
FROM (
    SELECT DISTINCT ON (m.winner_id) m.winner_id, l.source_id
    FROM identity_discovered_merge m
    JOIN identities l ON l.id = m.loser_id
    WHERE NULLIF(l.source_id, '') IS NOT NULL
    ORDER BY m.winner_id, l.updated_at DESC, l.created_at ASC, l.id ASC
) s
WHERE w.id = s.winner_id AND NULLIF(w.source_id, '') IS NULL;

-- The DELETE trigger records each loser's row, attributed to the migration
-- through zeroid.audit_actor.

DELETE FROM identities i USING identity_discovered_merge m WHERE i.id = m.loser_id;

CREATE UNIQUE INDEX IF NOT EXISTS identities_discovered_account_origin_external_uq
    ON identities (account_id, origin, external_id)
    WHERE status = 'discovered';

-- Prune, release-source, purge-source and locate by source_id act across the
-- account's projects, so they need an index without project_id in front
-- (idx_identities_source, migration 036, leads with it).
CREATE INDEX IF NOT EXISTS idx_identities_account_origin_source
    ON identities (account_id, origin, source_id)
    WHERE source_id IS NOT NULL;
