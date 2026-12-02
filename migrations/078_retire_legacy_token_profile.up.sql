-- 078_retire_legacy_token_profile.up.sql
-- The legacy token profile is retired. ZeroID now mints exactly one claim
-- shape — rfc8693, the default since v1.14.0 — so `legacy` is narrowed out of
-- the tenant_settings CHECK constraint and can never be stored again.
--
-- The column default is already 'rfc8693' (migration 054), and the table
-- itself stays: it is the per-tenant settings table and may gain other
-- settings, and a dropped table cannot be brought back.
--
-- READING a legacy token is untouched. Tokens already issued in that shape
-- keep verifying until they expire, and every reader recognises them by the
-- ABSENCE of the `principal_type` claim, never by this column.
--
-- WHY THIS REFUSES TO RUN INSTEAD OF UPDATING THE ROWS.
-- Flipping a tenant's profile is not a column write. TenantSettingsService.
-- SetTokenProfile also calls RevokeLongLivedUserAccessTokens, which walks the
-- parent_jti chain and dispatches a revocation notification per revoked JTI to
-- the resource servers. A SQL UPDATE can do neither. A silent flip here would therefore
-- leave a tenant's 90-day person-subject tokens alive, now read against the
-- new shape, with the resource servers never told they should have died — the exact hole
-- D14 closed. So the operator switches each tenant through the API, which
-- revokes and notifies, and only then applies this migration.
--
-- LOCK POSTURE (cf. 059/068/072/073). golang-migrate applies this file in one
-- transaction. tenant_settings holds one row per (account_id, project_id), so
-- it is among the smallest tables here: the guard's seq scan and the ADD
-- CONSTRAINT revalidation are each a scan of that handful of rows. The
-- ACCESS EXCLUSIVE lock ADD CONSTRAINT takes is held for that scan only, and
-- lock_timeout fails fast rather than queueing the auth plane behind a
-- long-running reader. No CONCURRENTLY step is needed and no by-hand
-- pre-application is worth it at this size.
--
-- A failed run of this migration leaves (78, dirty): recover with
-- `migrate force 77`. The guard raising is a failed run — fix the rows
-- through the API, then `migrate force 77` and run it again.
SET LOCAL lock_timeout = '5s';

-- Refuse while any tenant still asks for the retired shape. Naming the
-- tenants makes the fix mechanical; the count is reported separately because
-- the list is capped so a large installation still gets a readable error.
DO $$
DECLARE
    offending_count BIGINT;
    offenders       TEXT;
BEGIN
    SELECT count(*) INTO offending_count
      FROM tenant_settings
     WHERE token_profile = 'legacy';

    IF offending_count = 0 THEN
        RETURN;
    END IF;

    SELECT string_agg(format('(%L, %L)', account_id, project_id), ', ')
      INTO offenders
      FROM (
          SELECT account_id, project_id
            FROM tenant_settings
           WHERE token_profile = 'legacy'
           ORDER BY account_id, project_id
           LIMIT 20
      ) capped;

    RAISE EXCEPTION
        'migration 078: % tenant_settings row(s) still set token_profile = ''legacy''; first (account_id, project_id): %',
        offending_count, offenders
        USING ERRCODE = 'check_violation',
              HINT = 'Switch each tenant through the API first: PUT /tenant-settings {"token_profile":"rfc8693"} with that tenant''s account and project. That path also revokes the long-lived user-subject tokens the rfc8693 shape does not keep and notifies the revocation listeners; a direct UPDATE here would do neither. Then re-run this migration.';
END
$$;

ALTER TABLE tenant_settings
    DROP CONSTRAINT IF EXISTS tenant_settings_token_profile_check;

ALTER TABLE tenant_settings
    ADD CONSTRAINT tenant_settings_token_profile_check
    CHECK (token_profile IN ('rfc8693'));
