-- 073_revoke_by_principal.down.sql
-- Drops the per-principal revocation function and the two indexes that serve
-- it. Owner-scoped revocation (migration 041) is untouched and keeps working.
-- The principal columns themselves belong to migration 048 and stay.
DROP FUNCTION IF EXISTS revoke_credentials_by_principal(TEXT, TEXT, TEXT, TIMESTAMPTZ, TEXT);
DROP INDEX IF EXISTS idx_refresh_tokens_principal;
DROP INDEX IF EXISTS idx_issued_credentials_principal;
