DROP FUNCTION IF EXISTS revoke_credentials_by_api_key(UUID, TEXT, TIMESTAMPTZ, TEXT);
DROP INDEX IF EXISTS idx_issued_credentials_api_key_id;
