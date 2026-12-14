-- 088_oauth_client_uses_identity_key.down.sql
-- Reverses 088. Roll the binary back first: bun names every model column, so
-- a binary that knows uses_identity_key fails against a schema without it.
-- Once the column is gone, a client a binding created is verified against the
-- copy of the key in its jwks column again.
SET LOCAL lock_timeout = '3s';

ALTER TABLE oauth_clients DROP COLUMN IF EXISTS uses_identity_key;
