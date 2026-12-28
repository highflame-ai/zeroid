-- The signing algorithm a token request asked for, so rotation can keep it.
-- Adding it rewrites nothing; fail fast rather than queue token issuance
-- behind a long transaction.
SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    ADD COLUMN IF NOT EXISTS access_token_alg TEXT;
