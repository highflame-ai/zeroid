SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    DROP COLUMN IF EXISTS access_token_alg;
