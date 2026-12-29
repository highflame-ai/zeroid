-- Roll the binary back first: one that knows the column writes it on every
-- credential insert.
SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    DROP COLUMN IF EXISTS api_key_id;
