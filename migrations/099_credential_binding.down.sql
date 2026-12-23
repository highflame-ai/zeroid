SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    DROP COLUMN IF EXISTS resource_bound,
    DROP COLUMN IF EXISTS federated_client_auth,
    DROP COLUMN IF EXISTS client_id;
