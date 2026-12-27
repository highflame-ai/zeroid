-- What a credential was bound to, so rotation can carry it over or refuse.
-- Adding these rewrites nothing; fail fast rather than queue token issuance
-- behind a long transaction.
SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    ADD COLUMN IF NOT EXISTS client_id TEXT,
    ADD COLUMN IF NOT EXISTS federated_client_auth BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS resource_bound BOOLEAN NOT NULL DEFAULT FALSE;
