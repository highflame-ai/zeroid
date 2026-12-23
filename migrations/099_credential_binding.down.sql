ALTER TABLE issued_credentials DROP COLUMN IF EXISTS resource_bound;
ALTER TABLE issued_credentials DROP COLUMN IF EXISTS client_auth;
ALTER TABLE issued_credentials DROP COLUMN IF EXISTS client_id;
