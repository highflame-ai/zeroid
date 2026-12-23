-- What a credential was bound to, so rotation can carry it over or refuse.
ALTER TABLE issued_credentials ADD COLUMN IF NOT EXISTS client_id TEXT;
ALTER TABLE issued_credentials ADD COLUMN IF NOT EXISTS client_auth TEXT;
ALTER TABLE issued_credentials ADD COLUMN IF NOT EXISTS resource_bound BOOLEAN NOT NULL DEFAULT FALSE;
