-- The API key an api_key grant issued a credential from, so revoking the key
-- can revoke its tokens (migration 103). NULL for every other grant and for
-- rows from before this migration, whose tokens end on their own expiry.
-- Not a foreign key: a credential's audit row outlives a deleted key.
--
-- Alone in its file: this lock blocks reads too, and must not be held while
-- 103 builds its index. Adding the column rewrites nothing; fail fast rather
-- than queue token issuance behind a long transaction.
SET LOCAL lock_timeout = '3s';

ALTER TABLE issued_credentials
    ADD COLUMN IF NOT EXISTS api_key_id UUID;
