-- 100_drop_service_keys_rate_limit_rps.up.sql
-- service_keys.rate_limit_rps was stored and returned by the API, but nothing
-- read it: rate limiting belongs to highflame-shield. Drop the dormant column
-- so the schema stops advertising a control ZeroID does not enforce.
SET LOCAL lock_timeout = '3s';

ALTER TABLE service_keys DROP COLUMN IF EXISTS rate_limit_rps;
