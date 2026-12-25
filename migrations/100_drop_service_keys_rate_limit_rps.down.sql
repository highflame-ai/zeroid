-- 100_drop_service_keys_rate_limit_rps.down.sql
SET LOCAL lock_timeout = '3s';

ALTER TABLE service_keys ADD COLUMN IF NOT EXISTS rate_limit_rps INTEGER DEFAULT 0;
