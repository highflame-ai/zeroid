-- 085_service_keys_policy_fk_validate.down.sql
-- Nothing to undo: a validated key enforces exactly what the NOT VALID one
-- did, and PostgreSQL cannot mark a key NOT VALID again. 084's down replaces
-- the key.
SELECT 1;
