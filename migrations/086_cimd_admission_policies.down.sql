-- 086_cimd_admission_policies.down.sql
-- Drops the per-account CIMD admission table. Every account then behaves as
-- mode 'any' again; the stored lists are lost.
DROP TABLE IF EXISTS cimd_admission_policies;
