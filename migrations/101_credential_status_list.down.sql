DROP INDEX IF EXISTS idx_issued_credentials_status_list_revoked;
DROP INDEX IF EXISTS idx_issued_credentials_status_list_idx;

ALTER TABLE issued_credentials
    DROP COLUMN IF EXISTS status_list_idx;

DROP SEQUENCE IF EXISTS credential_status_list_idx_seq;
