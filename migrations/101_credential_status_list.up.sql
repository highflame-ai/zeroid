-- A bit position per credential in the deployment's OAuth Token Status List
-- (draft-ietf-oauth-status-list). A token names its position in the
-- status_list claim, so the position is assigned once, at issuance, and never
-- reused: a verifier reads the same bit for the token's whole life.
--
-- The bit itself is derived from is_revoked rather than stored beside it. Every
-- revocation path already writes that column (revoke, cascade, identity
-- suspension, offboarding), so there is no second source of truth to keep in
-- sync and no way for the list to disagree with introspection.
SET LOCAL lock_timeout = '3s';

CREATE SEQUENCE IF NOT EXISTS credential_status_list_idx_seq MINVALUE 0 START WITH 0;

ALTER TABLE issued_credentials
    ADD COLUMN IF NOT EXISTS status_list_idx BIGINT;

-- One credential per position, so two tokens can never share a bit.
CREATE UNIQUE INDEX IF NOT EXISTS idx_issued_credentials_status_list_idx
    ON issued_credentials (status_list_idx)
    WHERE status_list_idx IS NOT NULL;

-- Building the list reads revoked positions and the highest position handed
-- out. The partial index keeps the first cheap however large the table grows.
CREATE INDEX IF NOT EXISTS idx_issued_credentials_status_list_revoked
    ON issued_credentials (status_list_idx)
    WHERE is_revoked AND status_list_idx IS NOT NULL;
