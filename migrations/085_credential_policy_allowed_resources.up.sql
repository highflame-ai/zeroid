-- 085_credential_policy_allowed_resources.up.sql
-- Resource eligibility on credential policies.
--
-- A token's `resource` (RFC 8707) binding says where it may be used, but the
-- caller chooses it: any well-formed URI is bound. allowed_resources lists the
-- resource servers an identity governed by this policy may get a token for.
-- When set, every token must be bound to resources from the list: a request
-- naming another resource, or none, is refused with invalid_target. NULL (or
-- empty) means no restriction, as before.
--
-- A nullable column with no default: catalog-only, no table rewrite.
SET LOCAL lock_timeout = '5s';

ALTER TABLE credential_policies
    ADD COLUMN IF NOT EXISTS allowed_resources TEXT[];
