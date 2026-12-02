-- 080_aauth_person_server.up.sql
-- AAuth Person Server (internal/aauth/personserver): what it keeps of the
-- requests it defers to a person and of the decisions it remembers. The
-- tokens it issues are issued_credentials rows like any other.

-- A person-token request waiting on the agent's person (protocol draft,
-- "Deferred Responses"). id is unguessable and is the pending URL; only the
-- agent that asked (identity_id) may poll it. code_hash is the SHA-256 of
-- the interaction code the person brings to the consent page, cleared once
-- the request is decided, so a code works once. status moves pending →
-- approved or denied (the person) or cancelled (the agent), then delivered
-- once the agent has the answer; every later poll is told 410 Gone.
CREATE TABLE IF NOT EXISTS aauth_ps_pending (
    id              VARCHAR(64)  PRIMARY KEY,
    account_id      VARCHAR(255) NOT NULL,
    project_id      VARCHAR(255) NOT NULL,
    identity_id     UUID         NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    person_user_id  VARCHAR(255) NOT NULL,
    resource        TEXT         NOT NULL,
    justification   TEXT         NOT NULL DEFAULT '',
    code_hash       VARCHAR(64)  UNIQUE,
    status          VARCHAR(16)  NOT NULL DEFAULT 'pending',
    decided_by      VARCHAR(255),
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ  NOT NULL
);

-- A repeat request for the same resource reuses the open one.
CREATE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
    ON aauth_ps_pending (identity_id, resource) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_aauth_ps_pending_expires_at
    ON aauth_ps_pending (expires_at);

-- A person's remembered decision about one agent at one resource: an
-- approval lets the agent's next request through with no prompt until
-- expires_at; a denial refuses it at once until then (a short cooldown).
-- Keyed by the person as well as the agent, so a new owner starts afresh.
CREATE TABLE IF NOT EXISTS aauth_ps_consents (
    identity_id     UUID         NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    person_user_id  VARCHAR(255) NOT NULL,
    resource        TEXT         NOT NULL,
    account_id      VARCHAR(255) NOT NULL,
    project_id      VARCHAR(255) NOT NULL,
    approved        BOOLEAN      NOT NULL,
    decided_at      TIMESTAMPTZ  NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (identity_id, person_user_id, resource)
);

CREATE INDEX IF NOT EXISTS idx_aauth_ps_consents_expires_at
    ON aauth_ps_consents (expires_at);

-- How long the agents a policy governs keep a person's approval. NULL: the
-- Person Server's aauth.person_server.consent_ttl_seconds.
ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS aauth_consent_ttl_seconds INTEGER;
