-- 083_aauth_person_server.up.sql
-- AAuth Person Server (internal/aauth/personserver): what it keeps of the
-- requests it defers to a person and of the decisions it remembers. The
-- tokens it issues are issued_credentials rows like any other.

-- A person-token request waiting on the agent's person (protocol draft,
-- "Deferred Responses"). id is unguessable and is the pending URL; only the
-- agent that asked (identity_id) may poll it. code_hash is the SHA-256 of
-- the interaction code the person brings to the consent page, cleared once
-- the request is decided, so a code works once. status moves pending →
-- approved or denied (the person) or cancelled (the agent), then delivered
-- once the agent has the answer; every later poll is told 410 Gone. A
-- request past its expiry is marked expired when a new one replaces it.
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

-- One open request per agent and resource: a repeat request, or one racing
-- it, reuses it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_aauth_ps_pending_open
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

-- Agent tokens their remote Agent Provider revoked here (POST /ps/revoke),
-- refused until they expire, whether or not this Person Server saw them.
CREATE TABLE IF NOT EXISTS aauth_ps_revocations_received (
    agent_provider  TEXT         NOT NULL,
    jti             VARCHAR(255) NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    received_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (agent_provider, jti)
);
CREATE INDEX IF NOT EXISTS idx_aauth_ps_revocations_received_expires_at
    ON aauth_ps_revocations_received (expires_at);

-- The remote agent token each person token was issued under: a local
-- agent's is its parent_jti, but a remote agent token has no row here.
-- Revoking the agent token revokes the tokens linked to it.
CREATE TABLE IF NOT EXISTS aauth_ps_remote_issued (
    credential_jti  VARCHAR(255) PRIMARY KEY,
    agent_provider  TEXT         NOT NULL,
    agent_jti       VARCHAR(255) NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aauth_ps_remote_issued_agent
    ON aauth_ps_remote_issued (agent_provider, agent_jti);
CREATE INDEX IF NOT EXISTS idx_aauth_ps_remote_issued_expires_at
    ON aauth_ps_remote_issued (expires_at);

-- The Person Server's rate limits: requests per key in each clock minute,
-- counted here so every replica shares one budget. Unlogged: a crash that
-- empties it only resets the counts.
CREATE UNLOGGED TABLE IF NOT EXISTS aauth_ps_rate_limits (
    key           TEXT        NOT NULL,
    window_start  TIMESTAMPTZ NOT NULL,
    count         INTEGER     NOT NULL,
    PRIMARY KEY (key, window_start)
);
CREATE INDEX IF NOT EXISTS idx_aauth_ps_rate_limits_window_start
    ON aauth_ps_rate_limits (window_start);

-- How long the agents a policy governs keep a person's approval. NULL: the
-- Person Server's aauth.person_server.consent_ttl_seconds.
ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS aauth_consent_ttl_seconds INTEGER;

-- Trusted remote AAuth Agent Providers are issuer rows of their own kind
-- (aauth_agent_provider): keys from {issuer}/.well-known/aauth-agent.json,
-- Ed25519, no audiences. Such a row may adopt agents with no owner: the
-- first person who approves one becomes its owner. The ALTERs take an
-- ACCESS EXCLUSIVE lock on external_issuers, as migration 075's do.
SET LOCAL lock_timeout = '3s';
ALTER TABLE external_issuers ALTER COLUMN kind TYPE VARCHAR(32);
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_kind_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_kind_check
    CHECK (kind IN ('person', 'workload', 'aauth_agent_provider'));
-- Migration 056's audiences CHECK spans two columns, so Postgres named it
-- external_issuers_check.
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_audiences_check
    CHECK (kind <> 'workload' OR cardinality(audiences) > 0);
ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_first_contact_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_first_contact_check CHECK (
    first_contact IN ('off', 'discover', 'adopt')
    AND (first_contact = 'off' OR first_contact_project_id <> '')
    AND (first_contact <> 'adopt' OR first_contact_owner_user_id <> '' OR kind = 'aauth_agent_provider')
    AND (first_contact = 'adopt' OR first_contact_credential_policy_id = '')
);
