-- 088_oauth_client_uses_identity_key.up.sql
-- Marks the OAuth clients that authenticate with their identity's key.
--
-- A credential binding can create the OAuth client its agent presents
-- (POST /external-issuers/{id}/bindings with oauth_client). That client has no
-- key of its own: it is private_key_jwt with the identity's registered public
-- key, and its jwks column holds a copy of that key taken when the client was
-- created. Client authentication read only the copy, so once the identity's
-- key was replaced the new key was refused for the client until the client
-- was deleted and created again.
--
-- uses_identity_key marks such a client. Client authentication verifies a
-- marked client against the identity's public key as it is at that moment,
-- and a key change rewrites the copy in the same transaction. A client
-- registered with keys of its own is never marked.
--
-- Backfill. A client is marked when it is exactly what the binding creates:
-- linked to an identity, private_key_jwt, registered through the admin path
-- ('internal'), named 'IdP client for <external id>', allowed exactly the
-- token-exchange and jwt-bearer grants, no jwks_uri, and an inline set of one
-- EC P-256 key whose kid is the linked identity's id. The binding has written
-- that shape since it was introduced, and no path rewrites a binding client's
-- name, grants or keys afterwards, so every client a binding created matches.
-- A client registered with keys of its own matches only if it was built to
-- look exactly like a binding client, its kid set to the internal id of the
-- identity it is linked to; even then, the key accepted for it becomes the key
-- of that same identity. Matching on the shape, not on the key, is what heals a
-- copy that is already stale: its key no longer equals the identity's.
--
-- The stored copy is not rewritten here: SQL cannot derive a JWK from the PEM.
-- Authentication of a marked client does not read the copy, and the copy is
-- rewritten at the identity's next key change or the next link of the binding.
--
-- Idempotent (the uses_identity_key guard). A binding client that a binary
-- predating this column creates during the rollout is marked by the same test
-- when its identity's key next changes or its binding is linked again
-- (OAuthClientRepository.SyncIdentityKeyCopies); re-running this UPDATE by hand
-- marks it at once.
--
-- Numbering: 082-084 are taken by open pull requests. If another migration
-- lands 088 first, renumber this one above it at merge.
--
-- Lock posture. golang-migrate sends the file as one batch, which PostgreSQL
-- runs as one implicit transaction. ADD COLUMN with a constant default is
-- catalog-only, no table rewrite, but the ACCESS EXCLUSIVE lock it takes on
-- oauth_clients is held until the file commits, so client reads wait for the
-- UPDATE below. The table holds one row per registered client, and the UPDATE
-- is one scan of it. lock_timeout bounds the wait for the lock, and
-- statement_timeout how long the UPDATE may hold it. A timeout leaves
-- (88, dirty): recover with `migrate force 87` and run it again.
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS uses_identity_key BOOLEAN NOT NULL DEFAULT false;

-- jsonb -> and ->> yield NULL on a type mismatch, so the jwks conditions never
-- raise an error whatever a row's jwks holds: one key means element 0 exists
-- and element 1 does not.
UPDATE oauth_clients
   SET uses_identity_key = true
 WHERE NOT uses_identity_key
   AND identity_id IS NOT NULL
   AND token_endpoint_auth_method = 'private_key_jwt'
   AND registration_source = 'internal'
   AND COALESCE(jwks_uri, '') = ''
   AND name LIKE 'IdP client for %'
   AND grant_types @> ARRAY['urn:ietf:params:oauth:grant-type:token-exchange',
                            'urn:ietf:params:oauth:grant-type:jwt-bearer']::text[]
   AND grant_types <@ ARRAY['urn:ietf:params:oauth:grant-type:token-exchange',
                            'urn:ietf:params:oauth:grant-type:jwt-bearer']::text[]
   AND jwks -> 'keys' -> 1 IS NULL
   AND jwks -> 'keys' -> 0 ->> 'kid' = identity_id::text
   AND jwks -> 'keys' -> 0 ->> 'kty' = 'EC'
   AND jwks -> 'keys' -> 0 ->> 'crv' = 'P-256';
