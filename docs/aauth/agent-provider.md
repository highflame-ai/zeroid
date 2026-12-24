# AAuth Agent Provider — Reference

ZeroID can act as an [AAuth](https://aauth.dev) **Agent Provider**: it turns a workload's platform identity token (a Kubernetes service account token, an AWS STS web identity token, a Google Cloud ID token, a SPIFFE JWT-SVID) into an AAuth agent token bound to a key the workload holds. No API key or client secret is stored or shipped. Resources that speak AAuth verify the agent token against ZeroID's published keys; resources that speak only OAuth get a DPoP-bound access token through the bridge grant.

The baseline is AAuth Protocol 1.0 (draft 00, `openid/aauth-protocol`) and its bootstrap draft. Interop is tested against [aauth-go](https://github.com/aauth-dev/aauth-go), the reference implementation. For a hands-on walkthrough, see [the Agent Provider example](../../examples/aauth/agent-provider/README.md).

---

## How it works

An agent gets its identity once and refreshes it. It then uses that identity directly at resources that speak AAuth, and bridges to an OAuth token only for resources that speak only OAuth.

```mermaid
sequenceDiagram
    participant Agent
    participant ZeroID
    participant RA as AAuth resource
    participant RO as OAuth resource, e.g. an MCP server
    Note over Agent,ZeroID: 1. Get an identity, once, then refresh
    Agent->>ZeroID: POST /ap/token with the platform token, signed with the agent key
    ZeroID-->>Agent: agent token aa-agent+jwt, bound to the agent key
    Note over Agent,RA: 2a. Resource speaks AAuth - use the agent token directly
    Agent->>RA: request signed with the agent key, RFC 9421, carrying the agent token
    RA->>ZeroID: GET /ap/jwks.json, cached, to check the agent token signature
    RA-->>Agent: 200
    Note over Agent,RO: 2b. Resource speaks only OAuth - its challenge says so
    Agent->>RO: the same signed request
    RO-->>Agent: 401 with WWW-Authenticate DPoP and a resource_metadata link, RFC 9728
    Agent->>ZeroID: POST /oauth2/token aauth_bridge, with the agent token, resource and scopes
    ZeroID-->>Agent: OAuth access token for that one resource, DPoP-bound to the agent key
    Agent->>RO: the request again, with the DPoP token and a DPoP proof
    RO-->>Agent: 200
    Note over Agent,RO: Later calls to this resource go straight to DPoP until the token nears expiry
```

1. **Get an identity.** The workload generates a key pair and sends its platform token to `/ap/token` in a request signed with that key (RFC 9421 HTTP Message Signatures). ZeroID verifies the platform token against a workload issuer row and binding ([`external-issuers.md`](../external-issuers.md)), resolves the agent identity, applies its credential policy, and issues an agent token bound to the key.
2. **(a) An AAuth resource** accepts the agent's signed request directly. It verifies the signature and the agent token itself, against ZeroID's published keys, with no call to ZeroID per request.
3. **(b) An OAuth-only resource** answers the signed request with `401` and a challenge naming its RFC 9728 metadata. The agent exchanges its agent token at ZeroID's token endpoint for an access token bound to the same key and valid for that one resource, then sends the request again.

Every token ZeroID issues here is an ordinary `issued_credentials` row, so credential policies, listing, audit and revocation through the admin API (by credential, including cascade through `parent_jti`) apply. Agent tokens are signed with the Agent Provider's own key, not ZeroID's OAuth keys, so the RFC 7662 introspection and RFC 7009 revocation endpoints do not accept an agent token: revoke one by its credential through the admin API, and a resource checks one against `/ap/jwks.json`. Credential rotation is refused for AAuth grant types. Bridged tokens are ordinary ZeroID access tokens and work at both endpoints.

### Why two steps

`/ap/token` says **who the agent is**. The bridge says **what it may do at one resource**. The bridge is needed only for resources that accept OAuth tokens but not AAuth signatures, which today is most APIs and MCP servers.

| | Agent token (`/ap/token`) | Bridged token (`/oauth2/token`) |
|---|---|---|
| Answers | Who the agent is | What it may do at one resource |
| Accepted by | Any AAuth resource; it checks ZeroID's public keys and needs no call to ZeroID | Any OAuth resource that trusts ZeroID |
| Valid for | Any resource; nobody registers the agent in advance | One resource (`aud`), scopes narrowed to the agent's credential policy |
| Needed when | Always | Only for OAuth-only resources |

**The agent doesn't need to know which path a resource takes.** The resource's response decides. The agent's HTTP client sends every request signed with the agent token. An AAuth resource accepts it. An OAuth-only resource answers `401` with a `WWW-Authenticate` challenge naming its RFC 9728 metadata, which MCP servers already publish. The client then bridges for that resource and retries, so agent code just makes ordinary HTTP calls. Only a top-level agent can bridge: a sub-agent's token is refused at the bridge, and its parent obtains OAuth tokens on its behalf. [The Agent Provider example](../../examples/aauth/agent-provider/README.md) shows this: `demo.AutoTransport` wraps aauth-go's transport, and the demo agent calls both kinds of resource with one client.

**Why not go straight from the platform token to OAuth?** ZeroID can do that too, with the federated `client_credentials` grant ([`external-issuers.md`](../external-issuers.md)). The AAuth step adds what a plain OAuth token can't carry: an agent identity other domains can verify without registering it first, sub-agents, key-based refresh with no new platform token, and the person-server link (`ps`), so that revoking the agent also revokes it at that person's server.

---

## Turning it on

The Agent Provider is **off by default**. Turning it on takes a deployment setting and, per tenant, a credential policy.

### Deployment configuration

Under `aauth.agent_provider` in `zeroid.yaml`, or the matching environment variables:

| Key | Environment variable | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | `ZEROID_AAUTH_AGENT_PROVIDER_ENABLED` | `false` | Mounts the endpoints below |
| `issuer` | `ZEROID_AAUTH_AGENT_PROVIDER_ISSUER` | `token.issuer` | An AAuth server identifier: `https`, host only, lower case. Set it when `token.issuer` has a port or path, and route that host to ZeroID |
| `signing_key_path` | `ZEROID_AAUTH_AGENT_PROVIDER_SIGNING_KEY_PATH` | required | A private key, as a JWK or a PKCS#8 PEM, of an algorithm AAuth supports (Ed25519, ES256, ES384 or RS256): it signs under the key's own algorithm (a JWK's `alg`, else the one for its key type). Signs agent tokens and the Agent Provider's own requests to person servers (revocations), nothing else |
| `signing_key_id` | `ZEROID_AAUTH_AGENT_PROVIDER_SIGNING_KEY_ID` | thumbprint | The key's `kid` |
| `retired_signing_key_paths` | `ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS` | none | Comma-separated. Published and accepted, never used to sign. Each key's `kid` is its JWK's `kid`, else its thumbprint. See [Key rotation](#key-rotation) |
| `agent_token_ttl_seconds` | `ZEROID_AAUTH_AGENT_PROVIDER_AGENT_TOKEN_TTL_SECONDS` | `900` | Over 300, at most 3600. A credential policy's `max_ttl_seconds` can only shorten it; a policy of 300 seconds or less makes enrollment, refresh and sub-agent issuance refuse, since an agent refreshes when fewer than five minutes remain |
| `enrollment_ttl_seconds` | `ZEROID_AAUTH_AGENT_PROVIDER_ENROLLMENT_TTL_SECONDS` | `28800` | How long an enrolled key may refresh (600 to 604800). Must not exceed how long credential rows are kept |
| `max_live_subagents` | `ZEROID_AAUTH_AGENT_PROVIDER_MAX_LIVE_SUBAGENTS` | `16` | Per parent agent token, at most 1000 |
| `requests_per_minute` | `ZEROID_AAUTH_AGENT_PROVIDER_REQUESTS_PER_MINUTE` | `60` | Per workload subject (`/ap/token`), parent agent token (`/ap/subagent`) or enrolled key (`/ap/refresh`), per instance. Every replica of a workload shares its subject's `/ap/token` budget |
| `name`, `description`, `logo_uri`, `logo_dark_uri`, `documentation_uri`, `tos_uri`, `policy_uri` | `ZEROID_AAUTH_AGENT_PROVIDER_<NAME>` | none | Display members of the metadata document. URLs must be `https` |

Startup fails if the issuer is not a server identifier, the signing key is missing, or `federation.issuer_store` is not `db` (agents bootstrap from workload issuer rows and bindings).

### Per tenant

An identity can enroll only when its credential policy lists the AAuth grant types in `allowed_grant_types`:

| Grant type | Turns on |
| --- | --- |
| `aauth_agent` | Enrollment at `/ap/token` |
| `aauth_subagent` | Sub-agent tokens at `/ap/subagent` |
| `aauth_refresh` | Two-key refresh at `/ap/refresh` |
| `aauth_bridge` | The OAuth bridge grant at `/oauth2/token` |

The workload must also reach an identity: a workload issuer row for its platform's issuer, and a binding (or `first_contact`) that maps its subject to an agent. See [`external-issuers.md`](../external-issuers.md).

---

## Endpoints

| Method | Path | Signed with | Purpose |
| --- | --- | --- | --- |
| POST | `/ap/token` | `hwk` (the agent's key, inline) | Enroll: platform token for an agent token |
| POST | `/ap/subagent` | `jwt` (the parent's agent token) | A sub-agent token for a key the sub-agent holds |
| POST | `/ap/refresh` | `jkt-jwt` (a naming JWT from the enrolled key) | Two-key refresh to a fresh key |
| GET | `/ap/jwks.json` | none | The Agent Provider's signing keys |
| GET | `/.well-known/aauth-agent.json` | none | Agent Provider metadata |
| POST | `/oauth2/token` | DPoP proof | The bridge grant |

Every signed request follows the AAuth signature profile: it covers `@method`, `@authority`, `@path` and `signature-key` (plus `content-digest` and `content-type` with a body), and its `created` is within 60 seconds of the server's clock. Algorithms are `Ed25519`, `ES256`, `ES384` and `RS256` (RSA keys of 3072 to 8192 bits). AAuth requires every party to support only `Ed25519`, so check that the other side accepts `ES384` or `RS256` before using one; the polymorphic `EdDSA`, `none` and HMAC are refused.

### `POST /ap/token` — enrollment

Body: `{"evidence": ["<platform token>"]}`, signed under the `hwk` scheme with the key the agent token will be bound to. Success: `200 {"agent_token": "...", "expires_in": 900}`.

The bootstrap draft does not name the body's members yet. `evidence` carries exactly one platform token today; `{"attestation": "<platform token>"}`, which aauth-go's client sends, is accepted in its place (not both). Any other member is kept as sent and its name logged, for when the draft defines it; nothing acts on it yet.

- The platform token's audience must be the Agent Provider's issuer, or ZeroID's own issuer or token endpoint, or the issuer row's [`accepted_audience`](../external-issuers.md#accepted-audience) when it sets one (the audiences the federated `client_credentials` grant accepts). It is verified exactly as at that grant: issuer row, signature, audience, age, the row's claim constraints, and the binding. The single-use store is shared, so a platform token spent at one is refused at the other.
- **Single use, per key.** The first key to redeem a platform token holds it: the same key may redeem it again (pod restarts, several workers sharing one key), any other key is refused. A key that had any of its agent tokens revoked cannot redeem the same platform token again; it must enroll with a fresh one.
- When the policy lists `aauth_refresh`, the key is enrolled for refresh, unless the platform token is a [Workload Authorization Grant](../workload-authorization-grant.md) (`typ` `oauth-wag+jwt`): the draft forbids refreshing that grant, so the agent enrolls again with a fresh one. Nor is it enrolled when the platform token's `aud` is the row's [accepted audience](../external-issuers.md): that token is the workload's credential on its own platform, and an enrollment would outlive it.

### `POST /ap/subagent` — sub-agents

Signed under the `jwt` scheme with the parent's own agent token from this Agent Provider. Body: `{"jwk": <the sub-agent's public key, with alg>, "discriminator": "<optional, [A-Za-z0-9._-]{1,64}>"}`.

The sub-agent token has the parent's `iss` and `ps`, `sub` = the parent's identifier with `+<discriminator>`, `parent_agent` naming the parent, and `cnf` = the sub-agent's own key. It never outlives the parent, is revoked with it, and cannot have sub-agents of its own. A parent holds at most `max_live_subagents` live sub-agent tokens; the count is best effort under concurrent requests, which the per-parent rate limit bounds.

### `POST /ap/refresh` — two-key refresh

A workload that keeps a durable key moves its identity to a fresh, short-lived key without a new platform token. The request is signed by the fresh key under the `jkt-jwt` scheme, carrying a naming JWT (`typ: jkt-s256+jwt`) that the durable key signed: `iss` = `urn:jkt:sha-256:<durable key thumbprint>`, `cnf.jwk` = the fresh key, at most 10 minutes long, single use.

Every refresh re-checks what the platform token proved, without the platform token: the issuer row is enabled and still admits the claims the key enrolled with, a binding still maps the subject to the same active identity, the policy still lists `aauth_refresh`, the enrollment is younger than `enrollment_ttl_seconds`, and no agent token of the enrollment has been revoked. Any failure answers the same `denied`, so a key cannot learn why.

### Metadata and keys

`/.well-known/aauth-agent.json` publishes `issuer`, `jwks_uri` and `accept_signature_algs`, plus the display members configured above. `/ap/jwks.json` publishes the current key and every retired one, each with `kid`, `use: sig` and `alg`. A client may cache both for 5 minutes (`Cache-Control: private`, so shared caches never serve a JWKS older than a rotation).

### The bridge grant

A ZeroID extension, not part of AAuth: it lets an agent that holds only an AAuth identity call a resource that speaks only OAuth, such as an MCP server.

```text
POST /oauth2/token
DPoP: <proof signed by the agent token's cnf key>

grant_type=urn:highflame:params:oauth:grant-type:aauth-agent-token
subject_token=<aa-agent+jwt>
resource=<the one resource the token is for>
scope=<optional>
```

`resource` is required and names exactly one resource (otherwise `invalid_target`). `subject_token_type`, when sent, must be `urn:highflame:params:oauth:token-type:aauth-agent`. Requested scopes are narrowed to the identity's ceilings, and the identity or its credential policy must set `allowed_scopes`: with no ceiling the grant answers `invalid_scope`. A sub-agent token is refused (`invalid_grant`); its parent bridges for it. The issued token is DPoP-bound to the same key (never a bearer token), names the agent in an `aauth_agent` claim, carries the identity's WIMSE URI as `sub`, and is revoked when its agent token is.

A resource that answers `401` with a `WWW-Authenticate` challenge naming its RFC 9728 metadata tells an agent to bridge: [the Agent Provider example](../../examples/aauth/agent-provider/README.md) includes a client transport that tries AAuth first and bridges on that challenge.

---

## Agent tokens

| Claim | Value |
| --- | --- |
| header `typ` | `aa-agent+jwt` |
| header `alg`, `kid` | The signing key's algorithm and `kid` |
| `iss` | The Agent Provider's issuer |
| `dwk` | `aauth-agent.json` |
| `sub` | `aauth:<identity id>@<issuer host>`, stable across refreshes; a sub-agent's ends in `+<discriminator>` |
| `jti`, `iat`, `exp` | `exp` is at most `agent_token_ttl_seconds` after `iat`, capped by the policy and, for a sub-agent, by its parent |
| `cnf.jwk` | The agent's public key, with `alg` |
| `ps` | The agent's person server, when it has one (see below) |
| `parent_agent` | A sub-agent's parent identifier |

---

## Person servers

An agent's person server is the `ps` claim of its agent tokens. When ZeroID's own [Person Server](person-server.md) is on, it is that Person Server unless the policy or the agent names another. It comes from the credential policy's `aauth_person_server`, or from the agent itself: `PATCH /identities/{id}` with `{"aauth_person_server": "https://ps.example.com"}`, which wins over the policy's for that agent. An empty string clears it. Only the deployer may set it on an identity (a request made as a registered identity is refused with 403), because it decides who governs the agent and where ZeroID sends its revocations. Sub-agents copy `ps` from their parent token.

ZeroID records every agent token issued with a `ps` claim naming another person server before signing it; its own Person Server reads the token's credential row on every request, so it needs no message. When ZeroID treats such a token as inactive (revoked, its identity no longer active, or an identity above it in the registration tree stopped), a background worker sends the revocation to the person server: it reads the person server's `/.well-known/aauth-person.json` for its `revocation_endpoint` and posts `{jti, exp}`, signed under the `jwks_uri` scheme as the Agent Provider. Failures are retried with backoff from 10 seconds up to 10 minutes; a person server that publishes no revocation endpoint is recorded as not supporting revocation. Requests to person servers go through the same SSRF guard as other outbound fetches, unless the embedder supplies its own client with `WithAAuthRevocationHTTPClient`.

---

## Key rotation

Rotate in two steps so that no agent token is ever signed under a key that a cached copy of `/ap/jwks.json` does not yet publish:

1. Add the new key to `retired_signing_key_paths`. It is now published and accepted, but signs nothing.
2. Once every replica serves it and five minutes have passed, make it `signing_key_path` and move the old key into the retired list.

Drop the old key once the longest agent token it signed has expired.

A retired key is published under the `kid` in its JWK, else its RFC 7638 thumbprint, which must be the `kid` it signed with. A key that signed under a `signing_key_id` of your choosing is retired as a JWK carrying that `kid` (a PEM has nowhere to keep one). `retired_signing_key_ids`, which earlier releases read, is refused at startup.

---

## Errors and observability

At the `/ap/*` endpoints, refusals are RFC 9457 `application/problem+json` with `error`, `detail` and `error_trace_id` (a random id ZeroID makes for that error, logged with it, with the request's `request_id` and, for a server-side failure, its cause); the bridge grant at `/oauth2/token` answers with RFC 6749 errors (`error`, `error_description`), as the rest of the token endpoint does. Signature failures are always `401` with a `Signature-Error` header (`invalid_signature`, `invalid_input`, `unsupported_scheme`, `unsupported_algorithm`, `invalid_key`, `clock_skew`, `invalid_jwt`, `expired_jwt`, `revoked_jwt`); the body repeats the same code. Rate limits answer `429 rate_limited` with `Retry-After`. At `/ap/token`, a redemption still in progress answers `503 temporarily_unavailable` with `Retry-After: 1`; a passing server-side failure answers `503 temporarily_unavailable` with no `Retry-After` and leaves the platform token redeemable for a retry. At `/ap/subagent` and `/ap/refresh` a server-side failure answers `500 server_error`.

Metrics: `zeroid.aauth.requests` counts every Agent Provider response by `endpoint`, `outcome` and `code`; `zeroid.aauth.ps_revocations` counts revocations sent to person servers by outcome.

---

## Limits and what is not supported

- Missions are not yet implemented. ZeroID's Person Server issues person tokens and auth tokens; see its [reference](person-server.md) for its limits.
- AAuth events and deferred (`202`) responses from the Agent Provider are not supported.
- Platform tokens are bearer tokens. ZeroID limits what a leaked one can do (audience, single use per key, maximum age), but the issuer row's claim constraints decide which workloads count as the agent; for GitHub Actions in particular, see [GitHub Actions rows](../external-issuers.md).
