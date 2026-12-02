# AAuth Person Server — Reference

ZeroID can act as an [AAuth](https://aauth.dev) **Person Server**. The Person Server acts for people toward agents: it binds each agent to one person, asks that person before an agent acts for them, remembers the answer, and issues person tokens.

The Person Server is being built in stages. Today it:

- publishes its metadata and signing keys;
- issues **person tokens** at `POST /ps/person` once the agent's person approves, and remembers the approval;
- lets your product show the request to the person and post their decision (the [decision API](#the-decision-api));
- issues no **auth tokens** yet: `POST /ps/token` authenticates the agent and answers `501`.

It runs beside ZeroID's [Agent Provider](agent-provider.md) and trusts only that Agent Provider's agents. Each agent's person is its identity's owner (`owner_user_id`).

The baseline is `draft-hardt-oauth-aauth-protocol-11`. Interop is tested against [aauth-go](https://github.com/aauth-dev/aauth-go), the reference implementation: its client gets a person token from ZeroID, and its resource guard accepts it.

---

## Turning it on

The Person Server is off by default. Turn it on in `zeroid.yaml`:

```yaml
aauth:
  agent_provider:
    enabled: true
    signing_key_path: /keys/aauth-agent.pem
  person_server:
    enabled: true
    signing_key_path: /keys/aauth-person.pem   # its own key, never the Agent Provider's
    subject_secret: ${PERSON_SUBJECT_SECRET}    # 32+ random bytes, set once
    interaction_url: https://app.example.com/aauth/consent
```

Each tenant then opts in by listing `aauth_person` in a credential policy's `allowed_grant_types`, beside `aauth_agent`. Person tokens are held to that policy like any token: its `max_ttl_seconds` caps them.

| Setting | Env | Meaning |
|---|---|---|
| `enabled` | `ZEROID_AAUTH_PERSON_SERVER_ENABLED` | Turns the Person Server on. |
| `issuer` | `ZEROID_AAUTH_PERSON_SERVER_ISSUER` | Its issuer: an AAuth server identifier (https, host only, lower case). Empty means the Agent Provider's issuer, so both roles share one host. |
| `signing_key_path` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_PATH` | A PKCS#8 PEM Ed25519 private key. Required. |
| `signing_key_id` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_ID` | The key's `kid`. Empty means its RFC 7638 thumbprint. |
| `retired_signing_key_paths`, `retired_signing_key_ids` | `ZEROID_AAUTH_PERSON_SERVER_RETIRED_SIGNING_KEY_PATHS`, `..._IDS` | Earlier keys, still published but never used to sign. They work as the [Agent Provider's do](agent-provider.md#key-rotation). |
| `subject_secret` | `ZEROID_AAUTH_PERSON_SERVER_SUBJECT_SECRET` | Keys the [directed `sub`](#person-tokens) of every token. At least 32 bytes; required. Changing it changes every person's `sub` at every resource. |
| `consent_ttl_seconds` | `ZEROID_AAUTH_PERSON_SERVER_CONSENT_TTL_SECONDS` | How long an approval is remembered. Default 7 days, at most 90. A credential policy's `aauth_consent_ttl_seconds` wins for the agents it governs. |
| `interaction_url` | `ZEROID_AAUTH_PERSON_SERVER_INTERACTION_URL` | Your consent page, where an agent may send its person with a code. https, and never a loopback, private or link-local host. Empty: prompts go only through the [consent notifier](#prompting-the-person). |
| `requests_per_minute` | `ZEROID_AAUTH_PERSON_SERVER_REQUESTS_PER_MINUTE` | Limits each agent's `/ps/person` requests, and each pending request's polls at twice this, per instance. Default 60. |

Startup fails when the Person Server is on and:

- it has no key, or no subject secret of 32 bytes or more;
- its issuer isn't an AAuth server identifier;
- any of its keys, current or retired, is a key the Agent Provider publishes (compared by thumbprint, so a copy of the key at another path is caught too).

### One host, two roles

The two roles share one issuer by default. They are told apart by their metadata documents: `/.well-known/aauth-agent.json` for the Agent Provider and `/.well-known/aauth-person.json` for the Person Server. Each role has its own key and its own `jwks_uri`, so a key published for one role is never accepted for the other. Set `issuer` to give the Person Server a host of its own. Agents must then sign their requests for that host, and route it to ZeroID.

While the Person Server is on, the Agent Provider names it as the `ps` of every agent whose credential policy and identity name no other person server.

---

## Endpoints

The paths are aauth-go's defaults. Agents find them through the metadata.

| Method | Path | |
|---|---|---|
| GET | `/.well-known/aauth-person.json` | Metadata: `issuer`, `jwks_uri`, `person_token_endpoint`, `auth_token_endpoint`, `accept_signature_algs`. |
| GET | `/ps/jwks.json` | The Person Server's signing keys: the current key, then retired ones, each with `alg`. |
| POST | `/ps/person` | Person token request. |
| GET, DELETE | `/ps/pending/{id}` | Poll, or cancel, a request waiting on the person. |
| POST | `/ps/token` | Auth token request. Authenticates the agent, then answers `501`. |

### How an agent request is authenticated

Every request to `/ps/*` but the metadata and keys passes these checks in order. The first one that fails answers the request:

| Check | Refused with |
|---|---|
| The request is signed under the AAuth profile of RFC 9421 for this Person Server's host. A body is covered (`content-digest`, `content-type`), and `created` is within 60 seconds. | `401`, `Signature-Error: invalid_signature`. `clock_skew` when `created` is ahead of the server's clock. |
| The Signature-Key scheme is `jwt`. Agents may not use `hwk` or `jwks_uri` here. | `401` `unsupported_scheme`, with `Accept-Signature-Scheme: jwt` |
| The `jwt` is an agent token from the co-hosted Agent Provider, signed with a key it publishes, and bound to the key that signed the request. | `401` `invalid_jwt`, or `expired_jwt` |
| The agent token's `ps` is this Person Server. | `403` `invalid_request` |
| The agent isn't a sub-agent: a sub-agent's parent requests for it. | `400` `invalid_request` |
| The agent token's credential is neither revoked nor unknown, and its identity is active. | `401` `revoked_jwt` |

Errors use the AAuth problem format, `application/problem+json` with `error` and `detail`. Signature failures carry the code in `Signature-Error`.

---

## Person tokens

An agent asks for a person token for one resource:

```http
POST /ps/person
Content-Type: application/json
Signature-Key: sig=jwt;jwt="<agent token>"

{"resource": "https://api.example.com", "justification": "to read your calendar", "capabilities": ["interaction"]}
```

`resource` is the resource's server identifier and is required. `justification` (at most 2 KB) is shown to the person as the agent's own words. `mission_s256`, `subagent_token` and `upstream_token` are refused with `400` for now.

What happens next depends on what the agent's person has said about this agent at this resource:

| The person | Answer |
|---|---|
| Approved it, and the approval is remembered | `200 {"person_token": "...", "expires_in": N}` at once |
| Denied it within the last 10 minutes | `403` `denied` at once |
| Hasn't been asked, or the answer has lapsed | `202`, and the person is asked (below) |
| Can't be asked: the agent has no owner, or there is no consent notifier and the agent didn't declare the `interaction` capability (or no `interaction_url` is set) | `403` `user_unreachable` |

A repeat request while one is waiting gets the same pending URL, and the person isn't asked again.

### The 202 and polling

```http
HTTP/1.1 202 Accepted
Location: /ps/pending/<id>
Retry-After: 5
AAuth-Requirement: requirement=interaction;url="https://app.example.com/aauth/consent";code="K7QP-2MXD"

{"status": "pending"}
```

`AAuth-Requirement` is `requirement=interaction` with your `interaction_url` and a one-time code when the agent declared the `interaction` capability and `interaction_url` is set: the agent shows the person the URL and code. Otherwise it is `requirement=approval`: the person is asked out of band, through the consent notifier.

The agent polls the pending URL with a signed `GET` (no body). Only the agent that made the request may poll it: ownership is the agent, so it keeps polling after it refreshes its agent token. Others get `404`.

| State | Poll answer |
|---|---|
| Waiting, within 10 minutes | `202` `{"status": "pending"}`, `Retry-After: 5` |
| Approved | `200` with the person token, once |
| Denied | `403` `denied`, once |
| Approved, but the agent's owner has changed since | `403` `denied` |
| Not decided in 10 minutes | `408` `expired` |
| Answered already, or cancelled | `410` |
| Polled more than twice `requests_per_minute` in a minute | `429` `slow_down`, with `Retry-After` |

`DELETE` on the pending URL cancels a waiting request (`204`); after that it is `410`.

### What a person token holds

| Claim | Value |
|---|---|
| header `typ`, `alg`, `kid` | `aa-person+jwt`, `Ed25519`, the Person Server's `kid` |
| `iss` | The Person Server's issuer |
| `dwk` | `aauth-person.json` |
| `aud` | The resource, alone |
| `sub` | The person's directed identifier at this resource: an HMAC of the resource and the tenant-qualified user id under `subject_secret`. Each resource sees its own value, the same for every agent of that person and every key. |
| `jti`, `iat`, `exp` | At most an hour, never past the agent token's `exp` or the policy's `max_ttl_seconds` |
| `cnf.jwk` | The agent's key, with `alg` |

No `scope` or `account`. Each person token is a credential row with grant type `aauth_person`, the child of the agent token that asked for it, so revoking the agent token (or anything that revokes it) revokes its person tokens too.

---

## Prompting the person

ZeroID shows no consent page. Your product does, in one or both of two ways:

- **The consent notifier.** Set one with `Server.SetAAuthConsentNotifier`. It is called, off the request and under a 30-second timeout, when a request starts waiting: `AAuthConsentPrompt` names the pending id, the tenant, the person (`PersonUserID`), the agent and its identity, the resource, the agent's justification and when the request expires. Prompt the person however you like (email, chat, push, your app). An error is logged; the request still waits.
- **The interaction URL.** When the agent shows its person your `interaction_url` and code, your page looks the request up by that code.

Either way, your product authenticates the person (through your own sign-in, for example OpenID Connect against your IdP), shows them the request, and posts their decision.

### The decision API

These admin routes are tenant-scoped (`X-Account-ID`, `X-Project-ID`) and refused with `403` to a calling identity: only the deployer decides.

| Method | Path | |
|---|---|---|
| GET | `/aauth/person-server/pending/{id}` | The request: `id`, `status`, `agent_identity_id`, `person_user_id`, `resource`, `justification`, `created_at`, `expires_at`. `404` outside the tenant. |
| POST | `/aauth/person-server/pending/lookup` | The same, found by `{"code": "..."}`. Codes are matched case-insensitively, ignoring the dash; a code works until its request is decided. |
| POST | `/aauth/person-server/pending/{id}/decision` | `{"user_id": "...", "approve": true}`. `403` unless `user_id` is the agent's person (the request stays pending); `409` once it isn't pending. |

Show the person the agent and resource from ZeroID's record, apart from the agent's `justification`, which is the agent's own claim.

An approval is remembered for that agent and person at that resource for `consent_ttl_seconds` (or the policy's `aauth_consent_ttl_seconds`), so the agent's next request gets a token at once. A denial refuses the agent's requests for that resource for 10 minutes. Both are keyed by the person too: an agent with a new owner starts afresh.

---

## Limits and what is not supported

- **No auth tokens yet.** `POST /ps/token` answers `501`.
- **One trusted Agent Provider.** Only agents from the Agent Provider in the same ZeroID are trusted, and each is bound to its identity's owner. Agents from other Agent Providers, trusted per tenant, come next.
- **No missions, sub-agent or upstream tokens** in a person token request.
- **No `Prefer: wait`**: a poll answers at once; agents poll every `Retry-After` (5) seconds.
- **No revocation endpoint** (and so no `revocation_endpoint` or display metadata in `/.well-known/aauth-person.json`) yet.
- **Limits are per instance**: N replicas allow N times `requests_per_minute`.
