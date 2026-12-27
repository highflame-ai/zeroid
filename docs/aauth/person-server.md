# AAuth Person Server — Reference

ZeroID can act as an [AAuth](https://aauth.dev) **Person Server**. The Person Server acts for people toward agents: it binds each agent to one person, asks that person before an agent acts for them, remembers the answer, and issues person tokens and auth tokens.

The Person Server is being built in stages. Today it:

- publishes its metadata and signing keys;
- issues **person tokens** at `POST /ps/person` once the agent's person approves, and remembers the approval;
- issues **auth tokens** at `POST /ps/token` for the scope a resource asks for, once the person approves that scope or the agent's credential policy pre-approves it ([three-party](#auth-tokens) only);
- lets your product show the request to the person and post their decision (the [decision API](#the-decision-api)).

It runs beside ZeroID's [Agent Provider](agent-provider.md) and trusts that Agent Provider's agents, and the agents of [remote Agent Providers](#remote-agent-providers) a tenant trusts. Each agent's person is its identity's owner (`owner_user_id`).

To see it in action, run the [Person Server example](../../examples/aauth/person-server/README.md).

The baseline is AAuth Protocol 1.0 (draft 00, `openid/aauth-protocol`). Interop is tested against [aauth-go](https://github.com/aauth-dev/aauth-go), the reference implementation: its client gets person and auth tokens from ZeroID, and its resource guard accepts them.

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
    signing_key_path: /keys/aauth-person.jwk   # its own key, or the Agent Provider's: your choice
    # subject_secret: set ZEROID_AAUTH_PERSON_SERVER_SUBJECT_SECRET (32+ random bytes, set once)
    interaction_url: https://app.example.com/aauth/consent
```

Each tenant then opts in by listing `aauth_person` in a credential policy's `allowed_grant_types`, beside `aauth_agent`, and `aauth_auth` for [auth tokens](#auth-tokens). Person tokens are held to that policy like any token: its `max_ttl_seconds` caps them. The policy is checked when the token is issued, after the person approves: without `aauth_person` the agent's poll gets `403` `denied`, and the approved request stays open, so a poll after the policy is fixed gets the token.

| Setting | Env | Meaning |
|---|---|---|
| `enabled` | `ZEROID_AAUTH_PERSON_SERVER_ENABLED` | Turns the Person Server on. |
| `issuer` | `ZEROID_AAUTH_PERSON_SERVER_ISSUER` | Its issuer: an AAuth server identifier (https, host only, lower case). Empty means the Agent Provider's issuer, so both roles share one host. |
| `signing_key_path` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_PATH` | A private key, as a JWK or a PKCS#8 PEM, of an algorithm AAuth supports (Ed25519, ES256, ES384 or RS256): it signs under the key's own algorithm (a JWK's `alg`, else the one for its key type). Required. |
| `signing_key_id` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_ID` | The key's `kid`. Empty means its RFC 7638 thumbprint. |
| `retired_signing_key_paths` | `ZEROID_AAUTH_PERSON_SERVER_RETIRED_SIGNING_KEY_PATHS` | Earlier keys, still published but never used to sign. They work as the [Agent Provider's do](agent-provider.md#key-rotation). |
| `subject_secret` | `ZEROID_AAUTH_PERSON_SERVER_SUBJECT_SECRET` | Keys the [directed `sub`](#person-tokens) of every token. At least 32 bytes; required. Changing it changes every person's `sub` at every resource. |
| `consent_ttl_seconds` | `ZEROID_AAUTH_PERSON_SERVER_CONSENT_TTL_SECONDS` | How long an approval is remembered. Default 7 days, at most 90. A credential policy's `aauth_consent_ttl_seconds` wins for the agents it governs. |
| `interaction_url` | `ZEROID_AAUTH_PERSON_SERVER_INTERACTION_URL` | Your consent page, where an agent may send its person with a code. https, without userinfo, query or fragment; it may be on an internal network. Empty: prompts go only through the [consent notifier](#prompting-the-person). |
| `name`, `description`, `logo_uri`, `logo_dark_uri`, `documentation_uri`, `tos_uri`, `policy_uri` | `ZEROID_AAUTH_PERSON_SERVER_NAME`, `..._DESCRIPTION`, `..._LOGO_URI`, and so on | Optional display members of `/.well-known/aauth-person.json`, what an agent shows its person about this Person Server. URLs must be https. |
| `requests_per_minute` | `ZEROID_AAUTH_PERSON_SERVER_REQUESTS_PER_MINUTE` | Limits each agent's `/ps/person` requests, and each pending request's polls at twice this, in each clock minute. Counted in Postgres, so every replica shares the budget. Default 60. |

Startup fails when the Person Server is on and:

- it has no key, or no subject secret of 32 bytes or more;
- its issuer isn't an AAuth server identifier.

### One host, two roles

The two roles share one issuer by default. They are told apart by their metadata documents: `/.well-known/aauth-agent.json` for the Agent Provider and `/.well-known/aauth-person.json` for the Person Server. Each role publishes its keys at its own `jwks_uri`. The two roles may sign with separate keys or with one: the draft leaves that to the deployer, since a verifier tells their tokens apart by `typ` and `dwk`, not by key. Set `issuer` to give the Person Server a host of its own. Agents must then sign their requests for that host, and route it to ZeroID.

While the Person Server is on, the Agent Provider names it as the `ps` of every agent whose credential policy and identity name no other person server.

---

## Endpoints

The paths are aauth-go's defaults. Agents find them through the metadata.

| Method | Path | |
|---|---|---|
| GET | `/.well-known/aauth-person.json` | Metadata: `issuer`, `jwks_uri`, `person_token_endpoint`, `auth_token_endpoint`, `revocation_endpoint`, `accept_signature_algs`, and the display members that are set. |
| GET | `/ps/jwks.json` | The Person Server's signing keys: the current key, then retired ones, each with `alg`. |
| POST | `/ps/person` | Person token request. |
| GET, DELETE | `/ps/pending/{id}` | Poll, or cancel, a request waiting on the person. |
| POST | `/ps/token` | Auth token request ([below](#auth-tokens)). |
| POST | `/ps/revoke` | A trusted remote Agent Provider revokes an agent token it issued ([below](#revocation-by-a-remote-agent-provider)). |

### How an agent request is authenticated

Every request to `/ps/*` but the metadata and keys passes these checks. A body over 64 KB is refused first (`400` `invalid_request`), and the host the request was signed for is checked before anything else in the first row. The signature itself is verified after the scheme and the agent token, so a request with both a bad signature and a bad token gets `invalid_jwt`. Then the rows below, in order:

| Check | Refused with |
|---|---|
| The request is signed under the AAuth profile of RFC 9421 for this Person Server's host. A body is covered (`content-digest`, `content-type`), and `created` is within 60 seconds. | `401`, `Signature-Error: invalid_signature`; `invalid_input` (with `required_input`) when a required component isn't covered; `clock_skew` when `created` is more than 60 seconds ahead of the server's clock. |
| The Signature-Key scheme is `jwt`. Agents may not use `hwk` or `jwks_uri` here. | `401` `unsupported_scheme`, with `Accept-Signature-Scheme: jwt` |
| The `jwt` is an agent token from the co-hosted Agent Provider, or from a remote one an enabled `aauth_agent_provider` row trusts (chosen by its `iss` before any key is fetched), signed with a key that provider publishes, and bound to the key that signed the request. | `401` `invalid_jwt`, or `expired_jwt` |
| The agent token's `ps` is this Person Server. | `403` `denied` |
| The agent isn't a sub-agent: a sub-agent's parent requests for it. | `403` `denied` |
| For the co-hosted Agent Provider's agent: the agent token's credential is neither revoked nor unknown, and its identity is active. | `401` `revoked_jwt` |
| For a remote agent: an enabled binding under the row maps its agent identifier to an active identity, or the row's first contact registers or adopts one. | `403` `denied` |

Errors use the AAuth problem format, `application/problem+json` with `error` and `detail`, plus `error_trace_id`: a random id ZeroID makes for that error and logs with it, with the request's `request_id` and, for a `500`, the cause. Signature failures carry the code in `Signature-Error`.

---

## Person tokens

An agent asks for a person token for one resource:

```http
POST /ps/person
Content-Type: application/json
Signature-Key: sig=jwt;jwt="<agent token>"

{"resource": "https://api.example.com", "justification": "to read your calendar", "capabilities": ["interaction"]}
```

`resource` is the resource's server identifier and is required. `justification` (at most 8 KB) is shown to the person as the agent's own words. Other members are kept as sent and their names logged; nothing acts on them yet. `mission_s256`, `subagent_token` and `upstream_token` are refused with `400` for now.

First, the agent's credential policy decides whether its person may be asked at all. A policy that sets `aauth_allowed_resources` (AAuth server identifiers, at most 100) lets its agents ask only about those resources: a request for any other is refused with `403` `denied` at once, and nobody is asked, so an agent fixing CI never prompts its person about their documents. A policy that lists none lets them ask about any resource. The list is read again when an approved request is collected, so narrowing it also stops approvals already given. It is separate from `allowed_resources`, which limits where an OAuth token may be bound: a policy that sets `allowed_resources` refuses every token that names no resource, AAuth agent tokens included.

The Person Server reads the agent's own policy alone. So a policy placed on a child identity, or on an API key, must be within its bound's on every AAuth field too, or it is refused with a `400` naming the field:
- no other `aauth_person_server`;
- `aauth_consent_ttl_seconds` set and no longer, when the bound's is set;
- `aauth_preapproved_scopes` only from the bound's list;
- when the bound lists `aauth_allowed_resources`, a non-empty list taken from it.

Then it depends on what the agent's person has said about this agent at this resource:

| The person | Answer |
|---|---|
| Approved it, and the approval is remembered | `200 {"person_token": "...", "expires_in": N}` at once |
| Denied it within the last 10 minutes | `403` `denied` at once |
| Hasn't been asked, or the answer has lapsed | `202`, and the person is asked (below) |
| Asked too often: over `requests_per_minute` for this agent | `429` `rate_limited`, with `Retry-After` |
| Can't be asked: an agent with no owner; or no consent notifier and the agent didn't declare the `interaction` capability (or no `interaction_url` is set) | `403` `user_unreachable` |

A repeat request while one is waiting gets the same pending URL, and the person isn't asked again. With `interaction` it gets the same code, so one the person already holds keeps working. Once the person has used the code, the answer is `202` with `status: "interacting"` and no code.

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
| Waiting, within 10 minutes | `202` `{"status": "pending"}`, or `"interacting"` once the person has arrived with the code; `Retry-After: 5` |
| Approved | `200` with the person token, once |
| Denied | `403` `denied`, once |
| Approved, but the agent's owner has changed since | `403` `revoked` (the agent's binding to the person was revoked) |
| Approved, but a token the request depends on was revoked since (an auth request's presented token), or it is polled with another key than the resource named | `403` `revoked`, or `403` `denied` for the key (the approval stays for the key it was given to) |
| Approved, but the presented token has expired since | `408` `expired` |
| Not decided in 10 minutes | `408` `expired`, or `403` `abandoned` when the person arrived with the code but did not answer |
| Answered already (any terminal answer above is given once), or cancelled | `410` |
| Polled more than twice `requests_per_minute` in a minute | `429` `slow_down`, with `Retry-After` |

A poll may send `Prefer: wait=N` to be held until the person decides, for up to `N` seconds (at most 10, inside the server's write timeout) and never past the request's expiry; the answer carries `Preference-Applied: wait=N`. Without it a poll answers at once.

`DELETE` on the pending URL cancels a waiting request (`204`); after that it is `410`. Polls and cancels share one limit per pending URL, twice `requests_per_minute`, over which they get `429` `slow_down` with `Retry-After`.

### What a person token holds

| Claim | Value |
|---|---|
| header `typ`, `alg`, `kid` | `aa-person+jwt`, the signing key's algorithm and `kid` |
| `iss` | The Person Server's issuer |
| `dwk` | `aauth-person.json` |
| `aud` | The resource, alone |
| `sub` | The person's directed identifier at this resource: an HMAC of the resource and the account-qualified user id under `subject_secret` (the same in every project of the account). Each resource sees its own value, the same for every agent of that person and every key. |
| `jti`, `iat`, `exp` | At most an hour, never past the agent token's `exp` or the policy's `max_ttl_seconds` |
| `cnf.jwk` | The agent's key, with `alg` |

No `scope` or `account`. Each person token is a credential row with grant type `aauth_person`, the child of the agent token that asked for it, so revoking the agent token (or anything that revokes it) revokes its person tokens too.

---

## Auth tokens

A resource that needs more than the person's identity answers the agent with `requirement=auth-token` and a **resource token**: a JWT the resource signs, asking for a `scope` for the person behind the token the agent presented. The agent takes it to the Person Server. The tenant opts in by listing `aauth_auth` in the agent's credential policy.

```http
POST /ps/token
Content-Type: application/json
Signature-Key: sig=jwt;jwt="<agent token>"

{"resource_token": "<aa-resource+jwt>", "presented_token": "<the person or auth token the agent showed the resource>", "justification": "to save your note"}
```

ZeroID checks, in this order, and answers `400` with the code shown:

| Check | Refused with |
|---|---|
| The resource token is addressed (`aud`) to this Person Server, from an AAuth server identifier (`iss`) | `invalid_resource_token` |
| The presented token is a person or auth token this Person Server issued to this agent, for that resource (`aud` = the resource token's `iss`), bound to the key that signed the request | `invalid_presented_token` |
| …and unexpired, and its credential row not revoked | `expired_presented_token`, `revoked_presented_token` |
| The resource token verifies under the resource's key, found at `{iss}/.well-known/aauth-resource.json` → `jwks_uri` (the key the `kid` names: Ed25519, ES256, ES384 or RS256, with an `alg` that agrees with it; other keys in the set, of any type, are ignored, and a set carrying private or symmetric key material is refused), with `typ` `aa-resource+jwt`, `dwk` `aauth-resource.json` and a lifetime of at most 5 minutes | `invalid_resource_token` |
| …and is unexpired | `expired_resource_token` |
| Its `scope` is at most 1 KiB, and its `account` at most 256 bytes | `invalid_resource_token` |
| Its `ps` is this Person Server, `agent_jkt` the signing key, `presented_jti` and `sub` the presented token's, and no `mission_s256` or `tenant` (this Person Server issues neither) | `invalid_resource_token` |
| No `interaction` claim (a resource's own interaction step is not supported yet) | `invalid_request` |
| The agent's person, read again after the resource's keys are fetched, is still the one the presented token named | `revoked_presented_token` |

The presented token is checked first, against ZeroID's own keys and rows, so ZeroID only ever fetches keys from a resource the agent's person has approved it for. A failure to fetch them is a `500`, never a refusal: it may be ZeroID's network. Metadata the resource serves but that can't be used (another `issuer`, no usable `jwks_uri`) is `400` `invalid_resource_token`, and a resource token whose `iat` is more than 60 seconds (the signature validity window) ahead of ZeroID's clock is `400` `clock_skew`. Resource keys are fetched through the SSRF-guarded client, and a resource's key set at most once a minute (AAuth 1.0): a resource token naming a key published since is refused until then. A remote Agent Provider's key set has the same floor.

Then, before anyone is asked:

- **The policy's resources come first.** A resource the agent's credential policy no longer lists in `aauth_allowed_resources` is refused (`403` `denied`), even for a pre-approved scope, as for person tokens.
- **A denial wins.** The person denying the agent a person token at the resource refuses every auth token there while that denial lasts, and a remembered denial of a scope that shares a value with the request refuses it. Either is `403` `denied` at once, whatever was approved or the policy pre-approves. Tokens already issued are not revoked: a person token lives at most an hour.
- **A remembered approval** of a scope covering the request issues at once.
- **A pre-approved scope.** A credential policy's `aauth_preapproved_scopes` issues, with no prompt, an auth token for scopes all on that list. A resource is never new by then: the presented token is a person token the person approved there, or an auth token issued on one.
- **Otherwise the person is asked**, exactly as for a person token: a `202`, the notifier's prompt (`Kind` `auth`, with the `Scope`) or the consent page, the decision API, and polling. The pending request keeps what the two tokens said, so the auth token is issued as the request was verified, even after the resource token expires; the agent must still sign with the key the resource named.

Scopes are compared as sets: `write read write` is `read write`, the form shown to the person, remembered, and put in the token.

### What an auth token holds

| Claim | Value |
|---|---|
| header `typ`, `alg`, `kid` | `aa-auth+jwt`, the signing key's algorithm and `kid` |
| `iss`, `ps` | The Person Server's issuer |
| `dwk` | `aauth-person.json` |
| `aud` | The resource |
| `sub` | The resource token's `sub`: the person's directed identifier at that resource |
| `scope` | The scope approved, as a set; never broader than the resource token's |
| `account` | The resource token's, if it names one (at most 256 bytes); a grant for one account never issues for another |
| `jti`, `iat`, `exp` | At most an hour, never past the agent token, the presented token, or the policy's `max_ttl_seconds` |
| `cnf.jwk` | The agent's key, with `alg` |

Each auth token is a credential row with grant type `aauth_auth`, the child of the person token behind it: the one the agent presented, or the one the auth token it presented was issued on. Revoking that person token, or the agent token above it, revokes it, and a step-up never deepens the chain. An approved request whose presented token expired or was revoked before its poll is answered once (`408` `expired`, `403` `revoked`: the polling codes) and then gone (`410`). A remote agent's auth token is also linked to its agent token, as its person tokens are. A local agent may sign the request with another of its agent tokens on the same key. That one is checked as the token is issued, but revoking it alone later does not revoke the auth token. Revoking the agent token above the person token does, as does revoking or deactivating the agent.

**Step up.** An agent holding an auth token for `read` that meets a write needing `write` presents that auth token; the resource asks for `write`; the person approves `write`; the new token carries `write` alone.

---

## Prompting the person

ZeroID shows no consent page. Your product does, in one or both of two ways:

- **The consent notifier.** Set one with `Server.SetAAuthConsentNotifier`. It is called, off the request and under a 30-second timeout, when a request starts waiting: `AAuthConsentPrompt` names the pending id, the tenant, the person (`PersonUserID`), the agent and its identity, what it asks for (`Kind` `person` or `auth`, and an auth token's `Scope`), the resource, the agent's justification and when the request expires. Prompt the person however you like (email, chat, push, your app). An error is logged; the request still waits.
- **The interaction URL.** When the agent shows its person your `interaction_url` and code, your page looks the request up by that code.

Either way, your product authenticates the person (through your own sign-in, for example OpenID Connect against your IdP), shows them the request, and posts their decision.

### The decision API

These admin routes are tenant-scoped (`X-Account-ID`, `X-Project-ID`) and refused with `403` to a calling identity: only the deployer decides.

Protect them. AAuth 1.0 requires the Person Server to authenticate whoever approves before acting on a decision ("PS Approval Endpoint Authentication"). ZeroID takes `user_id` as your product asserts it, after your product signs the person in, so these routes must be reachable only by your product: through the admin plane's `AdminAuth` hook, or network rules. An agent that could reach them could approve its own request.

| Method | Path | |
|---|---|---|
| GET | `/aauth/person-server/pending/{id}` | The request: `id`, `status`, `agent_identity_id`, `person_user_id`, `kind` (`person` or `auth`), `resource`, `scope` and `account` (an auth token's), `justification`, `created_at`, `expires_at`. `404` outside the tenant. |
| POST | `/aauth/person-server/pending/lookup` | The same, found by `{"code": "..."}`, matched case-insensitively and ignoring the dash. The lookup consumes the code (AAuth 1.0: a code works once), so keep the request's `id` for the rest of the page's life, a reload included; the agent's poll then reads `status: "interacting"`, and a request left undecided until it expires ends as `abandoned`. `410` (`invalid_code`) for a code not recognized or already used, `408` (`expired`) for one whose request expired, and `429` for the rest of the minute after 10 unrecognized codes in the tenant (an unrecognized code names no request, so attempts are counted per tenant). |
| POST | `/aauth/person-server/pending/{id}/decision` | `{"user_id": "...", "approve": true}`. `403` unless `user_id` is the agent's person (the request stays pending); `409` once it isn't pending, including once it is past `expires_at` (a request past it still shows `status: "pending"` until a new one replaces it, so check `expires_at` before showing it). |

Show the person the agent, the resource and the scope from ZeroID's record (the scope is the resource's, from its signed resource token), apart from the agent's `justification`, which is the agent's own claim.

An approval is remembered for that agent and person at that resource, for that kind of token, scope and `account` (a resource holds several accounts for one person, and an approval for one never issues for another; show the account), for `consent_ttl_seconds` (or the policy's `aauth_consent_ttl_seconds`), so the agent's next request gets a token at once. A denial refuses the agent's requests for that resource for 10 minutes. Both are keyed by the person too: an agent with a new owner starts afresh.

---

## Remote Agent Providers

A tenant trusts another Agent Provider (aauth-go's, another ZeroID's, a vendor's) with an [issuer row](../external-issuers.md#issuer-rows) of kind `aauth_agent_provider`:

```http
POST /external-issuers
{"kind": "aauth_agent_provider", "issuer": "https://agents.vendor.example", "enabled": true,
 "first_contact": "adopt", "first_contact_project_id": "prod", "first_contact_credential_policy_id": "<a policy listing aauth_person>"}
```

- ZeroID reads `{issuer}/.well-known/aauth-agent.json`, whose `issuer` must match exactly, and its `jwks_uri`; it accepts keys of any algorithm AAuth supports (Ed25519, ES256, ES384, RS256), each with an `alg` that agrees with the key; a key with none is refused. Such a row takes no audiences, claim mapping, claim constraints or propagated claims.
- Several accounts may trust one Agent Provider, a row each, while none of their rows has first contact on. An agent then belongs to the account whose enabled binding names its agent identifier, and an agent is bound in one account at most: binding it in a second is refused (`409` `binding_held_elsewhere`). An agent no account has bound is refused (`403` `denied`). A row with first contact on registers or adopts the provider's unknown agents into its own account, so it holds the provider alone: another account's row, or turning first contact on while another account trusts it, is refused (`409` `issuer_already_trusted`).
- Only the deployer writes these rows and their bindings: a calling identity is refused with `403`.
- The agents' tokens must name this Person Server as their `ps`.
- Remote Agent Providers need issuer rows in the database: `federation.issuer_store: db`.

Each remote agent maps to an identity in the tenant through a binding on its agent identifier (`aauth:local@agents.vendor.example`), as a workload maps through its subject:

- **`off`**: only agents the deployer binds are served.
- **`discover`**: an unknown agent is registered `discovered` and refused until it is adopted.
- **`adopt`**: an unknown agent is registered active in `first_contact_project_id`, governed by `first_contact_credential_policy_id`, with first contact's per-row rate and per-account caps. `first_contact_owner_user_id` is required, as on every kind: that user is every such agent's person. To give each agent its own person, use `discover` and adopt each one with its owner. An agent with no owner has no person, and the Person Server refuses it (`403` `user_unreachable`); it can still act as itself at resources that accept its agent token alone (the draft's agent-identity and resource-managed access).

Disabling or deleting the row refuses the provider's agents at the next request.

A remote agent's person token has no parent credential here, since its agent token isn't this deployment's; it is linked to that agent token instead.

### Revocation by a remote Agent Provider

A trusted remote Agent Provider revokes an agent token it issued at `revocation_endpoint` (`POST /ps/revoke`), as the protocol draft's "Token Revocation" says agent tokens are revoked: at their Person Server.

- The request is `{"jti": "...", "exp": <unix time>}`, signed under the `jwks_uri` scheme as the Agent Provider (`id` its issuer, `dwk` `aauth-agent.json`). The caller is the verified signer, never a parameter.
- A caller that no enabled `aauth_agent_provider` row names is refused with `403` `unsupported_iss`; a bad signature with `401` and `Signature-Error`; a malformed body with `400` `invalid_request`; too many requests from one caller with `429` `rate_limited`.
- On `200` the agent token is refused from then on (`401` `revoked_jwt`), whether or not this Person Server had seen it, and every person token issued under it is revoked. Repeats are idempotent.

ZeroID's own Agent Provider sends exactly this to a remote Person Server; the co-hosted one sends nothing, since its revocations reach the Person Server through the credential rows.

## Limits and what is not supported

- **Three-party auth tokens only.** A resource token addressed to an access server (four-party) is refused, as is a resource's own `interaction` step.
- **No missions, sub-agent or upstream tokens** in a person or auth token request.
- **Revocation takes agent tokens only**, from remote Agent Providers; a resource revoking its resource tokens, and revoking auth tokens at resources, come later. Until then a resource that verifies a person or auth token itself accepts a revoked one until it expires (at most an hour).
- **Scope is not checked against the identity's `allowed_scopes`:** an auth token's scope is the resource's vocabulary, not ZeroID's. Narrow it with the person's approval and `aauth_preapproved_scopes`.
