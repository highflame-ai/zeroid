# Workload Authorization Grant

ZeroID redeems the **Workload Authorization Grant** (WAG, [`draft-carleton-workload-authz-grant`](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/)). A platform's Workload Identity Provider (WIP) signs a JWT for one of its workloads, usually an AI agent. The workload presents that JWT on the `jwt-bearer` grant. The WIP is trusted once. The workload is never registered in advance and holds no secret.

The draft is an early individual draft and may change. This page describes ZeroID's implementation of `-02`.

No enterprise IdP is involved. That is the difference from [ID-JAG / Cross-App Access](external-issuers.md#p1b-id-jag), where a person's IdP signs the grant. In a WAG, the platform that runs the agent signs it, and the agent acts on its own behalf.

## How ZeroID maps the draft

A WAG is the [workload path](external-issuers.md#the-workload-path-federated-client-assertions) that ZeroID already had, presented as a grant instead of as client authentication. It reuses every part of that path:

| Draft | ZeroID |
|---|---|
| WIP registration, made once per WIP | A `workload` [issuer row](external-issuers.md#issuer-rows) for the WIP's issuer |
| Key discovery | The row's `jwks_uri`, read from the issuer's OpenID discovery document, or from its RFC 8414 metadata when it publishes no OpenID document |
| Shared issuer with a tenant claim | A [shared issuer](external-issuers.md#who-may-hold-an-issuer) with a pinning claim (`aud_tenant` is the draft's recommendation) |
| Agent records keyed by WIP and `sub` | A [binding](external-issuers.md#bindings) from (row, `sub`) to an identity |
| The AS does not reject a workload it has not seen | [First contact](external-issuers.md#first-contact) with `first_contact: adopt` on the row |
| Access set by the AS's own policy | The identity's credential policy and scope ceilings |
| Single use (an open issue in the draft) | Enforced. The single-use store is shared with the federated `client_credentials` grant and `/ap/token` |

## Request

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<the WAG>
resource=https://mcp.example.com   (required: one the identity's policy lists in allowed_resources)
scope=tools:read                   (optional; can only narrow the WAG's scope claim)
```

The request carries no client authentication. If it sends a `client_secret` or a `client_assertion`, it is refused with `invalid_request`. A `client_id` sent on its own is ignored.

The assertion must have:

- JWS `typ` `oauth-wag+jwt`. Only an assertion with this type takes this path. With any other type, the `jwt-bearer` grant handles it as it did before: an ID-JAG, or an agent's self-signed assertion.
- `iss`: an enabled `workload` row's issuer. The row's claim constraints must hold.
- `sub`: the agent identifier.
- `aud`: one value, either ZeroID's issuer or its token endpoint. That value must also be listed in the row's `audiences`. A row that sets [`accepted_audience`](external-issuers.md#accepted-audience) also accepts that one value.
- `exp`, `iat` and `jti`. `jti` is required on this grant. On the federated `client_credentials` grant a token without one is still accepted.
- An `iat`-to-`exp` lifetime within the row's `max_token_age_seconds`.
- Optionally `scope`, a space-separated string, and `nickname`.

## Token

The token is an ordinary ZeroID access token for the bound identity:

| Claim | Value |
|---|---|
| `sub` | The identity's WIMSE URI |
| `client_id` | `<iss>#<sub>`, because `sub` is unique only within its WIP |
| `grant_type` | `jwt_bearer` |
| `grant_profile` | `urn:ietf:params:oauth:grant-profile:wag` |
| `client_auth` | `federated_assertion`. As on the federated path, agent self-service refuses this token, so it cannot enroll a durable key |
| `scope` / `scopes` | The WAG's `scope` claim, narrowed by a `scope` parameter if one is sent, then narrowed to the identity's ceilings. The draft allows the AS to grant a subset |
| `aud`, `resource` | The `resource` parameter |

- **Lifetime:** the shorter of the identity's policy lifetime (15 minutes at most, as on every federated grant) and the time left on the assertion plus five minutes. The draft says the token should not outlive the assertion by a significant period. Platforms sign deliberately short grants (Claude Managed Agents: 45 seconds) and sign a fresh one to renew, so a strict cap would mint tokens too short for a client to cache; Claude caches a token only when `expires_in` is at least 300 seconds.
- **No refresh token** is issued for this grant.
- **DPoP:** a DPoP proof on the request sender-constrains the token (RFC 9449). The draft leaves proof of possession open.
- **Credential policy:** the identity's policy must list `jwt_bearer` in `allowed_grant_types`, and must list the resources its agents may reach in `allowed_resources`.

## Resource authorization

Trusting a WIP establishes which agent is calling. It does not entitle that agent to every resource, so ZeroID is stricter here than the draft requires, and stricter than on its other grants:

| The identity's policy | The request's `resource` | Result |
|---|---|---|
| Lists no `allowed_resources` | Any | `invalid_target` |
| Lists resources | None | `invalid_target`, before the grant is spent |
| Lists resources | One it does not list | `invalid_target` |
| Lists resources | One it lists | Issued, subject to every other check |

On every other grant an empty `allowed_resources` means no restriction. Here it means no resource, so a WIP that adopts agents on first contact needs a `first_contact_credential_policy_id` whose policy lists them. A refusal for an empty list is logged with the identity, the policy and the issuer.

## Errors

Every refusal of the assertion is `invalid_grant` (RFC 7523 §3.1), never `invalid_client`.

Before the signature verifies, every refusal has the same description, whatever the reason: an unknown issuer, unmet constraints, or a bad signature. That way an unsigned probe cannot learn which issuers an account trusts. The description says that either the AS administrator (who trusts WIPs) or the platform (which signs the assertion) has to act. The reason goes to the log.

| Situation | Error |
|---|---|
| A scope parameter wider than the WAG's `scope` claim | `invalid_scope` |
| A scope that every ceiling excludes | `invalid_scope` |
| No `resource`, a `resource` the policy does not list, or a policy with no `allowed_resources` | `invalid_target` |
| A server-side failure, such as a JWKS that cannot be fetched | `5xx`, with a description that names no issuer |

## Discovery

When the deployment has workload issuer rows (`federation.issuer_store: db`), the AS metadata lists `urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported`, next to ID-JAG. The jwt-bearer grant is already listed in `grant_types_supported`.

## With the AAuth Agent Provider

A WAG is also accepted as the `attestation` at [`POST /ap/token`](aauth/agent-provider.md). The workload gets an AAuth agent token bound to its key, and can use sub-agents and the OAuth bridge. Both endpoints spend from one single-use store, so a WAG redeemed at one is refused at the other.

One difference: **a key enrolled from a WAG is not enrolled for two-key refresh**, even when the policy lists `aauth_refresh`. Refresh would keep the key working for `enrollment_ttl_seconds` on a grant the draft says must not be refreshed. The agent comes back with a fresh WAG when its agent token expires. An enrollment from an untyped platform token (Kubernetes, STS, SPIFFE) is unchanged.

## Setting it up

1. Create a `workload` issuer row for the WIP's issuer. List ZeroID's issuer in `audiences`.
2. Give the agents a credential policy that lists `jwt_bearer` and sets `allowed_scopes`.
3. Choose how agents become known:
   - Bind each `sub` to an identity, or
   - set `first_contact: adopt` on the row with a `first_contact_project_id`, `first_contact_owner_user_id` and, preferably, `first_contact_credential_policy_id`. Then an agent is registered and served on its first WAG. Its name is the WAG's `nickname` (display only) when the WAG has one.
4. Optionally, require DPoP (`token.require_dpop`) if the tokens should be sender-constrained.

## Not covered

- **Issuing WAGs.** ZeroID redeems WAGs; it does not issue them as a WIP for the agents it manages. Its own WIMSE identities and keys would make that a natural next step.
- **A JWK Set entered by hand.** The draft allows keys to be entered directly at registration. ZeroID always reads `jwks_uri` from the issuer's own published metadata, so that an admin cannot choose keys that sign for any `sub` of the issuer.
- **Delegation.** The draft leaves composition with delegation unspecified. A WAG-minted token can be the subject token of [RFC 8693 delegation](../README.md#supported-agent-flows) like any other agent token.
