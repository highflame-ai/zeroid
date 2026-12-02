# AAuth Person Server — Reference

ZeroID can act as an [AAuth](https://aauth.dev) **Person Server**. The Person Server acts for people toward agents: it binds each agent to one person, records that person's consent, and issues person and auth tokens.

The Person Server is being built in stages. Today it:

- publishes its metadata and signing keys;
- authenticates agent requests to its two token endpoints;
- issues no tokens yet. A request that authenticates is answered `501`.

It runs beside ZeroID's [Agent Provider](agent-provider.md) and trusts only that Agent Provider's agents.

The baseline is `draft-hardt-oauth-aauth-protocol-11`. Interop is tested against [aauth-go](https://github.com/aauth-dev/aauth-go), the reference implementation.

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
```

| Setting | Env | Meaning |
|---|---|---|
| `enabled` | `ZEROID_AAUTH_PERSON_SERVER_ENABLED` | Turns the Person Server on. |
| `issuer` | `ZEROID_AAUTH_PERSON_SERVER_ISSUER` | Its issuer: an AAuth server identifier (https, host only, lower case). Empty means the Agent Provider's issuer, so both roles share one host. |
| `signing_key_path` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_PATH` | A PKCS#8 PEM Ed25519 private key. Required. |
| `signing_key_id` | `ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_ID` | The key's `kid`. Empty means its RFC 7638 thumbprint. |
| `retired_signing_key_paths`, `retired_signing_key_ids` | `ZEROID_AAUTH_PERSON_SERVER_RETIRED_SIGNING_KEY_PATHS`, `..._IDS` | Earlier keys, still published but never used to sign. They work as the [Agent Provider's do](agent-provider.md#key-rotation). |

Startup fails in three cases:

- the Person Server is on without a key;
- its issuer isn't an AAuth server identifier;
- any of its keys, current or retired, is a key the Agent Provider publishes (compared by thumbprint, so a copy of the key at another path is caught too).

### One host, two roles

The two roles share one issuer by default. They are told apart by their metadata documents: `/.well-known/aauth-agent.json` for the Agent Provider and `/.well-known/aauth-person.json` for the Person Server. Each role has its own key and its own `jwks_uri`, so a key published for one role is never accepted for the other. Set `issuer` to give the Person Server a host of its own. Agents must then sign their requests for that host, and route it to ZeroID.

---

## Endpoints

The paths are aauth-go's defaults. Agents find them through the metadata.

| Method | Path | |
|---|---|---|
| GET | `/.well-known/aauth-person.json` | Metadata: `issuer`, `jwks_uri`, `person_token_endpoint`, `auth_token_endpoint`, `accept_signature_algs`. |
| GET | `/ps/jwks.json` | The Person Server's signing keys: the current key, then retired ones, each with `alg`. |
| POST | `/ps/person` | Person token endpoint. Authenticates the agent, then answers `501`. |
| POST | `/ps/token` | Auth token endpoint. Authenticates the agent, then answers `501`. |

### How an agent request is authenticated

A request to `/ps/person` or `/ps/token` passes these checks in order. The first one that fails answers the request:

| Check | Refused with |
|---|---|
| The request is signed under the AAuth profile of RFC 9421 for this Person Server's host. The signature covers the body (`content-digest`, `content-type`), and `created` is within 60 seconds. | `401`, `Signature-Error: invalid_signature`. `clock_skew` when `created` is ahead of the server's clock. |
| The Signature-Key scheme is `jwt`. Agents may not use `hwk` or `jwks_uri` here. | `401` `unsupported_scheme`, with `Accept-Signature-Scheme: jwt` |
| The `jwt` is an agent token from the co-hosted Agent Provider, signed with a key it publishes, and bound to the key that signed the request. | `401` `invalid_jwt`, or `expired_jwt` |
| The agent token's credential is neither revoked nor unknown. | `401` `revoked_jwt` |
| The agent isn't a sub-agent: a sub-agent's parent requests for it. | `400` `invalid_request` |

A request that passes every check is answered `501` with `{"error": "server_error"}`. Errors use the AAuth problem format, `application/problem+json` with `error` and `detail`. Signature failures carry the code in `Signature-Error`.

---

## Limits and what is not supported

- **No tokens yet.** Person and auth token issuance, consent, pending requests and revocation are still to come.
- **One trusted Agent Provider.** Only agents from the Agent Provider in the same ZeroID are trusted. A deployment with the Person Server on and the Agent Provider off authenticates no agent.
- **No display metadata or `revocation_endpoint`** in `/.well-known/aauth-person.json` yet.
