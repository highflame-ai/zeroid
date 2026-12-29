# Post-quantum readiness

Someone who can break the RSA or elliptic-curve signatures in use today could forge an agent's identity or a ZeroID token. A large quantum computer could do that, and NSA and NIST advise moving to post-quantum algorithms without waiting for one. ZeroID can use **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), NIST's post-quantum signature standard, for each signature between an agent, ZeroID and your services on the OAuth endpoints.

It is off by default for the tokens ZeroID signs. Nothing changes for existing agents, clients or verifiers until you turn it on.

## What is covered

| Signature | Post-quantum option | How it is turned on |
|---|---|---|
| Agent assertions, actor tokens and key proofs | ML-DSA-44, 65 or 87 | Register an ML-DSA public key for the agent |
| `private_key_jwt` client sign-in | ML-DSA-44, 65 or 87 | Put an ML-DSA key in the client's `jwks` or `jwks_uri` |
| DPoP proofs | ML-DSA-44, 65 or 87 | Sign the proof with an ML-DSA key |
| Access tokens, delegated ones included | ML-DSA-44, 65 or 87, by the key you configure | Configure a key, then ask per request, or use a post-quantum profile for every token |
| WIMSE proof tokens (`/proof/generate`) | ML-DSA-44, 65 or 87, by the key you configure | Use a post-quantum profile. Otherwise they stay classical: a request cannot ask for ML-DSA |

API keys, client secrets, refresh tokens, registration access tokens and authorization codes do not use RSA or elliptic curves. They rely on random values, SHA-256 and HMAC-SHA-256, which the move to post-quantum public-key cryptography does not replace. ML-DSA only signs, so it does not replace hashing.

## Crypto profiles

`keys.crypto_profile` (`ZEROID_CRYPTO_PROFILE`) selects the signature algorithms for a whole deployment:

| Profile | Tokens ZeroID signs | Accepted from agents, clients and DPoP proofs |
|---|---|---|
| `classical` (default) | RSA or P-256, and ML-DSA when a request asks for it | Every supported algorithm, ML-DSA included |
| `post-quantum` | ML-DSA only | ML-DSA-65, ML-DSA-87 |
| `post-quantum-compact` | ML-DSA only | ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| `cnsa-2.0` | ML-DSA-87 only | ML-DSA-87 |

The last three refuse everything else, and ZeroID does not start if the configured key does not fit the profile. The [metadata](../README.md#api-reference) lists what the server accepts.

## What is not covered

- **Tokens from other issuers.** Tokens of the identity providers and platforms you register are verified with RSA or elliptic-curve algorithms, because that is what ZeroID accepts from them today. A profile does not change this. An agent that signs in through one still depends on that issuer's signature. OIDC attestation tokens are checked by the issuer's published key, which may also be Ed25519 or ML-DSA; a profile does not restrict them either.
- **AAuth.** It has no post-quantum algorithm. It cannot be enabled together with a post-quantum profile.
- **Exchange-only resources.** Tokens for `service_tokens.exchange_only_resources` go to third parties, such as a cloud provider, that do not verify ML-DSA. They stay classical, and the setting cannot be used with a post-quantum profile.
- **Signing credentials.** The workload keys ZeroID attests are Ed25519.
- **JWT-SVID.** SPIFFE does not define ML-DSA, so an ML-DSA token is not a JWT-SVID and the SPIFFE bundle leaves the key out.
- **TLS.** ZeroID serves plain HTTP behind your proxy, so protection against traffic recorded today and decrypted later is your proxy's job. Use TLS 1.3 with the `X25519MLKEM768` key exchange. ZeroID's own outbound HTTPS connections use Go's TLS defaults, which offer it; the other side must support it too. The PostgreSQL connection is not encrypted unless you set `database.ssl_mode` (`DB_SSL_MODE`), which is `disable` by default.
- **The rest of CNSA 2.0.** The `cnsa-2.0` profile covers signatures. CNSA 2.0 also sets rules for key exchange (ML-KEM-1024), which your proxy decides, and for hashing (SHA-384 or stronger). ZeroID uses SHA-256 where DPoP, PKCE and key thumbprints are defined with it, and to store random secrets. Do not describe a deployment as CNSA 2.0 compliant because of the profile alone.

## Turn it on

Each step works on its own. Follow this order when agents and services are already running.

1. **Update every service that verifies ZeroID tokens** to a version that accepts ML-DSA, such as the current [`pkg/authjwt`](../pkg/authjwt), and point it at `/.well-known/jwks-pq.json`. Every ZeroID server with ML-DSA support publishes that document, with or without an ML-DSA key. It lists every key, so today's tokens still verify. `/.well-known/jwks.json` leaves the ML-DSA key out while the classical keys are in use.
2. **Raise header limits** on your proxies. See [Sizes](#sizes).
3. **Create the key** with OpenSSL 3.5 or later, and set `keys.mldsa_private_key_path` (`ZEROID_MLDSA_PRIVATE_KEY_PATH`) on every replica:

   ```bash
   openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out mldsa_private.pem
   ```

   The file can also be a private JWK (`kty` `AKP`). Its `kid`, when it has one, is the key ID in tokens, and must differ from the other keys' IDs.

   For another size, change the name here and in the next step. The `cnsa-2.0` profile needs `ML-DSA-87`. An `ML-DSA-44` key needs `post-quantum-compact`, or the default profile.

4. **Ask for a post-quantum token** by adding `access_token_signed_response_alg=ML-DSA-65` to a token request, on any grant. Ask each time, token refreshes included. A server without the key refuses the request. It never signs with something else instead.
5. **Move agents** to ML-DSA keys by [rotating their key](identity-lifecycle.md). An agent keeps its identity when its key changes.
6. **Require it.** Once every agent, client and verifier is ready, set `keys.crypto_profile` to `post-quantum`, `post-quantum-compact` or `cnsa-2.0`. ZeroID then signs every token with ML-DSA. It refuses classical signatures from agents and clients, on DPoP proofs, and on tokens it issued earlier. It also refuses to register a key that could never sign in under the profile: an agent key, or the inline key set of a `private_key_jwt` client. A client that signs in with a secret can keep any key set it has.

   Revoke what must not outlive the switch before you make it. Afterwards ZeroID no longer reads the older tokens, so `/oauth2/token/revoke` answers 200 for one, as it does for any unknown token, and revokes nothing. An ML-DSA token that was exchanged for an older one also stays valid until it expires. The admin route `POST /credentials/{id}/revoke` still works, and covers the tokens derived from it.

Versions of ZeroID without ML-DSA support refuse agents that have moved to ML-DSA keys, so plan for that before you roll back. To be able to go back past the release that stores registration access tokens as SHA-256, set `client_auth.bcrypt_client_secrets` before you upgrade.

## Sizes

ML-DSA keys and signatures are much larger than the ones they replace. Approximate sizes:

| | Classical | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Access token | 1.5 KB (RS256) | 4.4 KB | 5.6 KB | 7.5 KB |
| DPoP proof | 0.5 KB (ES256) | 6 KB | 8 KB | 11 KB |

Token size depends on its claims. Many proxies limit a header line to 8 KB by default. In nginx, `large_client_header_buffers 4 16k;` is enough for every size. The default usually fits an ML-DSA-65 access token without DPoP, and both headers with ML-DSA-44.

## Which size to use

- **ML-DSA-65** (NIST security category 3) is the one to start with.
- **ML-DSA-87** (category 5) is for deployments that follow CNSA 2.0.
- **ML-DSA-44** (category 2) is the smallest. Use it where a proxy or gateway cannot take larger headers, DPoP proofs above all. The `post-quantum` profile leaves it out, so that choosing it is a decision.

The registered key decides the algorithm. A token's header cannot select a weaker check than its key allows.

## FIPS 140-3

Build with the validated version of Go's cryptographic module:

```bash
docker build --build-arg GOFIPS140=v1.26.0 .
```

The Go Cryptographic Module v1.26.0 has an active FIPS 140-3 Level 1 validation that includes ML-DSA: [CMVP certificate 5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581). Build with Go 1.27.5 or later, as the repository's toolchain setting does. A binary built this way refuses to start with FIPS mode turned off.

The certificate is for the module, not for ZeroID, and it applies on the operating environments in the module's security policy. Your proxy and database need validated modules of their own. FIPS mode does not block algorithms that are not approved, and bcrypt is one. ZeroID stores nothing new with it, unless `client_auth.bcrypt_client_secrets` is set, and uses it only to check values stored by earlier versions: client secrets until they are next used or rotated, and dynamic registration access tokens.

## Cryptographic inventory (CBOM)

[`cbom.cdx.json`](cbom.cdx.json) lists every algorithm and signing key ZeroID uses, where in the code, and whether it is quantum-vulnerable. It is a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) document that inventory tools can import. A test fails when the server accepts a signature algorithm, or a source file uses a hash, that the file does not list.

To list what is still vulnerable:

```bash
jq -r '.components[] | select(any(.properties[]?; .value == "quantum-vulnerable")) | .name' docs/cbom.cdx.json
```
