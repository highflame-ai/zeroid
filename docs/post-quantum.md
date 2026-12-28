# Post-quantum readiness

A large quantum computer could break RSA and elliptic-curve signatures. Someone who had one could forge an agent's identity or a ZeroID token. ZeroID can use **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), NIST's post-quantum signature standard, for each signature between an agent, ZeroID and your services on the OAuth endpoints.

It is off by default for the tokens ZeroID signs. Nothing changes for existing agents, clients or verifiers until you turn it on.

## What is covered

| Signature | Post-quantum option | How it is turned on |
|---|---|---|
| Agent assertions, actor tokens and key proofs | ML-DSA-65, ML-DSA-87 | Register an ML-DSA public key for the agent |
| `private_key_jwt` client sign-in | ML-DSA-65, ML-DSA-87 | Put an ML-DSA key in the client's `jwks` or `jwks_uri` |
| DPoP proofs | ML-DSA-65, ML-DSA-87 | Sign the proof with an ML-DSA key |
| Access tokens, delegated ones included | ML-DSA-65 | Configure a key, then ask per request, or for every token with post-quantum-only mode |

API keys, client secrets, refresh tokens and authorization codes are not at the same risk. They rely on random values, SHA-256, bcrypt and HMAC-SHA-256, which no known quantum attack breaks in practice.

## What is not covered

- **Tokens from other issuers.** Tokens of the identity providers and platforms you register are verified with RSA or elliptic-curve algorithms, because that is what ZeroID accepts from them today. Post-quantum-only mode does not change this. An agent that signs in through one still depends on that issuer's signature.
- **AAuth.** It has no post-quantum algorithm. AAuth and post-quantum-only mode cannot be enabled together.
- **Exchange-only resources.** Tokens for `service_tokens.exchange_only_resources` go to third parties, such as a cloud provider, that do not verify ML-DSA. They stay classical, and the setting cannot be used with post-quantum-only mode.
- **Signing credentials.** The workload keys ZeroID attests are Ed25519.
- **JWT-SVID.** SPIFFE does not define ML-DSA, so an ML-DSA token is not a JWT-SVID and the SPIFFE bundle leaves the key out.
- **TLS.** ZeroID serves plain HTTP behind your proxy, so protection against traffic recorded today and decrypted later is your proxy's job. Use TLS 1.3 with the `X25519MLKEM768` key exchange. ZeroID's own outbound connections use Go's TLS defaults, which offer it; the other side must support it too.
- **CNSA 2.0.** It requires ML-DSA-87. Agents, clients and DPoP proofs can use it, but ZeroID signs tokens with ML-DSA-65 only, so a deployment does not meet CNSA 2.0.

## Turn it on

Each step works on its own. Follow this order when agents and services are already running.

1. **Update every service that verifies ZeroID tokens** to a version that accepts ML-DSA-65, such as the current [`pkg/authjwt`](../pkg/authjwt), and point it at `/.well-known/jwks-pq.json`. That document lists every key, so today's tokens still verify. `/.well-known/jwks.json` leaves the ML-DSA key out while the classical keys are in use.
2. **Raise header limits** on your proxies. See [Sizes](#sizes).
3. **Create the key** with OpenSSL 3.5 or later, and set `keys.mldsa_private_key_path` (`ZEROID_MLDSA_PRIVATE_KEY_PATH`) on every replica:

   ```bash
   openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out mldsa_private.pem
   ```

4. **Ask for a post-quantum token** by adding `access_token_signed_response_alg=ML-DSA-65` to a token request, on any grant. Ask each time, token refreshes included. A server without the key refuses the request. It never signs with something else instead.
5. **Move agents** to ML-DSA keys by [rotating their key](identity-lifecycle.md). An agent keeps its identity when its key changes.
6. **Require it.** Once every agent, client and verifier is ready, set `keys.require_post_quantum: true` (`ZEROID_REQUIRE_POST_QUANTUM`). ZeroID then signs every token with ML-DSA. It refuses classical signatures from agents and clients, on DPoP proofs, and on tokens it issued earlier. It also refuses to register an agent key, or an inline client key set, that has no ML-DSA key.

Versions of ZeroID without ML-DSA support refuse agents that have moved to ML-DSA keys, so plan for that before you roll back.

## Sizes

ML-DSA keys and signatures are much larger than the ones they replace. Approximate sizes:

| | Classical | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Access token | 1.5 KB (RS256) | 5.6 KB | Not issued |
| DPoP proof | 0.5 KB (ES256) | 8 KB | 11 KB |

Token size depends on its claims. Many proxies limit a header line to 8 KB by default. In nginx, `large_client_header_buffers 4 16k;` is enough for both. Without DPoP, an ML-DSA-65 access token usually fits the default.

## Why ML-DSA-65 and ML-DSA-87

They are NIST security categories 3 and 5. ML-DSA-44 (category 2) is refused everywhere. It would make tokens about 1.2 KB smaller, which is not worth a lower floor that is hard to raise later.

The registered key decides the algorithm. A token's header cannot select a weaker check than its key allows.

## FIPS 140-3

Build with the validated version of Go's cryptographic module:

```bash
docker build --build-arg GOFIPS140=v1.26.0 .
```

The Go Cryptographic Module v1.26.0 has an active FIPS 140-3 Level 1 validation that includes ML-DSA: [CMVP certificate 5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581). Build with Go 1.27.5 or later, as the repository's toolchain setting does. A binary built this way refuses to start with FIPS mode turned off.

The certificate is for the module, not for ZeroID, and it applies on the operating environments in the module's security policy. bcrypt is not an approved algorithm. ZeroID uses it for dynamic registration access tokens, and for client secrets stored by earlier versions until they are next used or rotated.

## Cryptographic inventory (CBOM)

[`cbom.cdx.json`](cbom.cdx.json) lists every algorithm and signing key ZeroID uses, where in the code, and whether a quantum computer threatens it. It is a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) document that inventory tools can import. A test fails when the server accepts a signature algorithm that the file does not list.

To list what is still vulnerable:

```bash
jq -r '.components[] | select(any(.properties[]?; .value == "quantum-vulnerable")) | .name' docs/cbom.cdx.json
```
