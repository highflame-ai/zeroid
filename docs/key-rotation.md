# Rotating the RSA signing key

ZeroID signs every token with one RSA key. `keys.rsa_verify_only_keys` lists other RSA keys it publishes in `/.well-known/jwks.json` and trusts, but never signs with. That lets you replace the signing key while tokens signed by the old one stay valid.

Each entry is `kid=path`, where the path is a PEM or JWK file (the public key is enough). Set it in YAML as a list, or as a comma-separated `ZEROID_RSA_VERIFY_ONLY_KEYS`. ZeroID refuses to start if an entry repeats a published key ID or key.

The example replaces key `v1` with `v2`. **The new key needs a new key ID.** The old key must keep the ID it signed with, or its tokens stop verifying.

### 1. Publish the new key

```bash
openssl genrsa -out rsa_v2.pem 3072
openssl rsa -in rsa_v2.pem -pubout -out rsa_v2.pub.pem
```

```yaml
keys:
  rsa_private_key_path: ./keys/rsa_v1.pem
  rsa_public_key_path: ./keys/rsa_v1.pub.pem
  rsa_key_id: v1
  rsa_verify_only_keys: ["v2=./keys/rsa_v2.pub.pem"]
```

Deploy to every replica, then wait until your verifiers have refreshed their copy of the JWKS. `pkg/authjwt` does so every 5 minutes by default. Skipping this step makes replicas and verifiers that don't know `v2` yet refuse new tokens during the next one.

### 2. Sign with the new key

```yaml
keys:
  rsa_private_key_path: ./keys/rsa_v2.pem
  rsa_public_key_path: ./keys/rsa_v2.pub.pem
  rsa_key_id: v2
  rsa_verify_only_keys: ["v1=./keys/rsa_v1.pub.pem"]
```

New tokens are signed by `v2`. Tokens signed by `v1` keep working. To go back, restore the step 1 configuration: `v2` tokens stay valid there too.

### 3. Remove the old key

Once the last token `v1` signed has expired, remove it from `rsa_verify_only_keys`. Go by the longest token lifetime you issue, which `token.max_ttl` caps, not the usual one.

## If the key has leaked

Don't list the leaked key as verify-only: anyone holding it can sign tokens you would accept. Switch to a new key straight away. Every token signed by the old key is refused, and clients have to get new ones. Verifiers keep trusting the leaked key until they refresh their copy of the JWKS.

## Verifiers

Verifiers that read the JWKS and choose the key by `kid` need no changes. One configured with a fixed public key refuses the new key's tokens from step 2 on, so move it to the JWKS first.

The AAuth roles have their own keys and rotate separately: see [Agent Provider](aauth/agent-provider.md#key-rotation).
