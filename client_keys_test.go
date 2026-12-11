package zeroid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pubJWK(t *testing.T, kid string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := jwk.Import[jwk.Key](&k.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
	raw, err := json.Marshal(pub)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

// keyJWK is the public JWK of an ECDSA or RSA public key, kid set.
func keyJWK(t *testing.T, pubKey any, kid string) map[string]any {
	t.Helper()
	pub, err := jwk.Import[jwk.Key](pubKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
	raw, err := json.Marshal(pub)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func ecJWK(t *testing.T, curve elliptic.Curve, kid string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return keyJWK(t, &k.PublicKey, kid)
}

func rsaJWK(t *testing.T, bits int, kid string) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits) //nolint:gosec // undersized keys are generated to be refused
	require.NoError(t, err)
	// Built by hand: jwk.Import itself refuses an undersized modulus, and the
	// point is what a client can send, not what the library would build.
	return map[string]any{
		"kty": "RSA", "kid": kid, "e": "AQAB",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
	}
}

func with(k map[string]any, member string, v any) map[string]any {
	k[member] = v
	return k
}

func setOf(t *testing.T, keys ...map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return raw
}

func TestValidatePublicClientJWKS(t *testing.T) {
	t.Run("one and two public keys are accepted", func(t *testing.T) {
		_, kids, err := validatePublicClientJWKS(setOf(t, pubJWK(t, "a")))
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, kids)

		_, kids, err = validatePublicClientJWKS(setOf(t, pubJWK(t, "a"), pubJWK(t, "b")))
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"a", "b"}, kids)
	})

	refused := map[string]json.RawMessage{
		"not json":       json.RawMessage(`nope`),
		"empty set":      setOf(t),
		"too many keys":  setOf(t, pubJWK(t, "1"), pubJWK(t, "2"), pubJWK(t, "3"), pubJWK(t, "4"), pubJWK(t, "5")),
		"no kid":         setOf(t, func() map[string]any { k := pubJWK(t, "x"); delete(k, "kid"); return k }()),
		"repeated kid":   setOf(t, pubJWK(t, "a"), pubJWK(t, "a")),
		"private member": setOf(t, func() map[string]any { k := pubJWK(t, "x"); k["d"] = "AAAA"; return k }()),
		// N7: in any letter case.
		"private member, upper case": setOf(t, func() map[string]any { k := pubJWK(t, "x"); k["D"] = "AAAA"; return k }()),
		"symmetric member, mixed":    setOf(t, func() map[string]any { k := pubJWK(t, "x"); k["Qi"] = "AAAA"; return k }()),
		"symmetric key":              setOf(t, map[string]any{"kty": "oct", "kid": "s", "k": "c2VjcmV0"}),
		"enc use":                    setOf(t, func() map[string]any { k := pubJWK(t, "x"); k["use"] = "enc"; return k }()),
	}

	for name, raw := range refused {
		t.Run(name+" is refused", func(t *testing.T) {
			_, _, err := validatePublicClientJWKS(raw)
			assert.True(t, errors.Is(err, ErrClientKeysInvalid), "got %v", err)
		})
	}
}

// I2 (light slice 3b review): only the keys a client assertion is verified
// with, by explicit allowlist, and an alg that matches the key.
func TestValidatePublicClientJWKS_KeyAllowlist(t *testing.T) {
	accepted := map[string]json.RawMessage{
		"EC P-256":              setOf(t, ecJWK(t, elliptic.P256(), "a")),
		"EC P-384":              setOf(t, ecJWK(t, elliptic.P384(), "a")),
		"RSA 2048":              setOf(t, rsaJWK(t, 2048, "a")),
		"EC P-256 alg ES256":    setOf(t, with(ecJWK(t, elliptic.P256(), "a"), "alg", "ES256")),
		"EC P-384 alg ES384":    setOf(t, with(ecJWK(t, elliptic.P384(), "a"), "alg", "ES384")),
		"RSA alg PS256":         setOf(t, with(rsaJWK(t, 2048, "a"), "alg", "PS256")),
		"RSA alg RS256 use sig": setOf(t, with(with(rsaJWK(t, 2048, "a"), "alg", "RS256"), "use", "sig")),
	}
	for name, raw := range accepted {
		t.Run(name+" is accepted", func(t *testing.T) {
			_, _, err := validatePublicClientJWKS(raw)
			require.NoError(t, err)
		})
	}

	refused := map[string]json.RawMessage{
		"EC P-521":               setOf(t, ecJWK(t, elliptic.P521(), "a")),
		"EC P-224":               setOf(t, with(ecJWK(t, elliptic.P256(), "a"), "crv", "P-224")),
		"RSA 1024":               setOf(t, rsaJWK(t, 1024, "a")),
		"OKP":                    setOf(t, map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "a", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}),
		"P-256 with alg ES384":   setOf(t, with(ecJWK(t, elliptic.P256(), "a"), "alg", "ES384")),
		"P-256 with alg HS256":   setOf(t, with(ecJWK(t, elliptic.P256(), "a"), "alg", "HS256")),
		"RSA with alg ES256":     setOf(t, with(rsaJWK(t, 2048, "a"), "alg", "ES256")),
		"RSA with alg none":      setOf(t, with(rsaJWK(t, 2048, "a"), "alg", "none")),
		"one good, one RSA 1024": setOf(t, ecJWK(t, elliptic.P256(), "a"), rsaJWK(t, 1024, "b")),
	}
	for name, raw := range refused {
		t.Run(name+" is refused", func(t *testing.T) {
			_, _, err := validatePublicClientJWKS(raw)
			assert.True(t, errors.Is(err, ErrClientKeysInvalid), "got %v", err)
		})
	}
}

func TestWIMSEProject(t *testing.T) {
	p, err := wimseProject("spiffe://zeroid.dev/acct-1/proj-1/service/edge-1", "acct-1")
	require.NoError(t, err)
	assert.Equal(t, "proj-1", p)

	for _, bad := range []string{
		"spiffe://zeroid.dev/acct-2/proj-1/service/edge-1", // another account
		"spiffe://zeroid.dev/acct-1/proj-1/service",        // too short
		"https://zeroid.dev/acct-1/proj-1/service/edge-1",  // not SPIFFE
		"",
	} {
		_, err := wimseProject(bad, "acct-1")
		assert.True(t, errors.Is(err, ErrClientKeysNotFound), "%q: got %v", bad, err)
	}
}
