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

	"github.com/highflame-ai/zeroid/internal/service"
)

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

func p256(t *testing.T, kid string) map[string]any {
	t.Helper()
	return ecJWK(t, elliptic.P256(), kid)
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

func TestCheckClientKeySet(t *testing.T) {
	t.Run("one and two public keys are accepted", func(t *testing.T) {
		kids, err := checkClientKeySet(service.NewOAuthClientService(nil), setOf(t, p256(t, "a")))
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, kids)

		kids, err = checkClientKeySet(service.NewOAuthClientService(nil), setOf(t, p256(t, "a"), p256(t, "b")))
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"a", "b"}, kids)
	})

	refused := map[string]json.RawMessage{
		"not json":       json.RawMessage(`nope`),
		"empty set":      setOf(t),
		"too many keys":  setOf(t, p256(t, "1"), p256(t, "2"), p256(t, "3"), p256(t, "4"), p256(t, "5")),
		"no kid":         setOf(t, func() map[string]any { k := p256(t, "x"); delete(k, "kid"); return k }()),
		"repeated kid":   setOf(t, p256(t, "a"), p256(t, "a")),
		"private member": setOf(t, with(p256(t, "x"), "d", "AAAA")),
		// N7: in any letter case.
		"private member, upper case": setOf(t, with(p256(t, "x"), "D", "AAAA")),
		"symmetric member, mixed":    setOf(t, with(p256(t, "x"), "Qi", "AAAA")),
		"symmetric key":              setOf(t, map[string]any{"kty": "oct", "kid": "s", "k": "c2VjcmV0"}),
		"enc use":                    setOf(t, with(p256(t, "x"), "use", "enc")),
	}

	for name, raw := range refused {
		t.Run(name+" is refused", func(t *testing.T) {
			_, err := checkClientKeySet(service.NewOAuthClientService(nil), raw)
			assert.True(t, errors.Is(err, ErrClientKeysInvalid), "got %v", err)
		})
	}
}

// I2 (light slice 3b review): only the keys a client assertion is verified
// with (the shared client key checks), and an alg that matches the key.
func TestCheckClientKeySet_KeyAllowlist(t *testing.T) {
	accepted := map[string]json.RawMessage{
		"EC P-256":              setOf(t, ecJWK(t, elliptic.P256(), "a")),
		"EC P-384":              setOf(t, ecJWK(t, elliptic.P384(), "a")),
		"RSA 2048":              setOf(t, rsaJWK(t, 2048, "a")),
		"EC P-256 alg ES256":    setOf(t, with(ecJWK(t, elliptic.P256(), "a"), "alg", "ES256")),
		"EC P-384 alg ES384":    setOf(t, with(ecJWK(t, elliptic.P384(), "a"), "alg", "ES384")),
		"EC P-521":              setOf(t, ecJWK(t, elliptic.P521(), "a")),
		"RSA alg PS256":         setOf(t, with(rsaJWK(t, 2048, "a"), "alg", "PS256")),
		"RSA alg RS256 use sig": setOf(t, with(with(rsaJWK(t, 2048, "a"), "alg", "RS256"), "use", "sig")),
	}
	for name, raw := range accepted {
		t.Run(name+" is accepted", func(t *testing.T) {
			_, err := checkClientKeySet(service.NewOAuthClientService(nil), raw)
			require.NoError(t, err)
		})
	}

	refused := map[string]json.RawMessage{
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
			_, err := checkClientKeySet(service.NewOAuthClientService(nil), raw)
			assert.True(t, errors.Is(err, ErrClientKeysInvalid), "got %v", err)
		})
	}
}
