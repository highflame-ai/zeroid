package zeroid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
		"symmetric key":  setOf(t, map[string]any{"kty": "oct", "kid": "s", "k": "c2VjcmV0"}),
		"enc use":        setOf(t, func() map[string]any { k := pubJWK(t, "x"); k["use"] = "enc"; return k }()),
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
