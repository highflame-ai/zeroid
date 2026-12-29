package service

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
)

func octJWK(secret, members string) string {
	return `{"kty":"oct","k":"` + base64.RawURLEncoding.EncodeToString([]byte(secret)) + `"` + members + `}`
}

func TestAuthCodeKeys(t *testing.T) {
	const issuer = "https://auth.example.com"
	oldSecret, newSecret := strings.Repeat("o", 32), strings.Repeat("n", 32)
	oldKey, newKey := octJWK(oldSecret, ""), octJWK(newSecret, `,"kid":"new","alg":"HS256"`)
	set := func(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }
	mint := func(secret string) string {
		code, err := mintAuthCodeJWT(&AuthCodeClaims{
			ClientID: "c", CodeChallenge: "cc", RedirectURI: "https://app.example.com/cb", AccountID: "a",
		}, secret, issuer, time.Now())
		require.NoError(t, err)
		return code
	}
	accepts := func(secret, code string) bool {
		_, err := decodeAuthCodeJWT(code, secret, issuer)
		return err == nil
	}

	// A plain secret works as it did: a code this release signs verifies in one
	// that passes the raw bytes, with no kid, and the other way round.
	plain := mint(oldSecret)
	_, err := jwt.Parse([]byte(plain), jwt.WithKey(jwa.HS256(), []byte(oldSecret)))
	require.NoError(t, err)
	msg, err := jws.Parse([]byte(plain))
	require.NoError(t, err)
	require.False(t, msg.Signatures()[0].ProtectedHeaders().Has(jws.KeyIDKey))
	hdrs := jws.NewHeaders()
	require.NoError(t, hdrs.Set(jws.KeyIDKey, "from-elsewhere"))
	tok, err := jwt.NewBuilder().Issuer(issuer).Subject(AuthCodeSubject).Expiration(time.Now().Add(time.Minute)).Build()
	require.NoError(t, err)
	foreign, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), []byte(oldSecret), jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)
	require.True(t, accepts(oldSecret, string(foreign)), "a kid is ignored, as before")

	// Each rotation step accepts the codes of the step before and after it.
	steps := []string{oldSecret, set(oldKey, newKey), set(newKey, oldKey), newKey}
	for i, secret := range steps {
		require.True(t, accepts(secret, mint(secret)))
		if i > 0 {
			require.True(t, accepts(secret, mint(steps[i-1])), "step %d, earlier code", i)
			require.True(t, accepts(steps[i-1], mint(secret)), "step %d, later code", i)
		}
	}
	require.False(t, accepts(newKey, plain), "a removed key verifies nothing")
	msg, err = jws.Parse([]byte(mint(set(newKey, oldKey))))
	require.NoError(t, err)
	kid, _ := msg.Signatures()[0].ProtectedHeaders().KeyID()
	require.Equal(t, "new", kid, "the first key signs")

	// A plain secret that only looks like JSON is still a plain secret.
	odd := "{not json, just an unlucky secret}"
	require.True(t, accepts(odd, mint(odd)))

	for name, bad := range map[string]string{
		"short key":       octJWK("short-secret", ""),
		"another alg":     octJWK(newSecret, `,"alg":"HS512"`),
		"asymmetric key":  `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
		"empty set":       `{"keys":[]}`,
		"one bad of two":  set(newKey, `{"kty":"oct"}`),
		"trailing comma":  `{"keys":[` + newKey + `,]}`,
		"JSON, not a JWK": `{"secret":"` + newSecret + `"}`,
	} {
		_, err := AuthCodeKeys(bad)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), base64.RawURLEncoding.EncodeToString([]byte(newSecret)), name)
		require.NotContains(t, err.Error(), newSecret, name)
	}
}
