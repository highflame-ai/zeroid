package service

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/authjwt"
)

// A private_key_jwt client may register an ML-DSA key of its own. The key
// fixes the algorithm: a signature by another kind of key, or a header that
// names another algorithm, is refused.
func TestClientAssertion_MLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	other87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	pub, err := jwk.Import[jwk.Key](key.PublicKey())
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.MLDSA65()))
	raw, err := json.Marshal(map[string]any{"keys": []any{pub}})
	require.NoError(t, err)
	require.NoError(t, ValidatePrivateKeyJWTSet(raw))

	client := &domain.OAuthClient{ClientID: "pq-client", TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT, JWKS: raw}
	sign := func(alg jwa.SignatureAlgorithm, k crypto.Signer) string {
		tok, err := jwt.ParseInsecure([]byte(mintAssertion(t, newECKey(t), "pq-client", assertionOpts{})))
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(alg, k))
		require.NoError(t, err)
		return string(signed)
	}
	verify := func(assertion string) error {
		return clientAssertionSvc(newFakeReplay()).verifyClientAssertion(
			context.Background(), client, "pq-client", assertion, clientAssertionTypeJWTBearer)
	}

	good := sign(jwa.MLDSA65(), key)
	require.NoError(t, verify(good))

	// The same set published at a jwks_uri.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(origin.Close)
	byURI := clientAssertionSvc(newFakeReplay())
	byURI.clientJWKS = NewClientJWKSCache(8, authjwt.WithHTTPClient(origin.Client()))
	require.NoError(t, byURI.verifyClientAssertion(context.Background(),
		&domain.OAuthClient{ClientID: "pq-client", TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT, JWKSURI: origin.URL},
		"pq-client", good, clientAssertionTypeJWTBearer))

	require.Error(t, verify(sign(jwa.MLDSA87(), other87)), "another parameter set")
	require.Error(t, verify(sign(jwa.ES256(), newECKey(t))), "an EC key")
	_, rest, _ := strings.Cut(good, ".")
	for _, alg := range []string{"none", "HS256", "ES256", "ML-DSA-44", "ML-DSA-87"} {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `"}`))
		require.Error(t, verify(header+"."+rest), "header claims %s", alg)
	}
}
