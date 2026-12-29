package service

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/signing"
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
	require.NoError(t, NewOAuthClientService(nil).ValidatePrivateKeyJWTSet(raw))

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

// Under a post-quantum profile the key itself must be ML-DSA, whatever a header
// says, and a client's other keys do not count.
func TestPostQuantumOnlyKeys(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(mldsaKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	require.Error(t, signing.NewJWKSService(jwtalg.CNSA2).LoadKey(path, "", "", jwa.MLDSA65()),
		"an ML-DSA-65 key cannot sign for CNSA 2.0")
	keys := signing.NewJWKSService(jwtalg.PostQuantum)
	require.NoError(t, keys.LoadKey(path, "", "", jwa.MLDSA65()))
	ecPEM, mldsaPEM := pemOf(t, &newECKey(t).PublicKey), pemOf(t, mldsaKey.PublicKey())
	_, _, err = parseAcceptedKey(keys.Profile(), ecPEM)
	require.ErrorIs(t, err, errKeyNotInProfile)
	_, _, err = parseAcceptedKey(keys.Profile(), mldsaPEM)
	require.NoError(t, err)

	mldsaJWK, err := jwk.Import[jwk.Key](mldsaKey.PublicKey())
	require.NoError(t, err)
	ecSet, err := jwk.Parse(inlineJWKS(t, newECKey(t)))
	require.NoError(t, err)
	usable, err := profileKeys(jwtalg.PostQuantum, ecSet)
	require.NoError(t, err)
	require.Zero(t, usable.Len())
	require.NoError(t, ecSet.AddKey(mldsaJWK))
	mixed, err := json.Marshal(ecSet)
	require.NoError(t, err)
	usable, err = profileKeys(jwtalg.PostQuantum, ecSet)
	require.NoError(t, err)
	require.Equal(t, 1, usable.Len())
	require.Equal(t, 2, ecSet.Len(), "the shared set is not changed")
	usable, err = profileKeys(jwtalg.CNSA2, ecSet)
	require.NoError(t, err)
	require.Zero(t, usable.Len(), "ML-DSA-65 under CNSA 2.0")

	// Registration refuses what could never sign in.
	ids := &IdentityService{}
	require.NoError(t, ids.checkPublicKeyPEM(ecPEM))
	ids.SetCryptoProfile(jwtalg.PostQuantum)
	require.ErrorIs(t, ids.checkPublicKeyPEM(ecPEM), ErrInvalidIdentityField)
	require.NoError(t, ids.checkPublicKeyPEM(mldsaPEM))
	require.NoError(t, ids.checkPublicKeyPEM(""))
	ids.SetCryptoProfile(jwtalg.CNSA2)
	require.ErrorIs(t, ids.checkPublicKeyPEM(mldsaPEM), errKeyNotInProfile, "ML-DSA-65")
	clients := NewOAuthClientService(nil)
	clients.SetCryptoProfile(jwtalg.PostQuantum)
	require.ErrorIs(t, validateClientAuthMethod(clientAuthMethodPrivateKeyJWT, inlineJWKS(t, newECKey(t)), "", clients.keyRules()), ErrInvalidClientMetadata)
	require.NoError(t, validateClientAuthMethod(clientAuthMethodPrivateKeyJWT, mixed, "", clients.keyRules()))
	require.NoError(t, validateClientAuthMethod("client_secret_basic", inlineJWKS(t, newECKey(t)), "", clients.keyRules()), "it signs in with its secret")
	require.ErrorIs(t, clients.ValidatePrivateKeyJWTSet(inlineJWKS(t, newECKey(t))), ErrInvalidClientMetadata)
	require.NoError(t, clients.ValidatePrivateKeyJWTSet(mixed))

	// So does a client metadata document.
	for jwks, ok := range map[string]bool{string(inlineJWKS(t, newECKey(t))): false, string(mixed): true} {
		var url string
		docs, base, _ := newCIMDTestServer(t, CIMDConfig{Enabled: true, Profile: jwtalg.PostQuantum}, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(docJSON(url, `,"token_endpoint_auth_method":"private_key_jwt","jwks":`+jwks)))
		})
		url = base + "/client.json"
		_, err := docs.ResolveClient(t.Context(), url)
		if ok {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, ErrCIMDInvalidDocument)
			require.ErrorContains(t, err, "crypto profile")
		}
	}
}

// The refusal reaches the client as a 4xx on the on-behalf exchange too.
func TestPostQuantumExchangeOnlyRefusal(t *testing.T) {
	err := oauthBadRequestCause("invalid_request", "a post-quantum token cannot be issued for this audience", ErrExchangeOnlyResource)
	require.True(t, issuanceRefusal(err))
}

// An issuer's algorithm list is checked against the alg the signature is
// verified with, not against another member that looks like it.
func TestIssuerAlgListReadsTheVerifiedHeader(t *testing.T) {
	token := func(header string) string { return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.sig" }
	require.NoError(t, checkExternalIDTokenAlg(token(`{"alg":"ES256"}`), []string{"ES256"}))
	for _, header := range []string{`{"alg":"RS256"}`, `{"alg":"RS256","ALG":"ES256"}`, `{"ALG":"ES256","alg":"RS256"}`, `{"alg":"RS256","alg":"ES256"}`} {
		require.Error(t, checkExternalIDTokenAlg(token(header), []string{"ES256"}), header)
	}
}
