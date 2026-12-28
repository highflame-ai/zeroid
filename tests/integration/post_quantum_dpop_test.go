package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"
)

// dpopProofBy is a proof for POST path signed by key; accessToken, when set, is
// the token it goes with (ath).
func dpopProofBy(t *testing.T, key crypto.Signer, alg jwa.SignatureAlgorithm, path, accessToken string) string {
	t.Helper()
	pub, err := jwk.Import[jwk.Key](key.Public())
	require.NoError(t, err)
	claims := map[string]any{"htm": "POST", "htu": testServer.URL + path, "iat": time.Now().Unix(), "jti": uid("pq-dpop")}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	hdrs := jws.NewHeaders()
	require.NoError(t, hdrs.Set("typ", "dpop+jwt"))
	require.NoError(t, hdrs.Set("jwk", pub))
	signed, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)
	return string(signed)
}

// An ML-DSA proof binds a token, and the bound token works only with a proof
// by the same key. Under the post-quantum profile a classical proof is refused.
func TestPostQuantumDPoP(t *testing.T) {
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	key87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for profile, only := range map[string]bool{"classical": false, "post-quantum": true} {
		t.Run(profile, func(t *testing.T) {
			useMLDSAServer(t, profile)
			agentID := uid("pq-dpop")
			registerIdentity(t, agentID, []string{"data:read"})
			client := registerOAuthClient(t, agentID, []string{"data:read"})
			mint := func(proof string) (int, map[string]any) {
				resp := post(t, "/oauth2/token", map[string]any{
					"grant_type": "client_credentials", "account_id": testAccountID, "project_id": testProjectID,
					"client_id": client.ClientID, "client_secret": client.ClientSecret, "scope": "data:read",
				}, map[string]string{"DPoP": proof})
				return resp.StatusCode, decode(t, resp)
			}

			proof65 := dpopProofBy(t, key65, jwa.MLDSA65(), "/oauth2/token", "")
			proof87 := dpopProofBy(t, key87, jwa.MLDSA87(), "/oauth2/token", "")
			t.Logf("proof bytes: ML-DSA-65 %d, ML-DSA-87 %d", len(proof65), len(proof87))
			// The docs tell operators what header size to allow.
			require.Less(t, len(proof65), 9<<10)
			require.Less(t, len(proof87), 12<<10)

			status, body := mint(proof87)
			require.Equal(t, http.StatusOK, status, "%v", body)
			status, body = mint(proof65)
			require.Equal(t, http.StatusOK, status, "%v", body)
			require.Equal(t, "DPoP", body["token_type"])
			token := body["access_token"].(string)
			pub, err := jwk.Import[jwk.Key](key65.PublicKey())
			require.NoError(t, err)
			jkt, err := pub.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			require.Equal(t, map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(jkt)}, introspect(t, token)["cnf"])

			status, body = mint(dpopProofBy(t, ecKey, jwa.ES256(), "/oauth2/token", ""))
			if only {
				require.Equal(t, http.StatusBadRequest, status, "%v", body)
				require.Equal(t, "invalid_dpop_proof", body["error"])
			} else {
				require.Equal(t, http.StatusOK, status, "%v", body)
			}

			// The agent route answers 400 about the request once it has
			// accepted the token.
			const route = "/agents/self/public-key"
			call := func(proof string) *http.Response {
				resp := post(t, route, map[string]any{"new_public_key_pem": "x", "new_key_proof": "x"},
					map[string]string{"Authorization": "DPoP " + token, "DPoP": proof})
				_ = resp.Body.Close()
				return resp
			}
			require.Equal(t, http.StatusBadRequest, call(dpopProofBy(t, key65, jwa.MLDSA65(), route, token)).StatusCode)
			refused := call(dpopProofBy(t, key87, jwa.MLDSA87(), route, token))
			require.Equal(t, http.StatusUnauthorized, refused.StatusCode, "another key")
			require.Contains(t, refused.Header.Get("WWW-Authenticate"), "ML-DSA-65")
			require.Equal(t, only, refused.Header.Get("WWW-Authenticate") != "" && !strings.Contains(refused.Header.Get("WWW-Authenticate"), "ES256"))

			algs := decode(t, get(t, "/.well-known/oauth-authorization-server", nil))["dpop_signing_alg_values_supported"]
			if only {
				require.Equal(t, []any{"ML-DSA-65", "ML-DSA-87"}, algs)
			} else {
				require.Subset(t, algs, []any{"ES256", "ES384", "RS256", "ML-DSA-65", "ML-DSA-87"})
			}
		})
	}
}
