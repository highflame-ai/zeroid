package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
)

// An agent enrolled with a P-256 key can move itself to a P-384 or RSA key and
// use it everywhere: key proofs, the jwt-bearer grant and as the actor of a
// token exchange. The key fixes the algorithm, so no other one is accepted.
func TestAgentMovesToAStrongerKey(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		key crypto.Signer
		alg jwa.SignatureAlgorithm
	}{
		"P-384":    {p384, jwa.ES384()},
		"RSA-3072": {rsaKey, jwa.RS256()},
	} {
		t.Run(name, func(t *testing.T) {
			der, err := x509.MarshalPKIXPublicKey(tc.key.Public())
			require.NoError(t, err)
			keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			sum := sha256.Sum256(der)

			token := issueAPIKeyToken(t, uid("stronger-key"))
			wimse, _ := decodeJWTPayload(t, token)["sub"].(string)
			sign := func(aud string, alg jwa.SignatureAlgorithm, key crypto.Signer, nkt string) string {
				t.Helper()
				now := time.Now()
				b := jwt.NewBuilder().Issuer(wimse).Subject(wimse).Audience([]string{aud}).
					JwtID(uuid.NewString()).IssuedAt(now).Expiration(now.Add(time.Minute))
				if nkt != "" {
					b = b.Claim("nkt", nkt)
				}
				tok, err := b.Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
				require.NoError(t, err)
				return string(signed)
			}
			const enroll = testIssuer + "/agents/self/public-key"

			old := generateKey(t)
			resp := enrollOwnKey(t, token, map[string]any{
				"new_public_key_pem": ecPublicKeyPEM(t, old),
				"new_key_proof":      selfKeyProof(t, old, wimse, nil),
			})
			body := decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "P-256 enrollment: %v", body)

			resp = enrollOwnKey(t, token, map[string]any{
				"new_public_key_pem": keyPEM,
				"new_key_proof":      sign(enroll, tc.alg, tc.key, ""),
				"current_key_proof":  sign(enroll, jwa.ES256(), old, base64.RawURLEncoding.EncodeToString(sum[:])),
			})
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "rotation: %v", body)
			require.NotEmpty(t, body["public_key_thumbprint"])

			resp = jwtBearerScope(t, sign(testIssuer, tc.alg, tc.key, ""), "")
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "jwt-bearer: %v", body)

			resp = jwtBearerScope(t, sign(testIssuer, jwa.ES256(), old, ""), "")
			_ = decode(t, resp)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "the replaced key no longer authenticates")

			if tc.alg == jwa.RS256() { // an EC key can sign with its own algorithm only
				resp = jwtBearerScope(t, sign(testIssuer, jwa.PS256(), tc.key, ""), "")
				_ = decode(t, resp)
				require.Equal(t, http.StatusBadRequest, resp.StatusCode, "only the key's own algorithm is accepted")
			}

			// A fresh identity with the key, acting for an orchestrator.
			orchKey := generateKey(t)
			orch := registerIdentity(t, uid("orch"), []string{"data:read"}, ecPublicKeyPEM(t, orchKey))
			resp = jwtBearerScope(t, buildAssertion(t, orchKey, orch.WIMSEURI), "data:read")
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "orchestrator: %v", body)
			sub := registerIdentity(t, uid("sub"), []string{"data:read"}, keyPEM)
			wimse = sub.WIMSEURI
			resp = post(t, "/oauth2/token", map[string]any{
				"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
				"subject_token": body["access_token"],
				"actor_token":   sign(testIssuer, tc.alg, tc.key, ""),
				"scope":         "data:read",
			}, nil)
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "token exchange: %v", body)
		})
	}
}
