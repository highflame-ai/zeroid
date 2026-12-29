package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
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

// An agent enrolled with a P-256 key can move itself to a P-384, RSA or ML-DSA key and
// use it everywhere: key proofs, the jwt-bearer grant and as the actor of a
// token exchange. The key fixes the algorithm, so no other one is accepted.
func TestAgentMovesToAStrongerKey(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)

	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		key crypto.Signer
		alg jwa.SignatureAlgorithm
	}{
		"P-384":     {p384, jwa.ES384()},
		"RSA-3072":  {rsaKey, jwa.RS256()},
		"ML-DSA-65": {mldsa65, jwa.MLDSA65()},
		"ML-DSA-87": {mldsa87, jwa.MLDSA87()},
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

			// The stronger key authorizes the next rotation in turn.
			next := generateKey(t)
			nextDER, err := x509.MarshalPKIXPublicKey(&next.PublicKey)
			require.NoError(t, err)
			nextSum := sha256.Sum256(nextDER)
			resp = enrollOwnKey(t, token, map[string]any{
				"new_public_key_pem": ecPublicKeyPEM(t, next),
				"new_key_proof":      sign(enroll, jwa.ES256(), next, ""),
				"current_key_proof":  sign(enroll, tc.alg, tc.key, base64.RawURLEncoding.EncodeToString(nextSum[:])),
			})
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "second rotation: %v", body)

			resp = jwtBearerScope(t, sign(testIssuer, jwa.ES256(), next, ""), "")
			body = decode(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, "the replacement signs in: %v", body)

			resp = jwtBearerScope(t, sign(testIssuer, tc.alg, tc.key, ""), "")
			_ = decode(t, resp)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "the outgoing key no longer authenticates")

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

// The same key types in AAuth: enrolling (hwk), signing requests under an
// agent token, sub-agents, two-key refresh, and the DPoP proof that trades an
// agent token for an access token.
func TestAAuthStrongerKeys(t *testing.T) {
	a := newAAuthFed(t, "aauth_agent", "aauth_subagent", "aauth_refresh", "aauth_bridge")
	p384 := func(t *testing.T) agentKey {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		return agentKeyOf(t, k, "ES384")
	}
	rsaKey := func(bits int, alg string) func(t *testing.T) agentKey {
		return func(t *testing.T) agentKey {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			require.NoError(t, err)
			return agentKeyOf(t, k, alg)
		}
	}

	for name, newKey := range map[string]func(*testing.T) agentKey{"ES384": p384, "RS256": rsaKey(3072, "RS256")} {
		t.Run(name, func(t *testing.T) {
			durable := newKey(t)
			res := a.bootstrap(t, durable, a.assertion(t, nil))
			require.Equal(t, http.StatusOK, res.status, "enroll: %v", res.body)
			token := res.body["agent_token"].(string)

			res = a.subagent(t, durable, token, newKey(t), "s1")
			require.Equal(t, http.StatusOK, res.status, "sub-agent: %v", res.body)

			eph := newKey(t)
			res = a.refresh(t, eph, namingJWT(t, durable, eph, time.Now().Add(5*time.Minute)))
			require.Equal(t, http.StatusOK, res.status, "refresh: %v", res.body)

			res = a.bridge(t, res.body["agent_token"].(string), &eph, nil)
			require.Equal(t, http.StatusOK, res.status, "bridge: %v", res.body)
		})
	}

	for name, tc := range map[string]struct {
		key  func(*testing.T) agentKey
		code string
	}{
		"RSA under 3072 bits": {rsaKey(2048, "RS256"), "invalid_key"},
		"PS256":               {rsaKey(3072, "PS256"), "unsupported_algorithm"},
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			res := a.bootstrap(t, tc.key(t), a.assertion(t, nil))
			require.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
			require.Contains(t, res.headers.Get("Signature-Error"), tc.code)
		})
	}
}
