package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/pkg/authjwt"
)

// useMLDSAServer points the test helpers at a server on the same database that
// also has an ML-DSA key and runs under profile. That is an ML-DSA-65
// key, but ML-DSA-87 for cnsa-2.0 and ML-DSA-44 for post-quantum-compact.
func useMLDSAServer(t *testing.T, profile string, configure ...func(*zeroid.Config)) {
	t.Helper()
	params := mldsa.MLDSA65()
	switch profile {
	case "cnsa-2.0":
		params = mldsa.MLDSA87()
	case "post-quantum-compact":
		params = mldsa.MLDSA44()
	}
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "mldsa.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	cfg := newRegistrationEndpointConfig(t, "")
	cfg.Keys.MLDSAPrivateKeyPath, cfg.Keys.CryptoProfile = path, profile
	cfg.Token.HMACSecret, cfg.Token.AuthCodeIssuer = testHMACSecret, testIssuer
	cfg.Token.AllowUnauthenticatedTokenInspection = true
	for _, f := range configure {
		f(&cfg)
	}
	srv, err := zeroid.NewServer(cfg)
	require.NoError(t, err)
	httpSrv := httptest.NewServer(srv.Router())
	classical := testServer
	testServer = httpSrv
	t.Cleanup(func() {
		testServer = classical
		httpSrv.Close()
		_ = srv.Shutdown(context.Background())
	})
}

const algParam = "access_token_signed_response_alg"

// A request that asks for ML-DSA gets it, and the token works everywhere an
// access token does. Every other request, and the standard JWKS, are as they
// were without the key.
func TestPostQuantumAccessToken(t *testing.T) {
	useMLDSAServer(t, "")

	key := generateKey(t)
	agent := registerIdentity(t, uid("pq"), []string{"data:read"}, ecPublicKeyPEM(t, key))
	subKey := generateKey(t)
	sub := registerIdentity(t, uid("pq-sub"), []string{"data:read"}, ecPublicKeyPEM(t, subKey))
	ask := func(alg string) (*http.Response, map[string]any) {
		body := map[string]any{
			"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":  buildAssertion(t, key, agent.WIMSEURI),
			"scope":      "data:read",
		}
		if alg != "" {
			body[algParam] = alg
		}
		resp := post(t, "/oauth2/token", body, nil)
		return resp, decode(t, resp)
	}
	mint := func(alg string) string {
		resp, body := ask(alg)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %v", alg, body)
		return body["access_token"].(string)
	}

	classical := mint("")
	require.Equal(t, "RS256", headerAlgOf(t, classical), "the default does not change")
	require.Equal(t, "RS256", headerAlgOf(t, mint("RS256")))
	token := mint("ML-DSA-65")
	require.Equal(t, "ML-DSA-65", headerAlgOf(t, token))
	for _, alg := range []string{"ES256", "ML-DSA-44", "ML-DSA-87", "none", "HS256"} {
		resp, body := ask(alg)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s: %v", alg, body)
		require.Equal(t, "invalid_request", body["error"])
	}

	// Discovery: the standard JWKS keeps to the keys every verifier reads.
	kinds := func(path string) map[string]bool {
		resp := get(t, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		out := map[string]bool{}
		for _, k := range decode(t, resp)["keys"].([]any) {
			out[k.(map[string]any)["kty"].(string)] = true
		}
		return out
	}
	require.Equal(t, map[string]bool{"EC": true, "RSA": true}, kinds("/.well-known/jwks.json"))
	require.Equal(t, map[string]bool{"EC": true, "RSA": true}, kinds("/.well-known/spiffe-trust-bundle.json"))
	require.Equal(t, map[string]bool{"EC": true, "RSA": true, "AKP": true}, kinds("/.well-known/jwks-pq.json"))
	meta := decode(t, get(t, "/.well-known/oauth-authorization-server", nil))
	require.Equal(t, []any{"RS256", "ML-DSA-65"}, meta["access_token_signing_alg_values_supported"])
	require.Equal(t, testIssuer+"/.well-known/jwks-pq.json", meta["post_quantum_jwks_uri"])

	// A resource server: one on the post-quantum JWKS verifies both kinds,
	// one on the standard JWKS refuses the ML-DSA token.
	for path, readsMLDSA := range map[string]bool{"/.well-known/jwks-pq.json": true, "/.well-known/jwks.json": false} {
		v, err := authjwt.NewVerifier(authjwt.VerifierConfig{JWKSURL: testServer.URL + path, Issuer: testIssuer})
		require.NoError(t, err)
		_, err = v.Verify(t.Context(), classical)
		require.NoError(t, err, path)
		_, err = v.Verify(t.Context(), token)
		require.Equal(t, readsMLDSA, err == nil, "%s: %v", path, err)
		v.Close()
	}

	// As the agent's own credential: the route answers about the request (a
	// missing key), so the token was accepted.
	resp := enrollOwnKey(t, token, map[string]any{"new_public_key_pem": "x", "new_key_proof": "x"})
	body := decode(t, resp)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "agent route: %v", body)

	// As the subject of a delegation, whose own token picks its algorithm anew.
	for alg, want := range map[string]string{"": "RS256", "ML-DSA-65": "ML-DSA-65"} {
		req := map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
			"subject_token": token,
			"actor_token":   buildAssertion(t, subKey, sub.WIMSEURI),
			"scope":         "data:read",
		}
		if alg != "" {
			req[algParam] = alg
		}
		resp := post(t, "/oauth2/token", req, nil)
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "exchange: %v", body)
		delegated := body["access_token"].(string)
		require.Equal(t, want, headerAlgOf(t, delegated))
		require.Equal(t, true, introspect(t, delegated)["active"])
	}

	// Rotation keeps the algorithm the token was asked for with.
	for alg, want := range map[string]string{"": "RS256", "ML-DSA-65": "ML-DSA-65"} {
		jti := decodeJWTPayload(t, mint(alg))["jti"].(string)
		var id string
		require.NoError(t, testDB.NewSelect().Table("issued_credentials").Column("id").Where("jti = ?", jti).Scan(t.Context(), &id))
		resp := post(t, adminPath("/credentials/"+id+"/rotate"), nil, adminHeaders())
		body := decode(t, resp)
		require.Less(t, resp.StatusCode, 300, "rotate: %v", body)
		tok, _ := body["access_token"].(string)
		if tok == "" {
			tok, _ = body["token"].(map[string]any)["access_token"].(string)
		}
		require.Equal(t, want, headerAlgOf(t, tok))
	}

	require.Equal(t, true, introspect(t, token)["active"])
	resp = post(t, "/oauth2/token/revoke", map[string]string{"token": token}, adminHeaders())
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, false, introspect(t, token)["active"])
}

// Without the key the parameter is refused, not ignored.
func TestPostQuantumAccessToken_NoKey(t *testing.T) {
	key := generateKey(t)
	agent := registerIdentity(t, uid("no-pq"), []string{"data:read"}, ecPublicKeyPEM(t, key))
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  buildAssertion(t, key, agent.WIMSEURI),
		algParam:     "ML-DSA-65",
	}, nil)
	body := decode(t, resp)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
	require.Equal(t, "invalid_request", body["error"])

	resp = get(t, "/.well-known/jwks-pq.json", nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NotContains(t, decode(t, get(t, "/.well-known/oauth-authorization-server", nil)), "post_quantum_jwks_uri")
}

// Under the post-quantum profile no classical signature is made or accepted.
func TestPostQuantumOnly(t *testing.T) {
	classicalKey := generateKey(t)
	classicalAgent := registerIdentity(t, uid("pqo-ec"), []string{"data:read"}, ecPublicKeyPEM(t, classicalKey))
	resp := jwtBearerScope(t, buildAssertion(t, classicalKey, classicalAgent.WIMSEURI), "data:read")
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	earlier := body["access_token"].(string)

	useMLDSAServer(t, "post-quantum")

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	require.NoError(t, err)
	agent := registerIdentity(t, uid("pqo"), []string{"data:read"},
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	assertion := func() string {
		now := time.Now()
		tok, err := jwt.NewBuilder().Issuer(agent.WIMSEURI).Subject(agent.WIMSEURI).Audience([]string{testIssuer}).
			IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.MLDSA65(), key))
		require.NoError(t, err)
		return string(signed)
	}

	resp = jwtBearerScope(t, assertion(), "data:read")
	body = decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	token := body["access_token"].(string)
	require.Equal(t, "ML-DSA-65", headerAlgOf(t, token), "without asking")
	require.Equal(t, true, introspect(t, token)["active"])

	// The api_key grant needs no RSA key here.
	require.Equal(t, "ML-DSA-65", headerAlgOf(t, issueAPIKeyToken(t, uid("pqo-key"))))

	// Classical: an agent's assertion, an actor token, an earlier token, a
	// request for the old algorithm, and a self-service key.
	resp = jwtBearerScope(t, buildAssertion(t, classicalKey, classicalAgent.WIMSEURI), "data:read")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", decode(t, resp))
	// The same, with a second member that names an accepted algorithm.
	forged := strings.SplitN(buildAssertion(t, classicalKey, classicalAgent.WIMSEURI), ".", 3)
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","ALG":"ML-DSA-65"}`))
	digest := sha256.Sum256([]byte(head + "." + forged[1]))
	r, sig, err := ecdsa.Sign(rand.Reader, classicalKey, digest[:])
	require.NoError(t, err)
	raw := append(r.FillBytes(make([]byte, 32)), sig.FillBytes(make([]byte, 32))...)
	forgedAssertion := head + "." + forged[1] + "." + base64.RawURLEncoding.EncodeToString(raw)
	resp = jwtBearerScope(t, forgedAssertion, "data:read")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", decode(t, resp))
	exchange := func(subject, actor string) int {
		resp := post(t, "/oauth2/token", map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
			"subject_token": subject, "actor_token": actor, "scope": "data:read",
		}, nil)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, exchange(token, assertion()))
	require.Equal(t, http.StatusBadRequest, exchange(token, forgedAssertion))
	require.Equal(t, http.StatusBadRequest, exchange(token, buildAssertion(t, classicalKey, classicalAgent.WIMSEURI)))
	require.Equal(t, http.StatusBadRequest, exchange(earlier, assertion()))
	require.Equal(t, false, introspect(t, earlier)["active"])
	resp = post(t, "/oauth2/token", map[string]any{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion(), algParam: "RS256",
	}, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", decode(t, resp))
	resp = enrollOwnKey(t, token, map[string]any{"new_public_key_pem": ecPublicKeyPEM(t, classicalKey), "new_key_proof": "x"})
	body = decode(t, resp)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Contains(t, fmt.Sprint(body), "crypto profile")

	resp = post(t, adminPath("/identities"), map[string]any{
		"external_id": uid("pqo-reg"), "name": "x", "owner_user_id": "u", "trust_level": "unverified",
		"identity_type": "agent", "public_key_pem": ecPublicKeyPEM(t, classicalKey),
	}, adminHeaders())
	body = decode(t, resp)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
	require.Contains(t, fmt.Sprint(body), "crypto profile")

	keys := fetchJWKSKeys(t)
	require.Len(t, keys, 1)
	require.Equal(t, "AKP", keys[0]["kty"])
	require.Empty(t, decode(t, get(t, "/.well-known/spiffe-trust-bundle.json", nil))["keys"])
	meta := decode(t, get(t, "/.well-known/oauth-authorization-server", nil))
	require.Equal(t, []any{"ML-DSA-65"}, meta["access_token_signing_alg_values_supported"])
	require.Equal(t, []any{"ML-DSA-65", "ML-DSA-87"}, meta["token_endpoint_auth_signing_alg_values_supported"])
}

// The api_key grant is refused only for want of a key to sign with, so a server
// with EC and ML-DSA keys serves it when asked for ML-DSA.
func TestPostQuantumAPIKeyWithoutRSA(t *testing.T) {
	apiKey := registerAgent(t, uid("pq-ec")).APIKey
	useMLDSAServer(t, "", func(cfg *zeroid.Config) {
		cfg.Keys.RSAPrivateKeyPath, cfg.Keys.RSAPublicKeyPath = "", ""
	})
	ask := func(alg string) *http.Response {
		req := map[string]any{"grant_type": "api_key", "api_key": apiKey}
		if alg != "" {
			req[algParam] = alg
		}
		return post(t, "/oauth2/token", req, nil)
	}
	resp := ask("ML-DSA-65")
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, "ML-DSA-65", headerAlgOf(t, body["access_token"].(string)))
	resp = ask("")
	_ = resp.Body.Close()
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, "unchanged without the parameter")
}

// The cnsa-2.0 profile makes and accepts ML-DSA-87 only.
func TestCNSA2Profile(t *testing.T) {
	useMLDSAServer(t, "cnsa-2.0")
	agentWith := func(params mldsa.Parameters, alg jwa.SignatureAlgorithm) (int, map[string]any, func() string) {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		require.NoError(t, err)
		resp := post(t, adminPath("/identities"), map[string]any{
			"external_id": uid("cnsa"), "name": "x", "owner_user_id": "u", "trust_level": "unverified", "identity_type": "agent",
			"allowed_scopes": []string{"data:read"},
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		}, adminHeaders())
		body := decode(t, resp)
		return resp.StatusCode, body, func() string {
			now, uri := time.Now(), body["wimse_uri"].(string)
			tok, err := jwt.NewBuilder().Issuer(uri).Subject(uri).Audience([]string{testIssuer}).
				IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
			require.NoError(t, err)
			signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
			require.NoError(t, err)
			return string(signed)
		}
	}
	status, body, _ := agentWith(mldsa.MLDSA65(), jwa.MLDSA65())
	require.Equal(t, http.StatusBadRequest, status, "%v", body)
	require.Contains(t, fmt.Sprint(body), "use ML-DSA-87")

	status, body, assertion := agentWith(mldsa.MLDSA87(), jwa.MLDSA87())
	require.Equal(t, http.StatusCreated, status, "%v", body)
	resp := jwtBearerScope(t, assertion(), "data:read")
	body = decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	token := body["access_token"].(string)
	require.Equal(t, "ML-DSA-87", headerAlgOf(t, token))
	t.Logf("access token: %d bytes", len(token))
	require.Equal(t, true, introspect(t, token)["active"])

	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{JWKSURL: testServer.URL + "/.well-known/jwks.json", Issuer: testIssuer})
	require.NoError(t, err)
	defer v.Close()
	_, err = v.Verify(t.Context(), token)
	require.NoError(t, err)

	meta := decode(t, get(t, "/.well-known/oauth-authorization-server", nil))
	for _, name := range []string{"access_token_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported", "dpop_signing_alg_values_supported"} {
		require.Equal(t, []any{"ML-DSA-87"}, meta[name], name)
	}
}
