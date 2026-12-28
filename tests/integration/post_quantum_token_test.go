package integration_test

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/pkg/authjwt"
)

func tokenAlg(t *testing.T, token string) string {
	t.Helper()
	msg, err := jws.Parse([]byte(token))
	require.NoError(t, err)
	alg, ok := msg.Signatures()[0].ProtectedHeaders().Algorithm()
	require.True(t, ok)
	return alg.String()
}

// useMLDSAServer points the test helpers at a server on the same database that
// also has an ML-DSA key.
func useMLDSAServer(t *testing.T) {
	t.Helper()
	require.NoError(t, initFederationKeyMaterial())
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "mldsa.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	srv, err := zeroid.NewServer(zeroid.Config{
		Server:   zeroid.ServerConfig{Port: "0", Env: "test", ShutdownTimeoutSeconds: 5},
		Database: zeroid.DatabaseConfig{URL: sharedDBURL, MaxOpenConns: 5, MaxIdleConns: 2},
		Keys: zeroid.KeysConfig{
			PrivateKeyPath: fedKeyPaths.privPath, PublicKeyPath: fedKeyPaths.pubPath, KeyID: "pq-test-ec",
			RSAPrivateKeyPath: fedKeyPaths.rsaPriv, RSAPublicKeyPath: fedKeyPaths.rsaPub, RSAKeyID: "pq-test-rsa",
			MLDSAPrivateKeyPath: path,
		},
		Token: zeroid.TokenConfig{
			Issuer: testIssuer, DefaultTTL: 3600, MaxTTL: 90 * 24 * 3600,
			HMACSecret: testHMACSecret, AuthCodeIssuer: testIssuer,
			AllowUnauthenticatedTokenInspection: true,
		},
		Logging:     zeroid.LoggingConfig{Level: "warn"},
		WIMSEDomain: testWIMSE,
	})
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
	useMLDSAServer(t)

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
	require.Equal(t, "RS256", tokenAlg(t, classical), "the default does not change")
	require.Equal(t, "RS256", tokenAlg(t, mint("RS256")))
	token := mint("ML-DSA-65")
	require.Equal(t, "ML-DSA-65", tokenAlg(t, token))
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
		require.Equal(t, want, tokenAlg(t, delegated))
		require.Equal(t, true, introspect(t, delegated)["active"])
		t.Logf("delegated %s token: %d bytes", want, len(delegated))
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
