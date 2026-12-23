package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
)

// The places where ZeroID itself is the resource server (forward-auth and the
// agent self-service endpoints) hold a DPoP-bound token to its key (RFC 9449
// §7) and refuse an exchange-only assertion; rotation refuses a credential it
// could only replace with a weaker one.
//
//	go test ./tests/integration/ -run 'TestBoundToken|TestExchangeOnlyAssertion|TestRotate_' -count=1

const (
	verifyPath    = "/oauth2/token/verify"
	selfKeyPath   = "/agents/self/public-key"
	forwardedPath = "/orders/7"
)

// resourceProof is a DPoP proof for presenting token at a resource server.
func resourceProof(t *testing.T, key *ecdsa.PrivateKey, method, htu, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	return buildCustomDPoPProof(t, key, nil, map[string]any{
		"htm": method, "htu": htu, "iat": time.Now().Unix(), "jti": uuid.NewString(),
		"ath": base64.RawURLEncoding.EncodeToString(sum[:]),
	})
}

// verifyForwarded calls forward-auth as a proxy does for a client's
// PUT /orders/7?x=1, and returns the status and the forwarded user.
func verifyForwarded(t *testing.T, authorization, proof string) (int, string) {
	t.Helper()
	h := map[string]string{
		"Authorization": authorization, "X-Forwarded-Method": http.MethodPut, "X-Forwarded-Uri": forwardedPath + "?x=1",
	}
	if proof != "" {
		h["DPoP"] = proof
	}
	resp := get(t, verifyPath, h)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("X-Forwarded-User")
}

func TestBoundToken_ForwardAuth(t *testing.T) {
	key, other := generateKey(t), generateKey(t)
	token, _ := publicClientTokens(t, key)
	htu := testServer.URL + forwardedPath

	for name, tc := range map[string]struct{ scheme, proof string }{
		"as Bearer":                 {"Bearer", ""},
		"as Bearer with its proof":  {"Bearer", resourceProof(t, key, http.MethodPut, htu, token)},
		"junk proof":                {"DPoP", "x"},
		"another key's proof":       {"DPoP", resourceProof(t, other, http.MethodPut, htu, token)},
		"proof for another method":  {"DPoP", resourceProof(t, key, http.MethodGet, htu, token)},
		"proof for another path":    {"DPoP", resourceProof(t, key, http.MethodPut, testServer.URL+"/orders/8", token)},
		"proof for the verify call": {"DPoP", resourceProof(t, key, http.MethodGet, testServer.URL+verifyPath, token)},
		"proof for another token":   {"DPoP", resourceProof(t, key, http.MethodPut, htu, "other")},
		"proof without ath":         {"DPoP", buildDPoPProof(t, key, http.MethodPut, htu, uuid.NewString())},
	} {
		t.Run(name, func(t *testing.T) {
			status, user := verifyForwarded(t, tc.scheme+" "+token, tc.proof)
			assert.Equal(t, http.StatusUnauthorized, status)
			assert.Empty(t, user, "a refused token must not name a user")
		})
	}

	proof := resourceProof(t, key, http.MethodPut, htu, token)
	status, user := verifyForwarded(t, "DPoP "+token, proof)
	assert.Equal(t, http.StatusOK, status)
	assert.NotEmpty(t, user)
	status, _ = verifyForwarded(t, "DPoP "+token, proof)
	assert.Equal(t, http.StatusUnauthorized, status, "a proof works once")

	t.Run("the proxy does not say what the request was", func(t *testing.T) {
		for _, drop := range []string{"X-Forwarded-Method", "X-Forwarded-Uri"} {
			h := map[string]string{
				"Authorization": "DPoP " + token, "DPoP": resourceProof(t, key, http.MethodPut, htu, token),
				"X-Forwarded-Method": http.MethodPut, "X-Forwarded-Uri": forwardedPath,
			}
			delete(h, drop)
			resp := get(t, verifyPath, h)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "without %s", drop)
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "X-Forwarded-")
		}
	})

	t.Run("an unbound token needs neither, but is not a DPoP token", func(t *testing.T) {
		unbound := issueAPIKeyToken(t, uid("verify-unbound"))
		resp := get(t, verifyPath, map[string]string{"Authorization": "Bearer " + unbound})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		status, _ := verifyForwarded(t, "DPoP "+unbound, resourceProof(t, key, http.MethodPut, htu, unbound))
		assert.Equal(t, http.StatusUnauthorized, status)
	})
}

// boundAgentToken is an agent's own access token, bound to key.
func boundAgentToken(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	agentID := uid("bound-agent")
	registerIdentity(t, agentID, []string{"data:read"})
	client := registerOAuthClient(t, agentID, []string{"data:read"})
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "client_credentials", "account_id": testAccountID, "project_id": testProjectID,
		"client_id": client.ClientID, "client_secret": client.ClientSecret, "scope": "data:read",
	}, map[string]string{"DPoP": buildDPoPProof(t, key, http.MethodPost, testServer.URL+"/oauth2/token", uuid.NewString())})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["access_token"].(string)
}

func TestBoundToken_AgentAuth(t *testing.T) {
	key, other := generateKey(t), generateKey(t)
	token := boundAgentToken(t, key)
	htu := testServer.URL + selfKeyPath
	call := func(scheme, proof string) int {
		h := map[string]string{"Authorization": scheme + " " + token}
		if proof != "" {
			h["DPoP"] = proof
		}
		resp := post(t, selfKeyPath, map[string]any{"new_public_key_pem": "x", "new_key_proof": "x"}, h)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusUnauthorized, call("Bearer", ""), "a bound token as Bearer")
	assert.Equal(t, http.StatusUnauthorized, call("DPoP", "x"), "a junk proof")
	assert.Equal(t, http.StatusUnauthorized, call("DPoP", resourceProof(t, other, http.MethodPost, htu, token)), "another key's proof")
	assert.NotEqual(t, http.StatusUnauthorized, call("DPoP", resourceProof(t, key, http.MethodPost, htu, token)),
		"its own proof clears agent auth; the body is refused later")
}

// A third party holds the assertion it was sent; it must not be a session here.
func TestExchangeOnlyAssertion_IsNotAnAccessToken(t *testing.T) {
	gw := gateway(t)
	subject := brokerSession(t, testAccountID, testProjectID, uid("xo-verify"), nil)["access_token"].(string)
	withExchangeOnly(t)
	exchange := func(resource string) string {
		code, got := postStatus(t, "/oauth2/token", gw.auth(t, onBehalf(subject, resource)), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		return got["access_token"].(string)
	}

	assertion := exchange(exchangeOnlyResource)
	refused := func(when string) {
		t.Helper()
		status, user := verifyForwarded(t, "Bearer "+assertion, "")
		assert.Equal(t, http.StatusUnauthorized, status, when)
		assert.Empty(t, user, when)
		resp := post(t, selfKeyPath, map[string]any{"new_public_key_pem": "x", "new_key_proof": "x"},
			map[string]string{"Authorization": "Bearer " + assertion})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, when)
	}
	refused("while its resource is listed")

	other := exchange(receiverResource)
	assert.NotContains(t, decodeJWTPayload(t, other), "exchange_only")
	status, _ := verifyForwarded(t, "Bearer "+other, "")
	assert.Equal(t, http.StatusOK, status, "the same exchange for any other resource still verifies")

	testZeroIDServer.SetServiceTokens(testServiceTokens)
	refused("after its resource was removed from the configuration")
	assert.Equal(t, true, introspect(t, assertion)["exchange_only"], "introspection says what it is")
}

// Rotation issues a plain token for the identity, so it refuses a credential
// tied to a key, a parent token, a refresh family or a person.
func TestRotate_RefusesCredentialsItCannotReplace(t *testing.T) {
	credID := func(token string) string {
		var id string
		require.NoError(t, testDB.NewSelect().Table("issued_credentials").Column("id").
			Where("jti = ?", decodeJWTPayload(t, token)["jti"]).Scan(context.Background(), &id))
		return id
	}
	bound := boundAgentToken(t, generateKey(t))
	orchestrator, _ := foreignToken(t)
	subKey := generateKey(t)
	sub := registerIdentity(t, uid("rotate-sub"), []string{"data:read"}, ecPublicKeyPEM(t, subKey))
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": tokenExchangeGrant, "subject_token": orchestrator,
		"actor_token": buildAssertion(t, subKey, sub.WIMSEURI), "scope": "data:read",
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	delegated := decode(t, resp)["access_token"].(string)

	// Linked to an identity: rotation needs one, whatever the token.
	policy := createRichCredentialPolicy(t, map[string]any{
		"name": uid("rotate"), "max_ttl_seconds": 3600, "allowed_grant_types": []string{"authorization_code"},
	}, adminHeaders())
	linked := registerIdentityWithPolicy(t, uid("rotate-app"), policy, "", []string{"data:read"}, adminHeaders())
	signIn := func(grants ...string) string {
		clientID := uid("rotate-client")
		require.NoError(t, testZeroIDServer.EnsureClient(context.Background(), zeroid.OAuthClientConfig{
			ClientID: clientID, Name: clientID, GrantTypes: grants, RedirectURIs: []string{testRedirectURI},
		}))
		_, err := testDB.NewUpdate().Table("oauth_clients").Set("identity_id = ?", linked).
			Where("client_id = ?", clientID).Exec(context.Background())
		require.NoError(t, err)
		verifier, challenge := buildPKCEPair(t)
		resp := post(t, "/oauth2/token", map[string]any{
			"grant_type": "authorization_code", "client_id": clientID, "code_verifier": verifier, "redirect_uri": testRedirectURI,
			"code": buildAuthCode(t, clientID, uid("rotate-user"), testRedirectURI, challenge, []string{"data:read"}),
		}, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return decode(t, resp)["access_token"].(string)
	}

	for name, token := range map[string]string{
		"bound": bound, "delegated": delegated,
		"issued with a refresh token": signIn("authorization_code", "refresh_token"),
		"acting for a person":         signIn("authorization_code"),
	} {
		t.Run(name, func(t *testing.T) {
			resp := post(t, adminPath("/credentials/"+credID(token)+"/rotate"), nil, adminHeaders())
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusConflict, resp.StatusCode)
			assert.Equal(t, true, introspect(t, token)["active"], "a refused rotation revokes nothing")
		})
	}
}
