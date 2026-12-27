package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/internal/service"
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

	t.Run("the refusal does not say what was expected", func(t *testing.T) {
		resp := get(t, verifyPath, map[string]string{
			"Authorization": "DPoP " + token, "DPoP": resourceProof(t, key, http.MethodPut, "https://elsewhere.example.test/", token),
			"X-Forwarded-Method": http.MethodPut, "X-Forwarded-Uri": forwardedPath,
		})
		_ = resp.Body.Close()
		assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "htu_mismatch")
		assert.NotContains(t, resp.Header.Get("WWW-Authenticate"), forwardedPath)
	})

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

// tokenForIssuerAnd is an agent's own token, bound to resource and to ZeroID, so
// resource holds it too.
func tokenForIssuerAnd(t *testing.T, resource string) string {
	t.Helper()
	agentID, scopes := uid("mixed-audience"), []string{"client:register"}
	registerIdentity(t, agentID, scopes)
	client := registerOAuthClient(t, agentID, scopes)
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "client_credentials", "client_id": client.ClientID, "client_secret": client.ClientSecret,
		"account_id": testAccountID, "project_id": testProjectID, "scope": "client:register",
		"resource": []string{resource, testIssuer},
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["access_token"].(string)
}

func TestTokenForIssuerAndAnother_AtZeroIDsOwnEndpoints(t *testing.T) {
	token := tokenForIssuerAnd(t, "https://orders.example.test/mcp")
	for path, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"/oauth2/register":           {map[string]any{"client_name": uid("mixed-dcr"), "scope": "data:read"}, http.StatusUnauthorized},
		selfKeyPath:                  {map[string]any{"new_public_key_pem": "x", "new_key_proof": "x"}, http.StatusForbidden},
		adminPath("/proof/generate"): {map[string]any{"identity_id": identityIDFromToken(t, token), "audience": "https://a.example.test"}, http.StatusForbidden},
	} {
		resp := post(t, path, tc.body, map[string]string{"Authorization": "Bearer " + token})
		_ = resp.Body.Close()
		assert.Equal(t, tc.want, resp.StatusCode, path)
	}
}

// The proxy names its upstream in the verify URL. A token bound to a resource
// or audience passes only where that is named.
func TestForwardAuth_TokenForAnotherResource(t *testing.T) {
	const mine, other = "https://orders.example.test/mcp", "https://billing.example.test/mcp"
	resp := post(t, adminPath("/credentials/issue"), map[string]any{
		"identity_id": registerIdentity(t, uid("verify-audience"), nil).ID, "grant_type": "client_credentials", "audience": []string{mine},
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	audienceOnly := decode(t, resp)["token"].(map[string]any)["access_token"].(string)

	bound, toIssuer := boundParentToken(t, "verify-resource", mine), boundParentToken(t, "verify-resource", testIssuer)
	toBoth := tokenForIssuerAnd(t, mine)
	unbound, _ := issueClientCredentialsToken(t, "verify-unbound")
	for name, tc := range map[string]struct {
		token string
		named []string
		want  int
	}{
		"bound, upstream not named":           {bound, nil, http.StatusUnauthorized},
		"bound, another upstream":             {bound, []string{other}, http.StatusUnauthorized},
		"bound, its upstream":                 {bound, []string{mine}, http.StatusOK},
		"bound, one of the upstream's names":  {bound, []string{other, mine}, http.StatusOK},
		"audience only, upstream not named":   {audienceOnly, nil, http.StatusUnauthorized},
		"audience only, its upstream":         {audienceOnly, []string{mine}, http.StatusOK},
		"unbound, any upstream":               {unbound, []string{mine}, http.StatusOK},
		"bound to the issuer, as PRM directs": {toIssuer, []string{mine}, http.StatusOK},
		"bound to it and the issuer":          {toBoth, []string{mine}, http.StatusOK},
		"bound to the issuer and another":     {toBoth, []string{other}, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			resp := get(t, verifyPath+"?"+url.Values{"resource": tc.named}.Encode(), map[string]string{"Authorization": "Bearer " + tc.token})
			_ = resp.Body.Close()
			assert.Equal(t, tc.want, resp.StatusCode)
			assert.Equal(t, tc.want == http.StatusOK, resp.Header.Get("X-Forwarded-User") != "", "only an accepted token names a user")
		})
	}
}

// boundAgentToken is an agent's own access token, bound to key.
func boundAgentToken(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	resp := post(t, "/oauth2/token", dpopRegisterAndTokenRequest(t, "bound-agent"),
		map[string]string{"DPoP": buildCustomDPoPProof(t, key, nil, nil)})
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

// The initial access token is an access token like any other.
func TestBoundToken_ClientRegistration(t *testing.T) {
	key, other := generateKey(t), generateKey(t)
	token := issueClientRegisterToken(t, buildCustomDPoPProof(t, key, nil, nil))

	const path = "/oauth2/register"
	register := func(scheme, proof string) (int, string) {
		h := map[string]string{"Authorization": scheme + " " + token}
		if proof != "" {
			h["DPoP"] = proof
		}
		resp := post(t, path, map[string]any{"client_name": uid("bound-dcr"), "scope": "data:read"}, h)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
	}
	proof := func(k *ecdsa.PrivateKey) string {
		return resourceProof(t, k, http.MethodPost, testServer.URL+path, token)
	}

	status, challenge := register("Bearer", "")
	assert.Equal(t, http.StatusUnauthorized, status, "a bound token as Bearer")
	assert.Contains(t, challenge, "DPoP ")
	status, _ = register("DPoP", "")
	assert.Equal(t, http.StatusUnauthorized, status, "no proof")
	status, _ = register("DPoP", proof(other))
	assert.Equal(t, http.StatusUnauthorized, status, "another key's proof")
	status, _ = register("DPoP", proof(key))
	assert.Equal(t, http.StatusCreated, status, "its own proof")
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
	// Without the claim, like an assertion from before it existed, the
	// audience alone keeps it out of everywhere but its own resource.
	status, _ := verifyForwarded(t, "Bearer "+other, "")
	assert.Equal(t, http.StatusUnauthorized, status, "forward-auth for an upstream that is not its resource")
	for path, body := range map[string]map[string]any{
		selfKeyPath:                  {"new_public_key_pem": "x", "new_key_proof": "x"},
		adminPath("/proof/generate"): {"identity_id": uuid.NewString(), "audience": "https://a.example.test"},
	} {
		resp := post(t, path, body, map[string]string{"Authorization": "Bearer " + other})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, path)
	}
	resp := get(t, verifyPath+"?"+url.Values{"resource": {receiverResource}}.Encode(), map[string]string{"Authorization": "Bearer " + other})
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "forward-auth for its resource")

	testZeroIDServer.SetServiceTokens(testServiceTokens)
	refused("after its resource was removed from the configuration")
	assert.Equal(t, true, introspect(t, assertion)["exchange_only"], "introspection says what it is")
}

// Rotation issues a plain token for the identity, so it refuses a credential
// tied to a key, a parent token, a refresh family, an audience or a person.
func TestRotate_RefusesCredentialsItCannotReplace(t *testing.T) {
	bound := boundAgentToken(t, generateKey(t))
	orchestrator, _ := foreignToken(t)
	subKey := generateKey(t)
	sub := registerIdentity(t, uid("rotate-sub"), []string{"data:read"}, ecPublicKeyPEM(t, subKey))
	code, got := exchangeTree(t, orchestrator, subKey, sub.WIMSEURI)
	require.Equal(t, http.StatusOK, code, "%v", got)
	delegated := got["access_token"].(string)

	resourceBound := boundParentToken(t, "rotate-resource", "https://gateway.example.test/mcp")
	issuerBound := boundParentToken(t, "rotate-resource", testIssuer)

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
		code := buildAuthCode(t, clientID, uid("rotate-user"), testRedirectURI, challenge, []string{"data:read"})
		return exchangeCode(t, clientID, code, verifier)["access_token"].(string)
	}

	for name, token := range map[string]string{
		"bound": bound, "delegated": delegated, "issued from an API key": issueAPIKeyToken(t, uid("rotate-api-key")), "bound to an audience": resourceBound,
		"bound to the issuer as a resource": issuerBound,
		"issued with a refresh token":       signIn("authorization_code", "refresh_token"),
		"acting for a person":               signIn("authorization_code"),
	} {
		t.Run(name, func(t *testing.T) {
			resp := post(t, adminPath("/credentials/"+credentialIDOf(t, jtiOf(t, token))+"/rotate"), nil, adminHeaders())
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusConflict, resp.StatusCode)
			assert.Equal(t, true, introspect(t, token)["active"], "a refused rotation revokes nothing")
		})
	}
}

// A credential from before audiences were recorded may have been bound to one.
func TestRotate_RefusesUnknownAudience(t *testing.T) {
	token, _ := issueClientCredentialsToken(t, "rotate-unknown")
	id := credentialIDOf(t, jtiOf(t, token))
	_, err := testDB.NewUpdate().Table("issued_credentials").Set("audience = NULL").Where("id = ?", id).Exec(context.Background())
	require.NoError(t, err)

	resp := post(t, adminPath("/credentials/"+id+"/rotate"), nil, adminHeaders())
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Equal(t, true, introspect(t, token)["active"], "a refused rotation revokes nothing")
}

// The replacement names the same client, authenticated the same way: without
// client_auth it could enroll a key the old token could not.
func TestRotate_KeepsTheClient(t *testing.T) {
	token, client := foreignToken(t)
	id := credentialIDOf(t, jtiOf(t, token))
	_, err := testDB.NewUpdate().Table("issued_credentials").Set("federated_client_auth = TRUE").
		Where("id = ?", id).Exec(context.Background())
	require.NoError(t, err)

	resp := post(t, adminPath("/credentials/"+id+"/rotate"), nil, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	claims := decodeJWTPayload(t, decode(t, resp)["token"].(map[string]any)["access_token"].(string))
	assert.Equal(t, client.ClientID, claims["client_id"])
	assert.Equal(t, service.ClientAuthFederatedAssertion, claims[service.ClientAuthClaim])
}

// A revoked token must not register a client or get proofs, both of which
// outlive it.
func TestRevokedToken_AtZeroIDsOwnEndpoints(t *testing.T) {
	agent, identityID := issueClientCredentialsToken(t, "revoked-proof")
	for path, tc := range map[string]struct {
		token string
		body  map[string]any
		live  int
	}{
		"/oauth2/register":           {issueClientRegisterToken(t), map[string]any{"client_name": uid("revoked-dcr"), "scope": "data:read"}, http.StatusCreated},
		adminPath("/proof/generate"): {agent, map[string]any{"identity_id": identityID, "audience": "https://a.example.test"}, http.StatusOK},
	} {
		t.Run(path, func(t *testing.T) {
			call := func() int {
				resp := post(t, path, tc.body, map[string]string{"Authorization": "Bearer " + tc.token})
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			require.Equal(t, tc.live, call())
			revokeAs(t, map[string]any{"token": tc.token}, nil)
			assert.Equal(t, http.StatusUnauthorized, call())
		})
	}
}

// Caddy's forward_auth passes the client's own query on when its uri has none,
// so a resource named there is the client's word, not the proxy's.
func TestForwardAuth_ClientCannotNameTheResource(t *testing.T) {
	const mine = "https://orders.example.test/mcp"
	bound := boundParentToken(t, "verify-spoof", mine)
	for name, tc := range map[string]struct {
		query, clientQuery string
		want               int
	}{
		"the client's query passed on":  {"?resource=" + mine, "?resource=" + mine, http.StatusUnauthorized},
		"named by the proxy":            {"?resource=" + mine, "?page=2", http.StatusOK},
		"named by the client only":      {"", "?resource=" + mine, http.StatusUnauthorized},
		"by the proxy, client has none": {"?resource=" + mine, "", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			resp := get(t, verifyPath+tc.query, map[string]string{
				"Authorization": "Bearer " + bound, "X-Forwarded-Method": http.MethodGet, "X-Forwarded-Uri": forwardedPath + tc.clientQuery,
			})
			_ = resp.Body.Close()
			assert.Equal(t, tc.want, resp.StatusCode)
		})
	}
}

// An agent gets proofs in its own name only.
func TestGenerateProof_OwnIdentityOnly(t *testing.T) {
	token, own := issueClientCredentialsToken(t, "proof-own")
	other := registerIdentity(t, uid("proof-other"), []string{"data:read"}).ID
	nonce := uid("nonce")
	for _, tc := range []struct {
		what, id, nonce string
		want            int
	}{
		{"its own", own, "", http.StatusOK},
		{"its own again: the nonce is optional", own, "", http.StatusOK},
		{"another agent's", other, "", http.StatusForbidden},
		{"with a nonce", own, nonce, http.StatusOK},
		{"with a used nonce", own, nonce, http.StatusBadRequest},
		{"with a nonce the table can't hold", own, strings.Repeat("n", 256), http.StatusUnprocessableEntity},
	} {
		resp := post(t, adminPath("/proof/generate"), map[string]any{"identity_id": tc.id, "audience": "https://a.example.test", "nonce": tc.nonce},
			map[string]string{"Authorization": "Bearer " + token})
		_ = resp.Body.Close()
		assert.Equal(t, tc.want, resp.StatusCode, tc.what)
	}
}

// A credential revoked while it is being rotated, here by another rotation,
// must not come back as a new one.
func TestRotate_OnceUnderConcurrency(t *testing.T) {
	token, identityID := issueClientCredentialsToken(t, "rotate-race")
	path := adminPath("/credentials/" + credentialIDOf(t, jtiOf(t, token)) + "/rotate")

	const workers = 8
	requests := make([]*http.Request, workers)
	for i := range requests {
		requests[i] = newRequest(t, http.MethodPost, path, nil, adminHeaders())
	}
	statuses := make([]int, workers)
	var wg sync.WaitGroup
	for i, req := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := http.DefaultClient.Do(req); err == nil {
				statuses[i] = resp.StatusCode
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()

	count := map[int]int{}
	for _, status := range statuses {
		count[status]++
	}
	assert.Equal(t, map[int]int{http.StatusCreated: 1, http.StatusConflict: workers - 1}, count)
	live, err := testDB.NewSelect().Table("issued_credentials").
		Where("identity_id = ? AND NOT is_revoked", identityID).Count(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 1, live, "the replacements nobody received are revoked")
}
