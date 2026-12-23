// service_tokens.exchange_only_resources: a listed resource reaches a token's
// aud only through the on-behalf exchange of the client it is listed under.
// Every other route that could mint it is refused, because a third party that
// trusts the audience (a cloud platform's federation policy) cannot tell the
// routes apart.
package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	exchangeOnlyResource  = "https://cloud.example.test/oidc"
	exchangeOnlyNamespace = "https://gateway.example.test/federated/"
)

// withExchangeOnly lists exchangeOnlyResource under the gateway client until
// the test ends.
func withExchangeOnly(t *testing.T) {
	t.Helper()
	cfg := testServiceTokens
	cfg.ExchangeOnlyResources = map[string][]string{testOnBehalfClient: {exchangeOnlyResource, exchangeOnlyNamespace}}
	testZeroIDServer.SetServiceTokens(cfg)
	t.Cleanup(func() { testZeroIDServer.SetServiceTokens(testServiceTokens) })
}

func TestExchangeOnlyResources(t *testing.T) {
	gw, jb := gateway(t), jobs(t)
	subject := brokerSession(t, testAccountID, testProjectID, uid("xo-user"), nil)["access_token"].(string)
	withExchangeOnly(t)

	t.Run("the listed client's on-behalf exchange mints it", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", gw.auth(t, onBehalf(subject, exchangeOnlyResource)), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		claims := decodeJWTPayload(t, got["access_token"].(string))
		assert.Equal(t, []any{exchangeOnlyResource}, claims["aud"])
		assert.Equal(t, testProjectID, claims["project_id"])
		// An assertion for a third party's federation, not an access token:
		// the header and the RFC 8693 response fields say the same.
		assert.Equal(t, "JWT", headerTyp(t, got["access_token"].(string)))
		assert.Equal(t, "urn:ietf:params:oauth:token-type:jwt", got["issued_token_type"])
		assert.Equal(t, "N_A", got["token_type"])
	})

	t.Run("a DPoP proof does not bind it to a key", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		exchange := func(resource string) map[string]any {
			code, got := postStatus(t, "/oauth2/token", gw.auth(t, onBehalf(subject, resource)),
				map[string]string{"DPoP": buildCustomDPoPProof(t, key, nil, nil)})
			require.Equal(t, http.StatusOK, code, "%v", got)
			return got
		}

		got := exchange(exchangeOnlyResource)
		assert.NotContains(t, decodeJWTPayload(t, got["access_token"].(string)), "cnf")
		assert.NotContains(t, introspect(t, got["access_token"].(string)), "cnf")
		assert.Equal(t, "N_A", got["token_type"])

		// The same exchange for any other resource is still bound.
		got = exchange(receiverResource)
		assert.Contains(t, decodeJWTPayload(t, got["access_token"].(string)), "cnf")
		assert.Equal(t, "DPoP", got["token_type"])
	})

	t.Run("another service's on-behalf exchange is refused", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, exchangeOnlyResource)), nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
	})

	t.Run("even the listed client is refused on client_credentials", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", gw.auth(t, map[string]any{
			"grant_type": "client_credentials", "resource": exchangeOnlyResource,
		}), nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
	})

	t.Run("the asserted-tenant grant is refused", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", jb.auth(t, map[string]any{
			"grant_type": assertedGrant, "account_id": testAccountID, "project_id": testProjectID,
			"resource": exchangeOnlyResource,
		}), nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
	})

	t.Run("a person's session bound to it is refused", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", broker(t).auth(t, map[string]any{
			"grant_type": testUserSessionResourceGrant, "account_id": testAccountID, "project_id": testProjectID,
			"user_id": uid("xo-session"), "resource": exchangeOnlyResource,
		}), nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
	})

	agentKey := generateKey(t)
	identity := registerIdentity(t, uid("xo-agent"), []string{"data:read"}, ecPublicKeyPEM(t, agentKey))

	t.Run("the admin issue route is refused, in any position of aud", func(t *testing.T) {
		resp := post(t, adminPath("/credentials/issue"), map[string]any{
			"identity_id": identity.ID, "scopes": []string{"data:read"},
			"audience": []string{"https://other.example.test", exchangeOnlyResource},
		}, adminHeaders())
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", decode(t, resp))
	})

	t.Run("a proof token for it is refused", func(t *testing.T) {
		tokResp := post(t, "/oauth2/token", map[string]any{
			"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":  buildAssertion(t, agentKey, identity.WIMSEURI),
			"scope":      "data:read",
		}, nil)
		require.Equal(t, http.StatusOK, tokResp.StatusCode)
		accessTok, _ := decode(t, tokResp)["access_token"].(string)
		resp := post(t, adminPath("/proof/generate"), map[string]any{
			"identity_id": identity.ID, "audience": exchangeOnlyResource, "nonce": uid("xo-nonce"),
		}, map[string]string{"Authorization": "Bearer " + accessTok})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", decode(t, resp))
	})

	t.Run("a refused authorization code is not spent", func(t *testing.T) {
		verifier, challenge := buildPKCEPair(t)
		authCode := buildAuthCode(t, testMCPClientID, uid("xo-ac"), testRedirectURI, challenge, []string{"data:read"})
		body := map[string]any{
			"grant_type": "authorization_code", "client_id": testMCPClientID, "code": authCode,
			"code_verifier": verifier, "redirect_uri": testRedirectURI, "resource": exchangeOnlyResource,
		}
		code, got := postStatus(t, "/oauth2/token", body, nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
		body["resource"] = receiverResource
		code, got = postStatus(t, "/oauth2/token", body, nil)
		require.Equal(t, http.StatusOK, code, "the retry must find the code unspent: %v", got)
	})

	t.Run("a namespace covers every resource under it", func(t *testing.T) {
		under := exchangeOnlyNamespace + "workspace-123"
		code, got := postStatus(t, "/oauth2/token", gw.auth(t, onBehalf(subject, under)), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		assert.Equal(t, []any{under}, decodeJWTPayload(t, got["access_token"].(string))["aud"])
		assert.Equal(t, "JWT", headerTyp(t, got["access_token"].(string)))
		code, got = postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, under)), nil)
		requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
	})

	t.Run("another spelling of a listed resource is the same resource", func(t *testing.T) {
		// The spellings themselves are ResourceCovers' unit test; this checks the
		// exchange-only path uses it, for a namespace and an exact entry.
		for _, spelling := range []string{
			"https://GATEWAY.example.test:443/federated/workspace-123",
			"https://CLOUD.example.test./oidc",
		} {
			code, got := postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, spelling)), nil)
			requireSvcRefused(t, http.StatusBadRequest, "invalid_target", got, code)
		}
	})

	t.Run("an unlisted resource is unaffected", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, receiverResource)), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		assert.Equal(t, "at+jwt", headerTyp(t, got["access_token"].(string)),
			"a token with no exchange-only audience keeps the access-token type")
		assert.Equal(t, issuedTokenTypeAccessToken, got["issued_token_type"])
		assert.Equal(t, "Bearer", got["token_type"])
		nearMiss := "https://gateway.example.test/federated-x"
		code, got = postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, nearMiss)), nil)
		require.Equal(t, http.StatusOK, code, "a value that only shares the namespace's text is not under it: %v", got)
	})

	t.Run("reloading the settings drops the list", func(t *testing.T) {
		testZeroIDServer.SetServiceTokens(testServiceTokens)
		code, got := postStatus(t, "/oauth2/token", jb.auth(t, onBehalf(subject, exchangeOnlyResource)), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
	})
}
