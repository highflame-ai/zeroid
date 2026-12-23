package integration_test

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests for client_secret_basic support on the introspection (RFC 7662) and
// revocation (RFC 7009) endpoints. The endpoints accept client credentials
// either as body fields (client_secret_post) or via the Authorization header
// (client_secret_basic, RFC 6749 §2.3.1); using both at once is rejected per
// RFC 6749 §2.3.
//
// Run in isolation:
//
//	go test ./tests/integration/ -run 'TestInspectionBasicAuth' -count=1

// basicAuthHeader builds an RFC 6749 §2.3.1 Basic credential header.
func basicAuthHeader(clientID, clientSecret string) map[string]string {
	cred := base64.StdEncoding.EncodeToString([]byte(clientID + ":" + clientSecret))
	return map[string]string{"Authorization": "Basic " + cred}
}

// inspectionFixture mints a token plus the confidential client that owns it.
func inspectionFixture(t *testing.T, prefix string) (token string, client oauthClientResp) {
	t.Helper()
	agentID := uid(prefix)
	registerIdentity(t, agentID, []string{"data:read"})
	client = registerOAuthClient(t, agentID, []string{"data:read"})
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type":    "client_credentials",
		"account_id":    testAccountID,
		"project_id":    testProjectID,
		"client_id":     client.ClientID,
		"client_secret": client.ClientSecret,
		"scope":         "data:read",
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["access_token"].(string), client
}

// TestInspectionBasicAuth_IntrospectAcceptsBasic verifies a valid
// client_secret_basic header authenticates an introspection call.
func TestInspectionBasicAuth_IntrospectAcceptsBasic(t *testing.T) {
	token, client := inspectionFixture(t, "basic-introspect")

	resp := post(t, "/oauth2/token/introspect", map[string]any{
		"token": token,
	}, basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, true, body["active"], "valid token introspected with Basic auth must be active")
}

// TestInspectionBasicAuth_IntrospectRejectsWrongBasicSecret verifies a wrong
// secret in the Basic header is rejected with invalid_client and the RFC 6749
// §5.2 WWW-Authenticate echo.
func TestInspectionBasicAuth_IntrospectRejectsWrongBasicSecret(t *testing.T) {
	token, client := inspectionFixture(t, "basic-introspect-bad")

	resp := post(t, "/oauth2/token/introspect", map[string]any{
		"token": token,
	}, basicAuthHeader(client.ClientID, "definitely-the-wrong-secret"))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Basic",
		"401 on a Basic attempt must carry a Basic WWW-Authenticate challenge (RFC 6749 §5.2)")
	body := decode(t, resp)
	assert.Equal(t, "invalid_client", body["error"])
}

// TestInspectionBasicAuth_RejectsBothMethods verifies that presenting Basic
// header credentials AND body credentials in the same request is rejected
// (RFC 6749 §2.3: at most one client authentication method per request).
func TestInspectionBasicAuth_RejectsBothMethods(t *testing.T) {
	token, client := inspectionFixture(t, "basic-both-methods")

	resp := post(t, "/oauth2/token/introspect", map[string]any{
		"token":         token,
		"client_id":     client.ClientID,
		"client_secret": client.ClientSecret,
	}, basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "invalid_request", body["error"])
}

// TestInspectionBasicAuth_RevokeAcceptsBasic verifies a valid
// client_secret_basic header authenticates a revocation call, and the token
// is actually revoked.
func TestInspectionBasicAuth_RevokeAcceptsBasic(t *testing.T) {
	token, client := inspectionFixture(t, "basic-revoke")

	resp := post(t, "/oauth2/token/revoke", map[string]any{
		"token": token,
	}, basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	assert.False(t, introspect(t, token)["active"].(bool), "token must be inactive after Basic-authed revoke")
}

// TestInspectionBasicAuth_RevokeRejectsWrongBasicSecret verifies the revoke
// endpoint rejects a wrong Basic secret with invalid_client — the RFC 7009
// §2.2.1 carve-out from the always-200 contract — and does NOT revoke.
func TestInspectionBasicAuth_RevokeRejectsWrongBasicSecret(t *testing.T) {
	token, client := inspectionFixture(t, "basic-revoke-bad")

	resp := post(t, "/oauth2/token/revoke", map[string]any{
		"token": token,
	}, basicAuthHeader(client.ClientID, "definitely-the-wrong-secret"))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Basic")
	_ = resp.Body.Close()

	assert.True(t, introspect(t, token)["active"].(bool), "token must remain active after rejected revoke")
}

// TestInspectionBasicAuth_MalformedBasicHeaderRejected verifies a Basic header
// that is not valid base64 (or lacks the id:secret shape) is invalid_request.
func TestInspectionBasicAuth_MalformedBasicHeaderRejected(t *testing.T) {
	token, _ := inspectionFixture(t, "basic-malformed")

	resp := post(t, "/oauth2/token/introspect", map[string]any{
		"token": token,
	}, map[string]string{"Authorization": "Basic not-base64!!"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "invalid_request", body["error"])
}

// ── client_secret_basic over application/x-www-form-urlencoded ───────────────
//
// The JSON cases above use post(); these mirror the meaningful ones over the
// form wire, since form-encoding is the canonical content type for these
// endpoints (RFC 6749 §2.3 / 7662 §2.1 / 7009 §2.1) and the realistic shape a
// stock OAuth client pairs with a Basic header. The form body and the
// Authorization header are decoded by independent paths (the form-compat
// middleware vs the huma header binding), so exercising them together is the
// gap these cover. The malformed-header and metadata cases are content-type
// agnostic (header parsing is identical; metadata is a GET), so they are not
// duplicated.

// postFormWithHeaders posts a form-encoded body with extra headers. postForm in
// oauth_form_compat_test.go sets no headers, so this is its header-carrying
// analogue — the form equivalent of post(body, headers).
func postFormWithHeaders(t *testing.T, path string, form url.Values, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, testServer.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

// TestInspectionBasicAuth_IntrospectAcceptsBasic_Form is the form-encoded twin
// of TestInspectionBasicAuth_IntrospectAcceptsBasic.
func TestInspectionBasicAuth_IntrospectAcceptsBasic_Form(t *testing.T) {
	token, client := inspectionFixture(t, "basic-introspect-form")

	resp := postFormWithHeaders(t, "/oauth2/token/introspect",
		url.Values{"token": {token}},
		basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, true, body["active"], "valid token introspected with form body + Basic auth must be active")
}

// TestInspectionBasicAuth_IntrospectRejectsWrongBasicSecret_Form is the
// form-encoded twin of the wrong-secret rejection.
func TestInspectionBasicAuth_IntrospectRejectsWrongBasicSecret_Form(t *testing.T) {
	token, client := inspectionFixture(t, "basic-introspect-form-bad")

	resp := postFormWithHeaders(t, "/oauth2/token/introspect",
		url.Values{"token": {token}},
		basicAuthHeader(client.ClientID, "definitely-the-wrong-secret"))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Basic",
		"401 on a Basic attempt must carry a Basic WWW-Authenticate challenge (RFC 6749 §5.2)")
	body := decode(t, resp)
	assert.Equal(t, "invalid_client", body["error"])
}

// TestInspectionBasicAuth_RejectsBothMethods_Form verifies the one-method rule
// (RFC 6749 §2.3) holds when the duplicate credentials arrive as form fields
// alongside a Basic header.
func TestInspectionBasicAuth_RejectsBothMethods_Form(t *testing.T) {
	token, client := inspectionFixture(t, "basic-both-methods-form")

	resp := postFormWithHeaders(t, "/oauth2/token/introspect",
		url.Values{
			"token":         {token},
			"client_id":     {client.ClientID},
			"client_secret": {client.ClientSecret},
		},
		basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "invalid_request", body["error"])
}

// TestInspectionBasicAuth_RevokeAcceptsBasic_Form is the form-encoded twin of
// the revoke happy path; confirms the token is actually revoked.
func TestInspectionBasicAuth_RevokeAcceptsBasic_Form(t *testing.T) {
	token, client := inspectionFixture(t, "basic-revoke-form")

	resp := postFormWithHeaders(t, "/oauth2/token/revoke",
		url.Values{"token": {token}},
		basicAuthHeader(client.ClientID, client.ClientSecret))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	assert.False(t, introspect(t, token)["active"].(bool), "token must be inactive after form+Basic-authed revoke")
}

// TestInspectionBasicAuth_MetadataAdvertisesAuthMethods verifies the RFC 8414
// document advertises the supported client auth methods for both endpoints.
func TestInspectionBasicAuth_MetadataAdvertisesAuthMethods(t *testing.T) {
	methodsFor := func(key string) []any {
		resp := get(t, "/.well-known/oauth-authorization-server", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		methods, ok := decode(t, resp)[key].([]any)
		require.True(t, ok, "metadata must include %s", key)
		return methods
	}
	// "private_key_jwt" joined both lists in zeroid#206, when these endpoints
	// gained RFC 7523 §2.2 client-assertion support. "none" is advertised for
	// revocation, where a public client may revoke tokens issued to it (RFC
	// 7009 §2.1), and not for introspection, which refuses a public client.
	assert.ElementsMatch(t,
		[]any{"client_secret_post", "client_secret_basic", "private_key_jwt", "none"},
		methodsFor("revocation_endpoint_auth_methods_supported"))
	assert.ElementsMatch(t,
		[]any{"client_secret_post", "client_secret_basic", "private_key_jwt"},
		methodsFor("introspection_endpoint_auth_methods_supported"))

	// The legacy posture still accepts a public client on introspection, so
	// it lists "none" again.
	testZeroIDServer.SetLegacyPublicClientInspection(true)
	t.Cleanup(func() { testZeroIDServer.SetLegacyPublicClientInspection(false) })
	assert.ElementsMatch(t,
		[]any{"client_secret_post", "client_secret_basic", "private_key_jwt", "none"},
		methodsFor("introspection_endpoint_auth_methods_supported"))
}

// RFC 8414 §2 makes *_endpoint_auth_signing_alg_values_supported REQUIRED once
// the corresponding *_auth_methods_supported list contains private_key_jwt.
//
// Advertising private_key_jwt for introspection and revocation without them made
// the discovery document non-conformant — the same strict-parser failure class
// as #263, and self-defeating for a change whose whole point is that the
// advertisement is finally honest.
func TestRFC8414_SigningAlgsPresentWhereverPrivateKeyJWTIsAdvertised(t *testing.T) {
	resp := get(t, "/.well-known/oauth-authorization-server", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)

	for _, endpoint := range []string{"token", "introspection", "revocation"} {
		methods, ok := body[endpoint+"_endpoint_auth_methods_supported"].([]any)
		require.True(t, ok, "metadata must include %s_endpoint_auth_methods_supported", endpoint)

		advertisesKeyAuth := false
		for _, m := range methods {
			if m == "private_key_jwt" || m == "client_secret_jwt" {
				advertisesKeyAuth = true
			}
		}
		if !advertisesKeyAuth {
			continue
		}

		algs, ok := body[endpoint+"_endpoint_auth_signing_alg_values_supported"].([]any)
		require.True(t, ok,
			"%s_endpoint_auth_methods_supported advertises private_key_jwt, so RFC 8414 §2 makes "+
				"%s_endpoint_auth_signing_alg_values_supported REQUIRED", endpoint, endpoint)
		assert.NotEmpty(t, algs, "an empty alg list tells a client nothing it can sign with")
		assert.NotContains(t, algs, "none", "alg=none must never be advertised for client authentication")
		assert.NotContains(t, algs, "HS256", "symmetric algs are not usable for private_key_jwt")
	}
}
