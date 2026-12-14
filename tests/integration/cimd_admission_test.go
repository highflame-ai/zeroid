// End-to-end coverage for per-account CIMD admission: each account decides
// which Client ID Metadata Document clients its people may authorize, checked
// after sign-in at /oauth2/authorize and again on every refresh_token grant.
// docs/cimd.md ("Per-account admission") is the contract.
//
// Admission entries are host names, never IP literals, so these clients must
// be reached by name. The document origin is one httptest TLS listener; the
// fetcher dials it for every host and verifies its certificate as
// example.com, the name the httptest certificate carries. Certificate
// verification stays on.
package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cimdAdmissionPartnerCallback is a remote https callback on a host that is
// not the client_id host. Every document below lists it.
const cimdAdmissionPartnerCallback = "https://cb.partner.example.net/cb"

// newCIMDNamedOrigin serves a public CIMD document at every https URL on
// every host. Each document lists a loopback callback, a callback on its own
// host and cimdAdmissionPartnerCallback, and declares refresh_token.
func newCIMDNamedOrigin(t *testing.T) *http.Client {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientID := "https://" + r.Host + r.URL.Path
		doc := map[string]any{
			"client_id":   clientID,
			"client_name": "cimd admission test client",
			"redirect_uris": []string{
				cimdTestRedirectURI,
				"https://" + r.Host + "/cb",
				cimdAdmissionPartnerCallback,
			},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_method": "none",
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(ts.Close)

	tr := ts.Client().Transport.(*http.Transport).Clone()
	addr := ts.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	tr.TLSClientConfig.ServerName = "example.com"
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// cimdAdmissionClientID returns a fresh client_id on host, so the resolution
// cache never carries a result from one case into another.
func cimdAdmissionClientID(host string) string {
	return "https://" + host + "/" + uid("adm") + "/client.json"
}

type cimdAdmissionCase struct {
	srvURL  string
	account string
}

func newCIMDAdmissionCase(t *testing.T, srvURL string) cimdAdmissionCase {
	t.Helper()
	return cimdAdmissionCase{srvURL: srvURL, account: uid("acct-cimd-adm")}
}

// admin calls an admin route as the case's account.
func (c cimdAdmissionCase) admin(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.srvURL+adminPath(path), rd)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Account-ID", c.account)
	req.Header.Set("X-Project-ID", "proj-cimd-adm")
	req.Header.Set("X-User-ID", "admin@example.com")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (c cimdAdmissionCase) setPolicy(t *testing.T, mode string, domains ...string) {
	t.Helper()
	if domains == nil {
		domains = []string{}
	}
	status, body := c.admin(t, http.MethodPut, "/cimd-admission", map[string]any{"mode": mode, "domains": domains})
	require.Equal(t, http.StatusOK, status, "set policy: %v", body)
}

// authorize posts the authorization request as the case's account and returns
// the response, which is not followed.
func (c cimdAdmissionCase) authorize(t *testing.T, clientID, redirectURI, challenge string) *http.Response {
	t.Helper()
	return cimdAuthorize(t, c.srvURL, url.Values{
		"client_id":              {clientID},
		"redirect_uri":           {redirectURI},
		"response_type":          {"code"},
		"code_challenge":         {challenge},
		"code_challenge_method":  {"S256"},
		"test_principal_account": {c.account},
		"test_principal_project": {"proj-cimd-adm"},
		"test_principal_user":    {"user-cimd-adm"},
	})
}

// tokens runs the authorization_code flow with a loopback callback and returns
// the access and refresh tokens.
func (c cimdAdmissionCase) tokens(t *testing.T, clientID string) (accessToken, refreshToken string) {
	t.Helper()
	verifier, challenge := buildPKCEPair(t)
	resp := c.authorize(t, clientID, cimdTestRedirectURI, challenge)
	require.Equal(t, http.StatusFound, resp.StatusCode, "authorize: %s", readBody(t, resp))
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "Location must carry a code: %s", resp.Header.Get("Location"))
	return cimdTokenPair(t, postFederation(t, c.srvURL, map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     clientID,
		"code":          code,
		"code_verifier": verifier,
		"redirect_uri":  cimdTestRedirectURI,
	}))
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// requireRefusedWithoutRedirect asserts the 403 unauthorized_client answer:
// a JSON body and no Location (draft-03 §6.1).
func requireRefusedWithoutRedirect(t *testing.T, resp *http.Response, refusedHost string) {
	t.Helper()
	body := readBody(t, resp)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "body: %s", body)
	assert.Empty(t, resp.Header.Get("Location"), "a refusal must never redirect to the client")
	var e map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &e), "body: %s", body)
	assert.Equal(t, "unauthorized_client", e["error"])
	assert.Contains(t, e["error_description"], refusedHost)
}

func TestCIMDAdmission_Authorize(t *testing.T) {
	docClient := newCIMDNamedOrigin(t)
	srvURL := newCIMDZeroID(t, docClient).URL

	t.Run("an account with no policy admits any client", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("tools.example.org"), cimdAdmissionPartnerCallback, challenge)
		require.Equal(t, http.StatusFound, resp.StatusCode, "%s", readBody(t, resp))
		assert.True(t, strings.HasPrefix(resp.Header.Get("Location"), cimdAdmissionPartnerCallback+"?"))
	})

	t.Run("a listed host is admitted", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed", "app.example.com")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("app.example.com"), cimdTestRedirectURI, challenge)
		require.Equal(t, http.StatusFound, resp.StatusCode, "%s", readBody(t, resp))
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.NotEmpty(t, loc.Query().Get("code"))
	})

	t.Run("a wildcard admits a host below it, and a callback on the client host", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed", "*.example.com")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("eu.app.example.com"), "https://eu.app.example.com/cb", challenge)
		require.Equal(t, http.StatusFound, resp.StatusCode, "%s", readBody(t, resp))
	})

	t.Run("an unlisted host is refused with no redirect", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed", "app.example.com")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("tools.example.org"), cimdTestRedirectURI, challenge)
		requireRefusedWithoutRedirect(t, resp, "tools.example.org")
	})

	t.Run("listed mode with no entries refuses every client", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("app.example.com"), cimdTestRedirectURI, challenge)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "%s", readBody(t, resp))
		assert.Empty(t, resp.Header.Get("Location"))
	})

	t.Run("a remote callback on an unlisted host is refused", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed", "app.example.com")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("app.example.com"), cimdAdmissionPartnerCallback, challenge)
		requireRefusedWithoutRedirect(t, resp, "cb.partner.example.net")
	})

	t.Run("a remote callback on a listed host is admitted", func(t *testing.T) {
		c := newCIMDAdmissionCase(t, srvURL)
		c.setPolicy(t, "listed", "app.example.com", "*.partner.example.net")
		_, challenge := buildPKCEPair(t)
		resp := c.authorize(t, cimdAdmissionClientID("app.example.com"), cimdAdmissionPartnerCallback, challenge)
		require.Equal(t, http.StatusFound, resp.StatusCode, "%s", readBody(t, resp))
	})

	t.Run("the policy belongs to one account", func(t *testing.T) {
		strict := newCIMDAdmissionCase(t, srvURL)
		strict.setPolicy(t, "listed", "app.example.com")
		other := newCIMDAdmissionCase(t, srvURL)
		clientID := cimdAdmissionClientID("tools.example.org")

		_, challenge := buildPKCEPair(t)
		requireRefusedWithoutRedirect(t, strict.authorize(t, clientID, cimdTestRedirectURI, challenge), "tools.example.org")
		resp := other.authorize(t, clientID, cimdTestRedirectURI, challenge)
		require.Equal(t, http.StatusFound, resp.StatusCode, "another account's policy must not apply: %s", readBody(t, resp))
	})
}

// Before sign-in no account has admitted the client, so an automatic error is
// not redirected to a remote https callback. A GET without a credential is the
// ordinary "not signed in" case and fails before admission.
func TestCIMDAdmission_ErrorBeforeAdmission(t *testing.T) {
	docClient := newCIMDNamedOrigin(t)
	srvURL := newCIMDZeroID(t, docClient).URL
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	get := func(t *testing.T, clientID, redirectURI string) *http.Response {
		t.Helper()
		_, challenge := buildPKCEPair(t)
		q := url.Values{
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"state":                 {"s1"},
		}
		resp, err := noFollow.Get(srvURL + "/oauth2/authorize?" + q.Encode())
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	t.Run("a remote https callback gets the error body", func(t *testing.T) {
		resp := get(t, cimdAdmissionClientID("tools.example.org"), cimdAdmissionPartnerCallback)
		body := readBody(t, resp)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body: %s", body)
		assert.Empty(t, resp.Header.Get("Location"), "no redirect to a callback no account has admitted")
		assert.Contains(t, body, "invalid_client")
	})

	t.Run("a loopback callback still gets the error redirect", func(t *testing.T) {
		resp := get(t, cimdAdmissionClientID("tools.example.org"), cimdTestRedirectURI)
		require.Equal(t, http.StatusFound, resp.StatusCode, "%s", readBody(t, resp))
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", loc.Query().Get("error"))
		assert.Equal(t, "s1", loc.Query().Get("state"))
	})
}

// The refresh_token grant checks the refresh token's account again. A refusal
// does not revoke the token, so it works again after re-admission.
func TestCIMDAdmission_Refresh(t *testing.T) {
	docClient := newCIMDNamedOrigin(t)
	srvURL := newCIMDZeroID(t, docClient).URL

	c := newCIMDAdmissionCase(t, srvURL)
	clientID := cimdAdmissionClientID("app.example.com")
	_, rt1 := c.tokens(t, clientID)
	_, rt2 := cimdTokenPair(t, cimdPublicRefresh(t, srvURL, clientID, rt1))

	c.setPolicy(t, "listed", "other.example.com")
	refused := cimdPublicRefresh(t, srvURL, clientID, rt2)
	require.Equal(t, http.StatusUnauthorized, refused.StatusCode, "%s", refused.RawBody)
	assert.Equal(t, "invalid_client", refused.Error)
	assert.Contains(t, refused.RawBody, "app.example.com")

	// Refused again, not reported as reuse: the refusal did not consume it.
	again := cimdPublicRefresh(t, srvURL, clientID, rt2)
	require.Equal(t, http.StatusUnauthorized, again.StatusCode, "%s", again.RawBody)
	assert.Equal(t, "invalid_client", again.Error)

	c.setPolicy(t, "listed", "app.example.com")
	_, rt3 := cimdTokenPair(t, cimdPublicRefresh(t, srvURL, clientID, rt2))
	assert.NotEqual(t, rt2, rt3, "the kept token rotates once the account admits the client again")
}

func TestCIMDAdmission_AdminAPI(t *testing.T) {
	docClient := newCIMDNamedOrigin(t)
	srvURL := newCIMDZeroID(t, docClient).URL
	c := newCIMDAdmissionCase(t, srvURL)

	status, body := c.admin(t, http.MethodGet, "/cimd-admission", nil)
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, "any", body["mode"])
	assert.Equal(t, []any{}, body["domains"])
	assert.Equal(t, true, body["cimd_enabled"])
	assert.Equal(t, false, body["deployment_restricted"])
	assert.Nil(t, body["updated_at"], "no policy has been stored")

	status, body = c.admin(t, http.MethodPut, "/cimd-admission", map[string]any{
		"mode":    "listed",
		"domains": []string{"B.example.com", "*.example.net", "b.example.com"},
	})
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, []any{"*.example.net", "b.example.com"}, body["domains"], "normalized, de-duplicated, sorted")
	assert.Equal(t, "admin@example.com", body["updated_by"])
	assert.NotEmpty(t, body["updated_at"])

	status, body = c.admin(t, http.MethodGet, "/cimd-admission", nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "listed", body["mode"])
	assert.Equal(t, []any{"*.example.net", "b.example.com"}, body["domains"])

	for _, bad := range []struct{ entry, code string }{
		{"*.com", "invalid_domain"},
		{"*.github.io", "invalid_domain"},
		{"https://b.example.com", "invalid_domain"},
		{"10.0.0.1", "invalid_domain"},
	} {
		status, body = c.admin(t, http.MethodPut, "/cimd-admission", map[string]any{"mode": "listed", "domains": []string{bad.entry}})
		assert.Equal(t, http.StatusBadRequest, status, "%s: %v", bad.entry, body)
		assert.Equal(t, bad.code, body["code"], "%s: %v", bad.entry, body)
	}

	status, body = c.admin(t, http.MethodGet, "/cimd-admission", nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"*.example.net", "b.example.com"}, body["domains"], "a refused write changes nothing")

	for _, tc := range []struct {
		clientID, redirectURI string
		admitted              bool
		reason, refusedHost   string
	}{
		{"https://b.example.com/c.json", "", true, "", ""},
		{"https://a.example.net/c.json", "http://127.0.0.1:9000/cb", true, "", ""},
		{"https://c.example.com/c.json", "", false, "client_id_host_not_listed", "c.example.com"},
		{"https://b.example.com/c.json", "https://evil.example/cb", false, "redirect_host_not_listed", "evil.example"},
	} {
		status, body = c.admin(t, http.MethodPost, "/cimd-admission/check",
			map[string]any{"client_id": tc.clientID, "redirect_uri": tc.redirectURI})
		require.Equal(t, http.StatusOK, status, "%v", body)
		name := fmt.Sprintf("%s %s", tc.clientID, tc.redirectURI)
		assert.Equal(t, tc.admitted, body["admitted"], name)
		if !tc.admitted {
			assert.Equal(t, tc.reason, body["reason"], name)
			assert.Equal(t, tc.refusedHost, body["refused_host"], name)
			assert.NotEmpty(t, body["description"], name)
		}
	}

	// No tenant, no policy.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srvURL+adminPath("/cimd-admission"), nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
