package integration_test

// Workload Authorization Grant (draft-carleton-workload-authz-grant): a
// platform's Workload Identity Provider signs a JWT typed oauth-wag+jwt for
// one workload, and the workload presents it on the jwt-bearer grant. Here
// the mock cluster plays the WIP: its service account tokens, typed as WAGs.

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/internal/mockidp"
)

const (
	wagTyp          = "oauth-wag+jwt"
	wagGrantProfile = "urn:ietf:params:oauth:grant-profile:wag"
	// wagResource is the MCP server the test agents' policies list. A WAG is
	// redeemed only for a resource its agent's policy lists.
	wagResource = "https://mcp.example.com/mcp"
)

// newWAGFed is a db-mode ZeroID trusting the mock cluster as a WIP, with one
// agent bound to a service account under a policy that allows jwt_bearer.
func newWAGFed(t *testing.T) *workloadFed {
	t.Helper()
	return newWAGFedFor(t, (*mockidp.IdP).K8sIssuer, "system:serviceaccount:agents:"+uid("sa"))
}

// newWAGFedFor is newWAGFed trusting issuer of the federation's mock IdP as
// the WIP, with the agent bound to sub.
func newWAGFedFor(t *testing.T, issuer func(*mockidp.IdP) string, sub string) *workloadFed {
	t.Helper()
	w := &workloadFed{f: newDBFederation(t), tn: newTITenant(t)}
	w.policy = createRichCredentialPolicy(t, map[string]any{
		"name":                uid("wag-policy"),
		"allowed_grant_types": []string{"jwt_bearer", "client_credentials"},
		"allowed_scopes":      []string{"tools:read", "tools:write"},
		"allowed_resources":   []string{wagResource},
		"max_ttl_seconds":     3600,
	}, w.tn.headers)
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":          uid("wag-agent"),
		"identity_type":        "agent",
		"trust_level":          "unverified",
		"owner_user_id":        "user-test-owner",
		"credential_policy_id": w.policy,
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	got := decode(t, resp)
	_ = resp.Body.Close()
	w.agent, w.wimse = got["id"].(string), got["wimse_uri"].(string)

	status, body := w.f.call(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "Mock WIP", "issuer": issuer(w.f.idp),
		"audiences": []string{federationIssuer},
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, status, "create workload row: %v", body)
	w.rowID = body["id"].(string)

	w.sub = sub
	status, body = w.f.bind(t, w.tn, w.rowID, w.sub, w.agent, false)
	require.Equal(t, http.StatusCreated, status, "bind: %v", body)
	return w
}

// mintWAG mints a WAG from f's mock cluster for sub, aud = ZeroID, with a
// fresh jti and the given scope claim, then applies overrides (nil removes a
// claim).
func mintWAG(t *testing.T, f *dbFederation, sub string, overrides map[string]any) string {
	t.Helper()
	claims := merged(map[string]any{"sub": sub, "aud": federationIssuer, "jti": uid("jti"), "scope": "tools:read"}, overrides)
	typ := wagTyp
	tok, _, err := f.idp.Mint(mockidp.MintRequest{Profile: mockidp.ProfileK8sServiceAccount, Claims: claims, HeaderTyp: &typ})
	require.NoError(t, err)
	return tok
}

// redeemWAG presents assertion on the jwt-bearer grant for wagResource, then
// applies extra (nil removes a parameter).
func redeemWAG(t *testing.T, f *dbFederation, assertion string, extra map[string]any) tokenResponse {
	t.Helper()
	body := merged(map[string]any{
		"grant_type": fcJWTBearer,
		"assertion":  assertion,
		"resource":   wagResource,
	}, extra)
	for k, v := range body {
		if v == nil {
			delete(body, k)
		}
	}
	return postFederation(t, f.http.URL, body)
}

func TestWorkloadAuthorizationGrant(t *testing.T) {
	w := newWAGFed(t)

	t.Run("mints a token for the bound agent with no client, no secret and no refresh token", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil), nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, w.wimse, claims["sub"], "the token is the bound agent's")
		assert.Equal(t, w.f.idp.K8sIssuer()+"#"+w.sub, claims["client_id"], "the (WIP, sub) pair, as on the federated path")
		assert.Equal(t, "jwt_bearer", claims["grant_type"])
		assert.Equal(t, wagGrantProfile, claims["grant_profile"])
		assert.Equal(t, "federated_assertion", claims["client_auth"])
		assert.Equal(t, w.tn.account, claims["account_id"], "the tenant comes from the binding")
		assert.Equal(t, "tools:read", claims["scope"], "the scope the WIP asserted")

		var raw map[string]any
		require.NoError(t, json.Unmarshal([]byte(resp.RawBody), &raw))
		assert.NotContains(t, raw, "refresh_token", "§5.2: no refresh token for this grant")
	})

	t.Run("the token outlives the assertion by at most five minutes", func(t *testing.T) {
		// The mock mints five-minute tokens; the policy allows an hour and
		// the federated default is fifteen minutes, so the assertion's five
		// minutes plus the five-minute grace decide.
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil), nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		lifetime := claims["exp"].(float64) - claims["iat"].(float64)
		assert.LessOrEqual(t, lifetime, float64(600))
		assert.Greater(t, lifetime, float64(300))
	})

	t.Run("a WAG is single use", func(t *testing.T) {
		assertion := mintWAG(t, w.f, w.sub, nil)
		require.Equal(t, http.StatusOK, redeemWAG(t, w.f, assertion, nil).StatusCode)
		replay := redeemWAG(t, w.f, assertion, nil)
		assert.Equal(t, http.StatusBadRequest, replay.StatusCode)
		assert.Equal(t, "invalid_grant", replay.Error)
	})

	t.Run("jti is required", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"jti": nil}), nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "invalid_grant", resp.Error)
		assert.Contains(t, resp.RawBody, "jti")
	})

	t.Run("the AS grants a subset of the asserted scope", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"scope": "tools:read tools:write admin"}), nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "tools:read tools:write", decodeJWTPayload(t, resp.AccessToken)["scope"],
			"admin is outside the agent's policy, so it is dropped")
	})

	t.Run("a scope parameter narrows the asserted scope and cannot widen it", func(t *testing.T) {
		asserted := map[string]any{"scope": "tools:read tools:write"}
		narrowed := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, asserted), map[string]any{"scope": "tools:write"})
		require.Equal(t, http.StatusOK, narrowed.StatusCode, "body=%s", narrowed.RawBody)
		assert.Equal(t, "tools:write", decodeJWTPayload(t, narrowed.AccessToken)["scope"])

		widened := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"scope": "tools:read"}), map[string]any{"scope": "tools:write"})
		assert.Equal(t, http.StatusBadRequest, widened.StatusCode, "body=%s", widened.RawBody)
		assert.Equal(t, "invalid_scope", widened.Error)
	})

	t.Run("resource binds the token's audience", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil), nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, []any{wagResource}, claims["resource"])
	})

	t.Run("a grant naming no resource is invalid_target and is not spent", func(t *testing.T) {
		grant := mintWAG(t, w.f, w.sub, nil)
		requireRefused(t, redeemWAG(t, w.f, grant, map[string]any{"resource": nil}), "invalid_target")
		resp := redeemWAG(t, w.f, grant, nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "the refusal read only the request: body=%s", resp.RawBody)
	})

	t.Run("a resource the agent's policy does not list is invalid_target", func(t *testing.T) {
		requireRefused(t, redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil),
			map[string]any{"resource": "https://hr.example.com/mcp"}), "invalid_target")
	})

	t.Run("client authentication is refused", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil), map[string]any{"client_id": "c", "client_secret": "s"})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "invalid_request", resp.Error)
	})

	t.Run("an unbound workload is refused with invalid_grant, not invalid_client", func(t *testing.T) {
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, "system:serviceaccount:agents:"+uid("stranger"), nil), nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "invalid_grant", resp.Error)
	})

	t.Run("an assertion from an untrusted WIP gets the generic refusal", func(t *testing.T) {
		const untrusted = "https://untrusted-wip.example"
		resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"iss": untrusted}), nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "invalid_grant", resp.Error)
		assert.NotContains(t, resp.RawBody, untrusted)
	})

	t.Run("a WAG is not a client assertion", func(t *testing.T) {
		resp := w.clientCredentials(t, mintWAG(t, w.f, w.sub, nil), nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "invalid_client", resp.Error)
	})

	t.Run("one platform token is redeemed once across the two grants", func(t *testing.T) {
		// Untyped, it authenticates on client_credentials; the same claims
		// typed as a WAG share its replay key.
		jti := uid("jti")
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"jti": jti}), map[string]any{"resource": wagResource})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		replay := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"jti": jti}), nil)
		assert.Equal(t, http.StatusBadRequest, replay.StatusCode, "body=%s", replay.RawBody)
		assert.Contains(t, replay.RawBody, "already been used")
	})

	t.Run("the AS metadata advertises the profile", func(t *testing.T) {
		resp, err := http.Get(w.f.http.URL + "/.well-known/oauth-authorization-server")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		var md map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&md))
		assert.Contains(t, md["authorization_grant_profiles_supported"], wagGrantProfile)
		assert.Contains(t, md["grant_types_supported"], fcJWTBearer, "§7: the profile needs the jwt-bearer grant listed")
	})
}

// Federating identity is not federating entitlement: under a policy that
// lists no allowed_resources, which elsewhere means no restriction, a WAG is
// refused whatever resource it names.
func TestWorkloadAuthorizationGrant_RequiresAResourceAllowlist(t *testing.T) {
	w := newWAGFed(t)
	resp := doRequest(t, http.MethodPatch, adminPath("/credential-policies/"+w.policy),
		map[string]any{"allowed_resources": []string{}}, w.tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	refused := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, nil), nil)
	requireRefused(t, refused, "invalid_target")
	assert.Contains(t, string(refused.RawBody), "allowed_resources")
}

// An agent the platform vouches for is served on its first WAG when the row
// adopts on first contact (§5.2: the AS does not reject a workload it has not
// seen), and takes the WAG's nickname as its display name.
func TestWorkloadAuthorizationGrant_FirstContact(t *testing.T) {
	w := newFCWorkload(t, zeroid.FirstContactConfig{}, nil)
	policy := createRichCredentialPolicy(t, map[string]any{
		"name":                uid("wag-fc"),
		"allowed_grant_types": []string{"jwt_bearer"},
		"allowed_scopes":      []string{"tools:read"},
		"allowed_resources":   []string{wagResource},
		"max_ttl_seconds":     3600,
	}, w.tn.mappedHeaders)
	w.set(t, merged(adoptSettings(w.tn), map[string]any{"first_contact_credential_policy_id": policy}))
	sub := newSA()

	resp := redeemWAG(t, w.f, mintWAG(t, w.f, sub, map[string]any{"nickname": "Billing reconciler"}), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)

	ids := w.tn.firstContactIdentities(t)
	require.Len(t, ids, 1)
	assert.Equal(t, "active", ids[0]["status"])
	assert.Equal(t, "Billing reconciler", ids[0]["name"], "display only")
	record := ids[0]["metadata"].(map[string]any)["first_contact"].(map[string]any)
	assert.Equal(t, sub, record["subject_key"], "the agent is still identified by its sub")
	assert.Equal(t, "wag", record["grant_type"])
	assert.Equal(t, ids[0]["wimse_uri"], decodeJWTPayload(t, resp.AccessToken)["sub"], "the token is the adopted agent's")
}

// A WAG is a platform token at the AAuth Agent Provider too: it enrolls the
// workload's key. It is not enrolled for refresh, since a refresh would
// outlive the grant (§5.2); the agent comes back with a fresh WAG.
func TestWorkloadAuthorizationGrant_AAuth(t *testing.T) {
	a := newAAuthFed(t, "aauth_agent", "aauth_refresh", "jwt_bearer")

	t.Run("a WAG enrolls a key at /ap/token", func(t *testing.T) {
		res := a.bootstrap(t, newAgentKey(t), mintWAG(t, a.f, a.sub, nil))
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		claims := decodeJWTPayload(t, res.body["agent_token"].(string))
		assert.Equal(t, "aauth:"+a.agent+"@"+aauthHost, claims["sub"])
	})

	t.Run("a key enrolled from a WAG cannot refresh", func(t *testing.T) {
		durable := newAgentKey(t)
		res := a.bootstrap(t, durable, mintWAG(t, a.f, a.sub, nil))
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		eph := newAgentKey(t)
		refreshed := a.refresh(t, eph, namingJWT(t, durable, eph, time.Now().Add(5*time.Minute)))
		assert.Equal(t, http.StatusForbidden, refreshed.status, "body=%v", refreshed.body)
		assert.Equal(t, "denied", refreshed.body["error"])
		assert.Contains(t, refreshed.body["detail"], "cannot refresh")
	})

	t.Run("a key enrolled from an untyped platform token still can", func(t *testing.T) {
		durable := newAgentKey(t)
		res := a.bootstrap(t, durable, a.assertion(t, nil))
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		eph := newAgentKey(t)
		refreshed := a.refresh(t, eph, namingJWT(t, durable, eph, time.Now().Add(5*time.Minute)))
		assert.Equal(t, http.StatusOK, refreshed.status, "body=%v", refreshed.body)
	})

	t.Run("a WAG spent at /ap/token is refused on the jwt-bearer grant", func(t *testing.T) {
		assertion := mintWAG(t, a.f, a.sub, nil)
		require.Equal(t, http.StatusOK, a.bootstrap(t, newAgentKey(t), assertion).status)
		replay := redeemWAG(t, a.f, assertion, nil)
		assert.Equal(t, http.StatusBadRequest, replay.StatusCode, "body=%s", replay.RawBody)
		assert.Equal(t, "invalid_grant", replay.Error)
	})
}
