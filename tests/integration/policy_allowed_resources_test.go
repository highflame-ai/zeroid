// Coverage for credential policy allowed_resources: resource eligibility.
//
// A `resource` binding says where a token may be used, but the caller picks
// it. allowed_resources says which resources an identity may get a token for
// at all: a request naming another resource, or none, is refused with
// invalid_target (RFC 8707 §2).

package integration_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ticketsMCP = "https://tickets.example.com/mcp"
	hrMCP      = "https://hr.example.com/mcp"
)

// resourcePolicyClient registers an identity governed by a policy that allows
// client_credentials for data:read on the given resources, and returns the
// policy ID and a client_credentials body for it.
func resourcePolicyClient(t *testing.T, prefix string, resources []string) (string, map[string]any) {
	t.Helper()
	resp := post(t, adminPath("/credential-policies"), map[string]any{
		"name":                uid(prefix + "-policy"),
		"max_ttl_seconds":     3600,
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"data:read"},
		"allowed_resources":   resources,
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	policy := decode(t, resp)
	assert.Equal(t, toAnySlice(resources), policy["allowed_resources"], "the list round-trips")
	policyID := policy["id"].(string)

	agentID := uid(prefix)
	registerIdentityWithPolicy(t, agentID, policyID, "", []string{"data:read"}, adminHeaders())
	client := registerOAuthClient(t, agentID, []string{"data:read"})
	return policyID, map[string]any{
		"grant_type":    "client_credentials",
		"client_id":     client.ClientID,
		"client_secret": client.ClientSecret,
		"account_id":    testAccountID,
		"project_id":    testProjectID,
		"scope":         "data:read",
	}
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func tokenWithResource(t *testing.T, body map[string]any, resource string) (int, map[string]any) {
	t.Helper()
	b := make(map[string]any, len(body)+1)
	for k, v := range body {
		b[k] = v
	}
	if resource != "" {
		b["resource"] = resource
	}
	resp := post(t, "/oauth2/token", b, nil)
	return resp.StatusCode, decode(t, resp)
}

func TestPolicyAllowedResources_ResourceEligibility(t *testing.T) {
	policyID, body := resourcePolicyClient(t, "allowed-res", []string{ticketsMCP})

	t.Run("a listed resource is bound", func(t *testing.T) {
		status, out := tokenWithResource(t, body, ticketsMCP)
		require.Equal(t, http.StatusOK, status, "%v", out)
		claims := decodeJWTPayload(t, out["access_token"].(string))
		assert.Equal(t, []string{ticketsMCP}, resourceClaimOf(t, claims))
	})

	t.Run("another resource is refused with invalid_target", func(t *testing.T) {
		status, out := tokenWithResource(t, body, hrMCP)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_target", out["error"], "%v", out)
	})

	t.Run("no resource is refused, since an unbound token works everywhere", func(t *testing.T) {
		status, out := tokenWithResource(t, body, "")
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_target", out["error"], "%v", out)
	})

	t.Run("clearing the list lifts the restriction", func(t *testing.T) {
		resp := doRequest(t, http.MethodPatch, adminPath("/credential-policies/"+policyID), map[string]any{"allowed_resources": []string{}}, adminHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Nil(t, decode(t, resp)["allowed_resources"])

		status, out := tokenWithResource(t, body, hrMCP)
		assert.Equal(t, http.StatusOK, status, "%v", out)
		status, out = tokenWithResource(t, body, "")
		assert.Equal(t, http.StatusOK, status, "%v", out)
	})
}

func TestPolicyAllowedResources_RejectsMalformedEntries(t *testing.T) {
	for _, bad := range []string{"/mcp", "https://tickets.example.com/mcp#frag", ""} {
		resp := post(t, adminPath("/credential-policies"), map[string]any{
			"name":              uid("bad-res"),
			"allowed_resources": []string{bad},
		}, adminHeaders())
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%q must be refused", bad)
		_ = resp.Body.Close()
	}
}
