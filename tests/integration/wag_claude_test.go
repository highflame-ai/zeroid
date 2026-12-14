package integration_test

// Workload Authorization Grants shaped as Claude's platforms sign them, so a
// change that would break redeeming a real Claude grant fails here. The
// shapes follow Anthropic's acceptor documentation:
//
//   - Claude Managed Agents: platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants
//   - Claude Tag: claude.com/docs/claude-tag/admins/federated-access/token-reference
//
// The mock IdP's WIP stands in for Anthropic's issuer, which it cannot serve
// at identity.anthropic.com. Like Anthropic's, it publishes its keys through
// OpenID discovery and signs ES256 grants typed oauth-wag+jwt. What is pinned
// is what ZeroID checks: the signature, the claims and their types, the
// lifetimes, the request, and the response Claude relies on.

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/mockidp"
)

// claudeMinCachedExpiresIn is the shortest expires_in Claude caches an access
// token for. Below it, Claude exchanges a fresh grant on every request.
const claudeMinCachedExpiresIn = 300

// mintClaudeShapedWAG mints an ES256 WAG from f's mock WIP with the given
// lifetime: base, then overrides (nil removes a claim), over the mock's iss,
// iat and fresh jti, with nbf 15 seconds before iat as Anthropic sets it.
func mintClaudeShapedWAG(t *testing.T, f *dbFederation, ttl time.Duration, base, overrides map[string]any) string {
	t.Helper()
	claims := merged(map[string]any{"nbf": time.Now().Add(-15 * time.Second).Unix()}, base, overrides)
	tok, _, err := f.idp.Mint(mockidp.MintRequest{
		Profile: mockidp.ProfileWAG, Claims: claims, TTLSeconds: int(ttl / time.Second),
	})
	require.NoError(t, err)
	return tok
}

// claudeTokenResponse decodes the fields of a token response Claude reads.
func claudeTokenResponse(t *testing.T, resp tokenResponse) (expiresIn float64, raw map[string]any) {
	t.Helper()
	require.NoError(t, json.Unmarshal([]byte(resp.RawBody), &raw))
	expiresIn, ok := raw["expires_in"].(float64)
	require.True(t, ok, "Claude requires expires_in: %s", resp.RawBody)
	return expiresIn, raw
}

func TestWorkloadAuthorizationGrant_ClaudeManagedAgents(t *testing.T) {
	const (
		tenant  = "iss_abcdefghijklmnopqrstuv"
		agentID = "agent_011CYm1BLqPXpQRk5khsSXrs"
	)
	sub := "wimse://identity.anthropic.com/issuers/" + tenant + "/agent/" + agentID
	w := newWAGFedFor(t, (*mockidp.IdP).WIPIssuer, sub)
	base := map[string]any{
		"sub":       sub,
		"aud":       []string{federationIssuer}, // an array holding only the AS's issuer
		"tenant":    tenant,
		"workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ",
		"agent_id":  agentID,
		"nickname":  "Ticket triage",
		"platform":  "managed_agents",
		"scope":     "tools:read",
	}
	grant := func(overrides map[string]any) string {
		// "A grant expires at most 45 seconds after it's issued."
		return mintClaudeShapedWAG(t, w.f, 45*time.Second, base, overrides)
	}
	// The request exactly as Managed Agents sends it: no client, a resource
	// from the MCP server's protected resource metadata, and a scope.
	redeem := func(assertion string) tokenResponse {
		return redeemWAG(t, w.f, assertion, map[string]any{
			"resource": "https://mcp.example.com/mcp",
			"scope":    "tools:read",
		})
	}

	t.Run("a 45-second grant mints a token Claude caches", func(t *testing.T) {
		resp := redeem(grant(nil))
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		expiresIn, raw := claudeTokenResponse(t, resp)
		assert.GreaterOrEqual(t, expiresIn, float64(claudeMinCachedExpiresIn),
			"a token capped at the grant's 45 seconds would be re-exchanged on every request")
		assert.LessOrEqual(t, expiresIn, float64(45+300), "at most five minutes past the grant")
		assert.NotContains(t, raw, "refresh_token", "Anthropic signs a new grant to renew")
		assert.Equal(t, "tools:read", raw["scope"])

		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, w.wimse, claims["sub"], "the agent is identified by (iss, sub)")
		assert.Equal(t, []any{"https://mcp.example.com/mcp"}, claims["aud"], "audience-restricted to the resource")
		assert.Equal(t, wagGrantProfile, claims["grant_profile"])
	})

	t.Run("aud as a plain string is accepted too", func(t *testing.T) {
		resp := redeem(grant(map[string]any{"aud": federationIssuer}))
		assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	})

	t.Run("a grant without scope falls back to the agent's policy", func(t *testing.T) {
		resp := redeemWAG(t, w.f, grant(map[string]any{"scope": nil}), map[string]any{"resource": "https://mcp.example.com/mcp"})
		assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	})

	t.Run("a replayed grant is invalid_grant", func(t *testing.T) {
		assertion := grant(nil)
		require.Equal(t, http.StatusOK, redeem(assertion).StatusCode)
		requireRefused(t, redeem(assertion), "invalid_grant")
	})

	t.Run("another customer's agent is refused", func(t *testing.T) {
		requireRefused(t, redeem(grant(map[string]any{
			"sub":    "wimse://identity.anthropic.com/issuers/iss_other/agent/" + agentID,
			"tenant": "iss_other",
		})), "invalid_grant")
	})
}

func TestWorkloadAuthorizationGrant_ClaudeTag(t *testing.T) {
	const (
		org      = "org_01Hx7rQkPzT9sN3mVbJw2eYd"
		otherOrg = "org_01OTHERORGANIZATION0000"
		agentID  = "cagt_01Mz4kVnXr8TqWb2pLsJ7hYe"
	)
	sub := "wimse://identity.anthropic.com/org/" + org + "/agent/" + agentID
	w := newWAGFedFor(t, (*mockidp.IdP).WIPIssuer, sub)
	// Every Claude Tag organization shares one issuer, so the row pins the
	// organization's tenant claim, as Anthropic requires of every server.
	status, body := w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID, map[string]any{
		"claim_constraints": map[string]any{"tenant": []string{org}},
	}, w.tn.headers)
	require.Equal(t, http.StatusOK, status, "pin tenant: %v", body)

	base := map[string]any{
		"sub":                sub,
		"aud":                []string{federationIssuer}, // a one-element array
		"tenant":             org,
		"agent_id":           agentID,
		"profile_id":         "capp_01Qw9tHnKj5Rz3mXb7PvL2cY",
		"platform":           "slack",
		"slack_workspace_id": "T01HX7RQKPZT",
		"slack_channel_id":   "C01MZ4KVNXRT",
		// No scope and no nickname: Claude Tag sends neither.
	}
	grant := func(overrides map[string]any) string {
		// Tag tokens live ten minutes, which is the default row's whole
		// max_token_age_seconds.
		return mintClaudeShapedWAG(t, w.f, 10*time.Minute, base, overrides)
	}

	t.Run("a ten-minute grant with no scope claim is redeemed on a default row", func(t *testing.T) {
		resp := redeemWAG(t, w.f, grant(nil), map[string]any{"scope": "tools:read"})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		expiresIn, raw := claudeTokenResponse(t, resp)
		assert.GreaterOrEqual(t, expiresIn, float64(claudeMinCachedExpiresIn))
		assert.NotContains(t, raw, "refresh_token")
		assert.Equal(t, w.wimse, decodeJWTPayload(t, resp.AccessToken)["sub"])
	})

	t.Run("scope is optional, resource is not", func(t *testing.T) {
		resp := redeemWAG(t, w.f, grant(nil), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		requireRefused(t, redeemWAG(t, w.f, grant(nil), map[string]any{"resource": nil}), "invalid_target")
	})

	t.Run("another organization on the shared issuer is refused", func(t *testing.T) {
		requireRefused(t, redeemWAG(t, w.f, grant(map[string]any{
			"sub":    "wimse://identity.anthropic.com/org/" + otherOrg + "/agent/" + agentID,
			"tenant": otherOrg,
		}), nil), "invalid_grant")
	})

	t.Run("the organization's sub with another tenant claim is refused", func(t *testing.T) {
		requireRefused(t, redeemWAG(t, w.f, grant(map[string]any{"tenant": otherOrg}), nil), "invalid_grant")
	})
}
