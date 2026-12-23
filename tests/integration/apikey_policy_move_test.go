package integration_test

import (
	"context"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid"
)

// The tests in this file pin what an identity's API keys get after the
// identity moves to another credential policy: exactly one policy governs an
// identity, so the next token minted with any of its keys follows the new
// policy. Only a key created with a policy of its own, narrower than its
// identity's, stays held to that policy too.

// movePolicy creates a credential policy for the api_key grant tests below.
func movePolicy(t *testing.T, prefix string, scopes, grants []string, maxTTL int) string {
	t.Helper()
	return createRichCredentialPolicy(t, map[string]any{
		"name":                 uid(prefix),
		"allowed_scopes":       scopes,
		"allowed_grant_types":  grants,
		"max_delegation_depth": 1,
		"max_ttl_seconds":      maxTTL,
	}, adminHeaders())
}

// registerAgentUnderPolicy registers an agent governed by policyID. When
// keyPolicyID is set, the bootstrap key gets it as a policy of its own.
// Returns the agent id and its bootstrap API key.
func registerAgentUnderPolicy(t *testing.T, policyID, keyPolicyID string) agentRegistration {
	t.Helper()
	ext := uid("policy-move-agent")
	body := map[string]any{"name": ext, "external_id": ext, "created_by": "test-user"}
	if policyID != "" {
		body["credential_policy_id"] = policyID
	}
	if keyPolicyID != "" {
		body["api_key_credential_policy_id"] = keyPolicyID
	}
	resp := post(t, adminPath("/agents/register"), body, adminHeaders())
	raw := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "register agent: %v", raw)
	return agentRegistration{
		AgentID: raw["identity"].(map[string]any)["id"].(string),
		APIKey:  raw["api_key"].(string),
	}
}

// moveIdentityPolicy assigns the identity another credential policy.
func moveIdentityPolicy(t *testing.T, identityID, policyID string) {
	t.Helper()
	resp := doRequest(t, http.MethodPatch, adminPath("/identities/"+identityID),
		map[string]any{"credential_policy_id": policyID}, adminHeaders())
	raw := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "move identity policy: %v", raw)
	require.Equal(t, policyID, raw["credential_policy_id"])
}

// createIdentityKey creates an API key for identityID, with a policy of its
// own when policyID is set. Returns the key id and the key.
func createIdentityKey(t *testing.T, identityID, policyID string) (string, string) {
	t.Helper()
	body := map[string]any{"name": uid("policy-move-key"), "identity_id": identityID}
	if policyID != "" {
		body["credential_policy_id"] = policyID
	}
	resp := post(t, adminPath("/api-keys"), body, adminHeaders())
	raw := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create key: %v", raw)
	return raw["id"].(string), raw["key"].(string)
}

// keyPoliciesOf lists the own credential policy of each of the identity's
// keys, as the API shows them.
func keyPoliciesOf(t *testing.T, identityID string) []string {
	t.Helper()
	resp := get(t, adminPath("/api-keys?identity_id="+identityID), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	keys, _ := decode(t, resp)["keys"].([]any)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		p, _ := k.(map[string]any)["credential_policy_id"].(string)
		out = append(out, p)
	}
	return out
}

// A key made at registration, a key made later with no policy named, and a
// key made naming the identity's own policy all follow the identity to a
// wider policy: its scopes and its lifetime. A token minted before the move
// keeps its claims.
func TestAPIKeyPolicyMove_WiderPolicyReachesExistingKeys(t *testing.T) {
	narrow := movePolicy(t, "move-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	wide := movePolicy(t, "move-wide", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)

	agent := registerAgentUnderPolicy(t, narrow, "")
	_, laterKey := createIdentityKey(t, agent.AgentID, "")
	_, namedKey := createIdentityKey(t, agent.AgentID, narrow)

	status, before := apiKeyToken(t, agent.APIKey, "data:read data:write")
	require.Equal(t, http.StatusOK, status, "before the move: %v", before)
	assert.Equal(t, "data:read", before["scope"])
	assert.EqualValues(t, 900, before["expires_in"])
	oldToken := before["access_token"].(string)

	moveIdentityPolicy(t, agent.AgentID, wide)

	for name, key := range map[string]string{"registration key": agent.APIKey, "later key": laterKey, "key naming the identity's policy": namedKey} {
		status, after := apiKeyToken(t, key, "data:read data:write")
		require.Equal(t, http.StatusOK, status, "%s after the move: %v", name, after)
		assert.ElementsMatch(t, []string{"data:read", "data:write"}, strings.Fields(after["scope"].(string)), "%s: the new policy's scopes", name)
		assert.EqualValues(t, 1800, after["expires_in"], "%s: the new policy's lifetime", name)
	}

	// The token minted before the move is unchanged.
	claims := decodeJWTPayload(t, oldToken)
	assert.Equal(t, "data:read", claims["scope"])
	got := introspect(t, oldToken)
	assert.Equal(t, true, got["active"])
	assert.Equal(t, "data:read", got["scope"])

	// None of the keys holds a policy of its own.
	assert.Equal(t, []string{"", "", ""}, keyPoliciesOf(t, agent.AgentID))
}

// A key made under a policy that does not allow the api_key grant gets a
// token once its identity moves to a policy that does.
func TestAPIKeyPolicyMove_NewPolicyGrantTypesApply(t *testing.T) {
	noAPIKey := movePolicy(t, "move-no-apikey", []string{"data:read"}, []string{"client_credentials"}, 900)
	withAPIKey := movePolicy(t, "move-apikey", []string{"data:read"}, []string{"api_key"}, 900)

	agent := registerAgentUnderPolicy(t, noAPIKey, "")
	status, body := apiKeyToken(t, agent.APIKey, "data:read")
	require.Equal(t, http.StatusBadRequest, status, "the api_key grant is not allowed yet: %v", body)

	moveIdentityPolicy(t, agent.AgentID, withAPIKey)
	status, body = apiKeyToken(t, agent.APIKey, "data:read")
	require.Equal(t, http.StatusOK, status, "the new policy allows the api_key grant: %v", body)

	// And back: the old key loses the grant with its identity.
	moveIdentityPolicy(t, agent.AgentID, noAPIKey)
	status, body = apiKeyToken(t, agent.APIKey, "data:read")
	assert.Equal(t, http.StatusBadRequest, status, "the api_key grant is refused again: %v", body)
}

// A move to a narrower policy narrows the identity's existing keys.
func TestAPIKeyPolicyMove_NarrowerPolicyNarrowsExistingKeys(t *testing.T) {
	narrow := movePolicy(t, "move-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	wide := movePolicy(t, "move-wide", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)

	agent := registerAgentUnderPolicy(t, wide, "")
	status, body := apiKeyToken(t, agent.APIKey, "data:read data:write")
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.ElementsMatch(t, []string{"data:read", "data:write"}, strings.Fields(body["scope"].(string)))

	moveIdentityPolicy(t, agent.AgentID, narrow)
	status, body = apiKeyToken(t, agent.APIKey, "data:read data:write")
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, "data:read", body["scope"])
	assert.EqualValues(t, 900, body["expires_in"])
}

// A key given a narrower policy of its own keeps it when its identity moves
// to a wider policy, and the API shows the key's own policy.
func TestAPIKeyPolicyMove_DeliberatelyNarrowerKeyStaysNarrower(t *testing.T) {
	narrow := movePolicy(t, "move-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	mid := movePolicy(t, "move-mid", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)
	wide := movePolicy(t, "move-wide", []string{"data:read", "data:write", "data:delete"}, []string{"api_key"}, 3600)

	agent := registerAgentUnderPolicy(t, mid, narrow)
	_, laterKey := createIdentityKey(t, agent.AgentID, narrow)
	assert.Equal(t, []string{narrow, narrow}, keyPoliciesOf(t, agent.AgentID), "a key with a policy of its own shows it")

	moveIdentityPolicy(t, agent.AgentID, wide)
	for name, key := range map[string]string{"registration key": agent.APIKey, "later key": laterKey} {
		status, body := apiKeyToken(t, key, "data:read data:write data:delete")
		require.Equal(t, http.StatusOK, status, "%s: %v", name, body)
		assert.Equal(t, "data:read", body["scope"], "%s keeps its own narrower scopes", name)
		assert.EqualValues(t, 900, body["expires_in"], "%s keeps its own lifetime", name)
	}
	assert.Equal(t, []string{narrow, narrow}, keyPoliciesOf(t, agent.AgentID))
}

// A key with a policy of its own never gets more than its identity's policy,
// also after the identity moves to a policy narrower than the key's.
func TestAPIKeyPolicyMove_KeyNeverExceedsIdentityPolicy(t *testing.T) {
	narrow := movePolicy(t, "move-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	mid := movePolicy(t, "move-mid", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)
	wide := movePolicy(t, "move-wide", []string{"data:read", "data:write", "data:delete"}, []string{"api_key"}, 3600)

	agent := registerAgentUnderPolicy(t, wide, mid)

	moveIdentityPolicy(t, agent.AgentID, narrow)
	status, body := apiKeyToken(t, agent.APIKey, "data:read data:write data:delete")
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, "data:read", body["scope"], "the identity's narrower policy bounds the key")
	assert.EqualValues(t, 900, body["expires_in"], "the identity's shorter lifetime bounds the key")

	status, body = apiKeyToken(t, agent.APIKey, "data:write")
	assert.NotEqual(t, http.StatusOK, status, "a scope the identity's policy no longer allows is refused: %v", body)
}

// A refresh reads the linked identity's current policy, so a move changes
// what the next refresh may do: its grant types and its lifetime.
func TestRefreshFollowsIdentityPolicyMove(t *testing.T) {
	grants := []string{"authorization_code", "refresh_token"}
	// The client's access tokens last 3600s, and a refresh asks for that.
	allowed := movePolicy(t, "move-refresh-ok", nil, grants, 3600)
	noRefresh := movePolicy(t, "move-refresh-none", nil, []string{"authorization_code"}, 3600)
	short := movePolicy(t, "move-refresh-short", nil, grants, 1800)

	agent := registerAgentUnderPolicy(t, allowed, "")
	clientID := uid("policy-move-client")
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":     clientID,
		"name":          clientID,
		"grant_types":   grants,
		"redirect_uris": []string{testRedirectURI},
		"scopes":        []string{"data:read"},
		"identity_id":   agent.AgentID,
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	_ = resp.Body.Close()

	// One refresh token per step, all minted before any move.
	newRefreshToken := func() string {
		verifier, challenge := buildPKCEPair(t)
		code := buildAuthCode(t, clientID, uid("user-policy-move"), testRedirectURI, challenge, []string{"data:read"})
		resp := post(t, "/oauth2/token", map[string]any{
			"grant_type":    "authorization_code",
			"code":          code,
			"code_verifier": verifier,
			"client_id":     clientID,
			"redirect_uri":  testRedirectURI,
		}, nil)
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		rt, _ := body["refresh_token"].(string)
		require.NotEmpty(t, rt)
		return rt
	}
	refreshTokens := []string{newRefreshToken(), newRefreshToken(), newRefreshToken()}
	refresh := func(rt string) (int, map[string]any) {
		resp := post(t, "/oauth2/token", map[string]any{
			"grant_type":    "refresh_token",
			"refresh_token": rt,
			"client_id":     clientID,
		}, nil)
		return resp.StatusCode, decode(t, resp)
	}

	moveIdentityPolicy(t, agent.AgentID, noRefresh)
	status, body := refresh(refreshTokens[0])
	assert.Equal(t, http.StatusBadRequest, status, "the new policy does not allow refresh_token: %v", body)

	moveIdentityPolicy(t, agent.AgentID, short)
	status, body = refresh(refreshTokens[1])
	assert.Equal(t, http.StatusBadRequest, status, "the new policy's shorter lifetime applies: %v", body)

	moveIdentityPolicy(t, agent.AgentID, allowed)
	status, body = refresh(refreshTokens[2])
	assert.Equal(t, http.StatusOK, status, "%v", body)
}

// A key that stores no policy of its own is held to its identity's policy, so
// a key whose identity cannot be loaded gets no token. Before, the grant fell
// back to a stand-in identity that no policy governs.
func TestAPIKeyGrant_UnloadableIdentityRefused(t *testing.T) {
	narrow := movePolicy(t, "unloadable-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	agent := registerAgentUnderPolicy(t, narrow, "")

	// Point the key at an identity of another tenant: the key's tenant
	// lookup cannot find it, as when the read fails.
	other := registerIdentityWithPolicy(t, uid("unloadable-other"), "", "", nil,
		tenantHeaders(uid("acct-unloadable"), uid("proj-unloadable")))
	_, err := testDB.NewUpdate().Table("service_keys").
		Set("identity_id = ?", other).
		Where("identity_id = ?", agent.AgentID).
		Exec(context.Background())
	require.NoError(t, err)

	status, body := apiKeyToken(t, agent.APIKey, "data:read data:write")
	assert.Equal(t, http.StatusBadRequest, status, "%v", body)
	assert.Equal(t, "invalid_grant", body["error"])
	assert.NotContains(t, body, "access_token")
}

// Migration 098 drops the stored policy from every key whose policy is its
// identity's own (or, for an identity with none, its tenant default), and
// keeps a key's policy that differs from its identity's, with an audit row
// for each key it changes. The down script stores each linked key's identity
// policy again.
func TestMigration098_KeysInheritIdentityPolicy(t *testing.T) {
	ctx := context.Background()
	read := func(name string) string {
		b, err := fs.ReadFile(zeroid.MigrationFiles(), name)
		require.NoError(t, err)
		return string(b)
	}
	narrow := movePolicy(t, "mig-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	wide := movePolicy(t, "mig-wide", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)
	inherited := registerAgentUnderPolicy(t, wide, "")
	own := registerAgentUnderPolicy(t, wide, narrow)
	// Registered with no policy named, so it is governed by the default.
	legacy := registerAgentUnderPolicy(t, "", "")
	var defaultPolicy string
	require.NoError(t, testDB.NewSelect().Table("identities").Column("credential_policy_id").
		Where("id = ?", legacy.AgentID).Scan(ctx, &defaultPolicy))
	require.NotEmpty(t, defaultPolicy)

	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	exec := func(q string, args ...any) {
		_, err := tx.ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	keyPolicy := func(identityID string) *string {
		var p *string
		require.NoError(t, tx.QueryRowContext(ctx,
			`SELECT credential_policy_id::text FROM service_keys WHERE identity_id = ? AND state = 'active'`,
			identityID).Scan(&p))
		return p
	}

	// Rows as an earlier version wrote them: every key stores a policy.
	exec(`UPDATE service_keys SET credential_policy_id = ? WHERE identity_id = ?`, wide, inherited.AgentID)
	exec(`UPDATE identities SET credential_policy_id = NULL WHERE id = ?`, legacy.AgentID)
	exec(`UPDATE service_keys SET credential_policy_id = ? WHERE identity_id = ?`, defaultPolicy, legacy.AgentID)
	exec(read("098_service_keys_inherit_identity_policy.up.sql"))

	assert.Nil(t, keyPolicy(inherited.AgentID), "a key holding its identity's policy follows the identity")
	assert.Nil(t, keyPolicy(legacy.AgentID), "a key holding the default of an identity with no policy follows the identity")
	if p := keyPolicy(own.AgentID); assert.NotNil(t, p) {
		assert.Equal(t, narrow, *p, "a key with a policy of its own keeps it")
	}
	var audited []string
	require.NoError(t, tx.NewSelect().TableExpr("identity_audit_logs").
		ColumnExpr("old_data->>'credential_policy_id'").
		Where("action = 'UPDATE_KEY_POLICY'").
		Where("identity_id IN (?)", bun.List([]string{inherited.AgentID, legacy.AgentID, own.AgentID})).
		Scan(ctx, &audited))
	assert.ElementsMatch(t, []string{wide, defaultPolicy}, audited, "one audit row per cleared key, naming the policy it stored")

	exec(read("098_service_keys_inherit_identity_policy.down.sql"))
	if p := keyPolicy(inherited.AgentID); assert.NotNil(t, p) {
		assert.Equal(t, wide, *p)
	}
	if p := keyPolicy(legacy.AgentID); assert.NotNil(t, p) {
		assert.Equal(t, defaultPolicy, *p)
	}
	if p := keyPolicy(own.AgentID); assert.NotNil(t, p) {
		assert.Equal(t, narrow, *p)
	}
}
