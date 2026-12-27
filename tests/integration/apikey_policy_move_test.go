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

// migration100 runs migration 100 in a transaction that the test rolls back.
// exec runs a statement in it, and keyPolicy reads the stored policy of an
// identity's active key.
type migration100 struct {
	t  *testing.T
	tx bun.Tx
}

func newMigration100(t *testing.T) *migration100 {
	t.Helper()
	tx, err := testDB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return &migration100{t: t, tx: tx}
}

func (m *migration100) exec(q string, args ...any) {
	m.t.Helper()
	_, err := m.tx.ExecContext(context.Background(), q, args...)
	require.NoError(m.t, err)
}

func (m *migration100) run(direction string) {
	m.t.Helper()
	b, err := fs.ReadFile(zeroid.MigrationFiles(), "100_service_keys_inherit_identity_policy."+direction+".sql")
	require.NoError(m.t, err)
	m.exec(string(b))
}

func (m *migration100) keyPolicy(identityID string) *string {
	m.t.Helper()
	var p *string
	require.NoError(m.t, m.tx.QueryRowContext(context.Background(),
		`SELECT credential_policy_id::text FROM service_keys WHERE identity_id = ? AND state = 'active'`,
		identityID).Scan(&p))
	return p
}

// storeKeyPolicy gives the identity's key policyID, as an earlier version
// stored a policy on every key.
func (m *migration100) storeKeyPolicy(identityID, policyID string) {
	m.t.Helper()
	m.exec(`UPDATE service_keys SET credential_policy_id = ? WHERE identity_id = ?`, policyID, identityID)
}

// namedNoPolicyLongAgo makes the identity name no policy, as if it had named
// none since a day before its key was created: an earlier version wrote such
// identities, which follow their tenant's default.
func (m *migration100) namedNoPolicyLongAgo(identityID string) {
	m.t.Helper()
	m.exec(`UPDATE identities SET credential_policy_id = NULL WHERE id = ?`, identityID)
	m.exec(`UPDATE identity_audit_logs SET created_at = created_at - INTERVAL '1 day'
	        WHERE table_name = 'identities' AND action = 'UPDATE' AND identity_id = ?`, identityID)
}

// defaultPolicyKey registers, in a tenant of its own, an identity with a key,
// and returns the identity and its tenant's default policy.
func defaultPolicyKey(t *testing.T) (string, string) {
	t.Helper()
	acct, proj := uid("acct-mig100"), uid("proj-mig100")
	headers := tenantHeaders(acct, proj)
	identityID := registerIdentityWithPolicy(t, uid("mig100-default"), "", "", nil, headers)
	createPolicyKey(t, "", identityID, headers)
	var defaultPolicy string
	require.NoError(t, testDB.NewSelect().Table("credential_policies").Column("id").
		Where("account_id = ?", acct).Where("project_id = ?", proj).
		Where("name = 'default'").Where("is_active").
		Scan(context.Background(), &defaultPolicy))
	require.NotEmpty(t, defaultPolicy)
	return identityID, defaultPolicy
}

// Migration 100 drops the stored policy of a key only where the audit log
// shows it is the policy that governed the key's identity when the key was
// created, and that nothing has changed it since: the identity's own policy,
// or, for an identity that names none, its tenant's default. It writes an
// audit row for each key it changes. A key with a policy of its own keeps it,
// and so do a key narrowed on purpose to a policy its identity moved to later
// and a key created before the audit log was complete (migration 066). The
// down script stores each linked key's identity policy again.
func TestMigration100_KeysInheritIdentityPolicy(t *testing.T) {
	narrow := movePolicy(t, "mig-narrow", []string{"data:read"}, []string{"api_key"}, 900)
	wide := movePolicy(t, "mig-wide", []string{"data:read", "data:write"}, []string{"api_key"}, 1800)
	inherited := registerAgentUnderPolicy(t, wide, "")
	own := registerAgentUnderPolicy(t, wide, narrow)
	narrowedThenMoved := registerAgentUnderPolicy(t, wide, narrow)
	beforeLog := registerAgentUnderPolicy(t, wide, "")
	legacy, defaultPolicy := defaultPolicyKey(t)

	m := newMigration100(t)
	m.storeKeyPolicy(inherited.AgentID, wide)
	m.storeKeyPolicy(beforeLog.AgentID, wide)
	m.namedNoPolicyLongAgo(legacy)
	m.storeKeyPolicy(legacy, defaultPolicy)
	// The identity moves to the policy its key was narrowed to, so the two
	// match: only the log shows the key's policy is its own.
	m.exec(`UPDATE identities SET credential_policy_id = ? WHERE id = ?`, narrow, narrowedThenMoved.AgentID)
	// As 067 marks the rows written before 066.
	m.exec(`UPDATE identity_audit_logs SET txid = '0'
	        WHERE table_name = 'service_keys' AND action = 'CREATE_KEY' AND identity_id = ?`, beforeLog.AgentID)
	m.run("up")

	assert.Nil(t, m.keyPolicy(inherited.AgentID), "a key holding a copy of its identity's policy follows the identity")
	assert.Nil(t, m.keyPolicy(legacy), "a key holding the default of an identity with no policy follows the identity")
	for name, c := range map[string]struct{ identityID, policy string }{
		"a key with a policy of its own keeps it":                           {own.AgentID, narrow},
		"a key narrowed to the policy its identity moved to later keeps it": {narrowedThenMoved.AgentID, narrow},
		"a key created before the audit log was complete keeps its policy":  {beforeLog.AgentID, wide},
	} {
		if p := m.keyPolicy(c.identityID); assert.NotNil(t, p, name) {
			assert.Equal(t, c.policy, *p, name)
		}
	}

	// The identity moves back to the wider policy. The key still stores the
	// policy it was narrowed to, which issuance holds it to
	// (TestAPIKeyPolicyMove_DeliberatelyNarrowerKeyStaysNarrower).
	m.exec(`UPDATE identities SET credential_policy_id = ? WHERE id = ?`, wide, narrowedThenMoved.AgentID)
	if p := m.keyPolicy(narrowedThenMoved.AgentID); assert.NotNil(t, p) {
		assert.Equal(t, narrow, *p, "the key is still held to the policy it was narrowed to")
	}

	all := []string{inherited.AgentID, legacy, own.AgentID, narrowedThenMoved.AgentID, beforeLog.AgentID}
	var audited []string
	require.NoError(t, m.tx.NewSelect().TableExpr("identity_audit_logs").
		ColumnExpr("old_data->>'credential_policy_id'").
		Where("action = 'UPDATE_KEY_POLICY'").
		Where("identity_id IN (?)", bun.List(all)).
		Scan(context.Background(), &audited))
	assert.ElementsMatch(t, []string{wide, defaultPolicy}, audited, "one audit row per cleared key, naming the policy it stored")

	m.run("down")
	for identityID, policy := range map[string]string{
		inherited.AgentID:         wide,
		legacy:                    defaultPolicy,
		own.AgentID:               narrow,
		narrowedThenMoved.AgentID: narrow,
		beforeLog.AgentID:         wide,
	} {
		if p := m.keyPolicy(identityID); assert.NotNil(t, p) {
			assert.Equal(t, policy, *p)
		}
	}
}

// A key of an identity that follows its tenant's default keeps the default
// it stores when the log shows the tenant's default changed after the key
// was created, or when the tenant has no single default.
func TestMigration100_KeyKeepsPolicyWhenTheDefaultChanged(t *testing.T) {
	for name, change := range map[string]func(m *migration100, defaultPolicy string){
		"the default was renamed and named default again": func(m *migration100, defaultPolicy string) {
			m.exec(`UPDATE credential_policies SET name = 'was-default' WHERE id = ?`, defaultPolicy)
			m.exec(`UPDATE credential_policies SET name = 'default' WHERE id = ?`, defaultPolicy)
		},
		"the default was turned off and on again": func(m *migration100, defaultPolicy string) {
			m.exec(`UPDATE credential_policies SET is_active = FALSE WHERE id = ?`, defaultPolicy)
			m.exec(`UPDATE credential_policies SET is_active = TRUE WHERE id = ?`, defaultPolicy)
		},
		"the tenant has two active policies named default": func(m *migration100, defaultPolicy string) {
			m.exec(`INSERT INTO credential_policies
			        SELECT (jsonb_populate_record(NULL::credential_policies, to_jsonb(cp) || jsonb_build_object(
			            'id', gen_random_uuid(), 'source', 'test', 'source_key', 'second-default'))).*
			        FROM credential_policies AS cp WHERE cp.id = ?`, defaultPolicy)
		},
	} {
		t.Run(name, func(t *testing.T) {
			identityID, defaultPolicy := defaultPolicyKey(t)
			m := newMigration100(t)
			m.namedNoPolicyLongAgo(identityID)
			m.storeKeyPolicy(identityID, defaultPolicy)
			change(m, defaultPolicy)
			m.run("up")
			if p := m.keyPolicy(identityID); assert.NotNil(t, p) {
				assert.Equal(t, defaultPolicy, *p)
			}
		})
	}
}
