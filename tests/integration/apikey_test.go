package integration_test

import (
	"context"
	"io/fs"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	zeroid "github.com/highflame-ai/zeroid"
)

// createCredentialPolicy is a test helper that creates a credential policy
// scoped by the caller-supplied tenant headers and returns the policy ID.
// Uses a short name suffix to avoid unique-name collisions across parallel
// tests.
func createCredentialPolicy(t *testing.T, name string, headers map[string]string) string {
	t.Helper()
	resp := post(t, adminPath("/credential-policies"), map[string]any{
		"name":            name,
		"max_ttl_seconds": 3600,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "createCredentialPolicy: expected 201")
	body := decode(t, resp)
	id, ok := body["id"].(string)
	require.True(t, ok, "createCredentialPolicy: response missing id")
	require.NotEmpty(t, id)
	return id
}

// tenantHeaders returns admin headers with the given account/project IDs,
// used for cross-tenant IDOR test scenarios. `X-User-ID` is required by
// EnsureServiceIdentity when the API-key path auto-provisions a service
// identity for a product, so we always populate it.
func tenantHeaders(accountID, projectID string) map[string]string {
	return map[string]string{
		"X-Account-ID": accountID,
		"X-Project-ID": projectID,
		"X-User-ID":    "test-user-" + accountID,
	}
}

func TestAPIKeyProductFilter(t *testing.T) {
	// Create keys with different products — no identity_id needed.
	// EnsureServiceIdentity auto-provisions a service identity per product.
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	respA := post(t, adminPath("/api-keys"), map[string]any{
		"name":    "analytics-key",
		"product": "analytics",
	}, headers)
	require.Equal(t, http.StatusCreated, respA.StatusCode)

	respB := post(t, adminPath("/api-keys"), map[string]any{
		"name":    "monitoring-key",
		"product": "monitoring",
	}, headers)
	require.Equal(t, http.StatusCreated, respB.StatusCode)

	// Second analytics key — should reuse the same service identity.
	respC := post(t, adminPath("/api-keys"), map[string]any{
		"name":    "analytics-key-2",
		"product": "analytics",
	}, headers)
	require.Equal(t, http.StatusCreated, respC.StatusCode)

	// Filter by product=analytics — should return 2 keys sharing the same identity.
	resp := get(t, adminPath("/api-keys?product=analytics"), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	keys := body["keys"].([]any)
	assert.Equal(t, 2, len(keys), "should return exactly 2 analytics keys")

	for _, k := range keys {
		m := k.(map[string]any)
		assert.Equal(t, "analytics", m["product"], "should only return analytics keys")
	}

	id1 := keys[0].(map[string]any)["identity_id"].(string)
	id2 := keys[1].(map[string]any)["identity_id"].(string)
	assert.Equal(t, id1, id2, "both analytics keys should share the same service identity")

	// Filter by product=monitoring — should return 1 key.
	resp = get(t, adminPath("/api-keys?product=monitoring"), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body = decode(t, resp)
	keys = body["keys"].([]any)
	assert.Equal(t, 1, len(keys), "should return exactly 1 monitoring key")
	assert.Equal(t, "monitoring", keys[0].(map[string]any)["product"])

	// No filter — returns all keys (at least 3 from this test + any from other tests).
	resp = get(t, adminPath("/api-keys"), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body = decode(t, resp)
	allKeys := body["keys"].([]any)
	assert.GreaterOrEqual(t, len(allKeys), 3, "should return at least all three created keys")
}

// TestCreateAPIKey_CustomCredentialPolicy_Propagates verifies that a
// caller-supplied credential_policy_id on POST /api-keys is persisted on the
// created key. Regression coverage for the propagation wiring in
// APIKeyService.CreateKey.
func TestCreateAPIKey_CustomCredentialPolicy_Propagates(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user" // required by EnsureServiceIdentity when auto-creating a service identity for the product.
	policyID := createCredentialPolicy(t, uid("cp-propagation"), headers)

	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":                 "propagation-key",
		"product":              "propagation-test",
		"credential_policy_id": policyID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	created := decode(t, resp)
	keyID := created["id"].(string)
	require.NotEmpty(t, keyID)

	// Fetch the key back and assert the policy ID was persisted.
	fetched := get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, fetched.StatusCode)
	got := decode(t, fetched)
	assert.Equal(t, policyID, got["credential_policy_id"],
		"custom credential_policy_id supplied at creation must be stored on the key")
}

// TestCreateAPIKey_CrossTenantCredentialPolicyRejected verifies the IDOR guard:
// a caller in tenant B cannot associate a new API key with a credential policy
// that belongs to tenant A. GetPolicy is tenant-scoped and returns
// ErrPolicyNotFound for cross-tenant lookups — the handler must surface that
// as a 400 Bad Request, not a 500 and not a silent success.
func TestCreateAPIKey_CrossTenantCredentialPolicyRejected(t *testing.T) {
	tenantA := tenantHeaders("acct-tenant-a-"+uid(""), "proj-tenant-a-"+uid(""))
	tenantB := tenantHeaders("acct-tenant-b-"+uid(""), "proj-tenant-b-"+uid(""))

	// Tenant A creates a policy.
	foreignPolicyID := createCredentialPolicy(t, uid("cp-tenant-a"), tenantA)

	// Tenant B attempts to reference tenant A's policy ID on a new key.
	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":                 "cross-tenant-attempt",
		"product":              "idor-test",
		"credential_policy_id": foreignPolicyID,
	}, tenantB)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"cross-tenant credential_policy_id must be rejected with 400, not stored on the key")
}

// TestCreateAPIKey_NoIdentityLinkRejected verifies that POST /api-keys rejects
// a request that supplies neither identity_id nor product.
//
// CreateKey links an identity in one of two ways: the caller names one, or the
// caller names a product and EnsureServiceIdentity provisions one. With
// neither, the key has no identity to link. Before the fix bun wrote the empty
// IdentityID into a UUID column and Postgres raised
// `invalid input syntax for type uuid: ""`, which the handler surfaced as a
// 500. The omission is a client error, so the endpoint must answer 400 and
// name the two fields the caller can supply.
func TestCreateAPIKey_NoIdentityLinkRejected(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name": "no-identity-no-product",
	}, headers)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"a key with no identity link must be rejected with 400, not 500")

	body := decode(t, resp)
	detail, _ := body["detail"].(string)
	assert.Contains(t, detail, "identity_id",
		"the error must name identity_id so the caller can correct the request")
	assert.Contains(t, detail, "product",
		"the error must name product as the other way to link an identity")
}

// TestCreateAPIKey_IdentityIDOnlyAccepted verifies that the guard above does
// not over-reject: an explicit identity_id with no product is a complete
// request and must still create a key.
func TestCreateAPIKey_IdentityIDOnlyAccepted(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	identityResp := post(t, adminPath("/identities"), map[string]any{
		"external_id":   uid("identity-only-key"),
		"trust_level":   "unverified",
		"owner_user_id": "user-test-owner",
	}, headers)
	require.Equal(t, http.StatusCreated, identityResp.StatusCode)
	identityID := decode(t, identityResp)["id"].(string)
	require.NotEmpty(t, identityID)

	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":        "identity-only-key",
		"identity_id": identityID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode,
		"identity_id alone is a complete request and must create a key")

	keyID := decode(t, resp)["id"].(string)
	fetched := get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, fetched.StatusCode)
	assert.Equal(t, identityID, decode(t, fetched)["identity_id"],
		"the created key must stay linked to the identity the caller named")
}

// TestAPIKeyListFilters_CreatedByAndIdentityType covers the two list filters
// a key console needs: keys one person created (created_by), and keys bound to
// one kind of identity (identity_type), e.g. every agent's keys without the
// shared product keys.
func TestAPIKeyListFilters_CreatedByAndIdentityType(t *testing.T) {
	alice, bob := uid("alice"), uid("bob")
	product := uid("console")

	asUser := func(user string) map[string]string {
		h := adminHeaders()
		h["X-User-ID"] = user
		return h
	}

	// Alice: a shared product key (bound to the product's service identity).
	resp := post(t, adminPath("/api-keys"), map[string]any{"name": "alice-product", "product": product}, asUser(alice))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	productKey := decode(t, resp)

	// Bob: a key for an agent.
	agent := registerIdentity(t, uid("agent"), nil)
	resp = post(t, adminPath("/api-keys"), map[string]any{"name": "bob-agent", "identity_id": agent.ID}, asUser(bob))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	agentKey := decode(t, resp)

	ids := func(path string) []string {
		t.Helper()
		resp := get(t, adminPath(path), adminHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
		var out []string
		for _, k := range decode(t, resp)["keys"].([]any) {
			out = append(out, k.(map[string]any)["id"].(string))
		}
		return out
	}

	assert.Equal(t, []string{productKey["id"].(string)}, ids("/api-keys?created_by="+alice), "only Alice's key")
	assert.Equal(t, []string{agentKey["id"].(string)}, ids("/api-keys?created_by="+bob), "only Bob's key")

	// Narrowed to this test's keys, so other tests' keys in the shared
	// database can't push them off the page.
	assert.Equal(t, []string{agentKey["id"].(string)}, ids("/api-keys?identity_type=agent&created_by="+bob), "the agent's key is an agent key")
	assert.Empty(t, ids("/api-keys?identity_type=agent&created_by="+alice), "a product key belongs to a service identity, not an agent")
	assert.Equal(t, []string{productKey["id"].(string)}, ids("/api-keys?identity_type=service&product="+product))

	resp = get(t, adminPath("/api-keys?identity_type=robot"), adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "an unknown identity type is refused")

	// An empty created_by would filter nothing; it is refused, never ignored.
	resp = get(t, adminPath("/api-keys?created_by="), adminHeaders())
	assert.Contains(t, []int{http.StatusBadRequest, http.StatusUnprocessableEntity}, resp.StatusCode, "an empty created_by is refused")
}

// The list reports the page and limit it used, not the ones requested.
func TestAPIKeyList_ReportsTheLimitItUsed(t *testing.T) {
	resp := get(t, adminPath("/api-keys?limit=500&page=0"), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.EqualValues(t, 20, body["limit"], "an out-of-range limit falls back to 20")
	assert.EqualValues(t, 1, body["page"], "a page below 1 is page 1")
	assert.LessOrEqual(t, len(body["keys"].([]any)), 20)
}

// TestAPIKeyRateLimitRPSRemoved pins migration 100 and the API surface it
// backs: service_keys.rate_limit_rps was stored and returned but never read,
// so the column is dropped and key responses no longer advertise it.
func TestAPIKeyRateLimitRPSRemoved(t *testing.T) {
	ctx := context.Background()
	const migration = "100_drop_service_keys_rate_limit_rps"
	up, err := fs.ReadFile(zeroid.MigrationFiles(), migration+".up.sql")
	require.NoError(t, err)
	down, err := fs.ReadFile(zeroid.MigrationFiles(), migration+".down.sql")
	require.NoError(t, err)

	hasColumn := func(tx bun.Tx) bool {
		var n int
		require.NoError(t, tx.QueryRowContext(ctx,
			`SELECT count(*) FROM information_schema.columns
			 WHERE table_name = 'service_keys' AND column_name = 'rate_limit_rps'`).Scan(&n))
		return n > 0
	}

	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.False(t, hasColumn(tx), "migration 100 must drop service_keys.rate_limit_rps")
	_, err = tx.ExecContext(ctx, string(down))
	require.NoError(t, err)
	require.True(t, hasColumn(tx), "down must restore service_keys.rate_limit_rps")
	_, err = tx.ExecContext(ctx, string(up))
	require.NoError(t, err)
	require.False(t, hasColumn(tx), "up must drop service_keys.rate_limit_rps again")
	// Release the table lock before calling the API on another connection.
	require.NoError(t, tx.Rollback())

	// The API must not return the removed field on create or read.
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"
	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":    "no-rate-limit-key",
		"product": uid("no-rate-limit"),
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	created := decode(t, resp)
	assert.NotContains(t, created, "rate_limit_rps", "create response must not expose rate_limit_rps")

	keyID := created["id"].(string)
	fetched := get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, fetched.StatusCode)
	assert.NotContains(t, decode(t, fetched), "rate_limit_rps", "get response must not expose rate_limit_rps")
}
