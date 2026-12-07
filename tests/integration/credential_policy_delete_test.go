package integration_test

import (
	"context"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
)

// The 409 details of a delete that an active key, or an identity, refuses.
const (
	policyHeldByActiveKeysDetail = "credential policy is still in use by one or more active service keys " +
		"(credential_policy_id), expired ones included; revoke them first"
	policyHeldByIdentitiesDetail = "credential policy is still in use by one or more identities (credential_policy_id); " +
		"assign them another policy first"
)

// createPolicyKey creates an API key that names policyID and returns its id.
// With no identityID it is a product key, held by the product's service
// identity, which keeps its own policy: the key is then the only thing that
// names policyID.
func createPolicyKey(t *testing.T, policyID, identityID string, headers map[string]string) string {
	t.Helper()
	body := map[string]any{"name": uid("policy-key"), "credential_policy_id": policyID}
	if identityID != "" {
		body["identity_id"] = identityID
	} else {
		body["product"] = uid("policy-key-product")
	}
	resp := post(t, adminPath("/api-keys"), body, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id, _ := decode(t, resp)["id"].(string)
	require.NotEmpty(t, id)
	return id
}

// revokeAPIKey revokes a key through the API.
func revokeAPIKey(t *testing.T, keyID string, headers map[string]string) {
	t.Helper()
	resp := post(t, adminPath("/api-keys/"+keyID+"/revoke"), map[string]any{"reason": "retired"}, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
}

// keyPolicyOf reads a key's credential_policy_id from its row: "" for NULL.
func keyPolicyOf(t *testing.T, keyID string) string {
	t.Helper()
	var got string
	require.NoError(t, testDB.NewSelect().Table("service_keys").
		ColumnExpr("COALESCE(credential_policy_id::text, '')").
		Where("id = ?", keyID).
		Scan(context.Background(), &got))
	return got
}

// deleteCredentialPolicy issues DELETE /credential-policies/{id} and returns
// the HTTP status code. Body is drained/closed so the shared client stays
// healthy for subsequent requests.
func deleteCredentialPolicy(t *testing.T, id string, headers map[string]string) int {
	t.Helper()
	resp := doRequest(t, http.MethodDelete, adminPath("/credential-policies/"+id), nil, headers)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// countServiceKeysForPolicy counts service_keys rows referencing the given
// policy within a tenant, straight from the DB. Used to assert the reference
// state the in-use guard reads — and to prove that once the reference is gone,
// the policy deletes cleanly.
func countServiceKeysForPolicy(t *testing.T, policyID, accountID, projectID string) int {
	t.Helper()
	n, err := testDB.NewSelect().
		Model((*domain.APIKey)(nil)).
		Where("credential_policy_id = ?", policyID).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// TestDeleteCredentialPolicy_Unreferenced_Succeeds is the primary regression
// for the phantom-table bug. Before the fix, the Delete reference-check ran
// `SELECT count(*) FROM api_keys` — a table that does not exist — so EVERY
// credential-policy delete failed with a Postgres "relation api_keys does not
// exist" error that the handler mapped to 500. The keys table is service_keys
// (migration 006). With the fix, deleting an unreferenced policy returns 204.
func TestDeleteCredentialPolicy_Unreferenced_Succeeds(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	policyID := createCredentialPolicy(t, uid("del-unref-cp"), headers)

	status := deleteCredentialPolicy(t, policyID, headers)
	assert.Equal(t, http.StatusNoContent, status,
		"deleting an unreferenced credential policy must return 204 (regression: phantom api_keys table previously forced a 500)")

	// A second delete of the now-absent policy must be a clean 404, not 500 —
	// proves the not-found path is wired through the service/handler mapping.
	status = deleteCredentialPolicy(t, policyID, headers)
	assert.Equal(t, http.StatusNotFound, status,
		"deleting an already-deleted policy must return 404")
}

// TestDeleteCredentialPolicy_InUse_Returns409 verifies the in-use path: a
// policy still referenced by an active service key cannot be deleted and the
// handler returns 409 Conflict (not 500). Creating an API key with
// credential_policy_id set writes a service_keys row referencing the policy:
// exactly the reference the Delete guard must detect.
func TestDeleteCredentialPolicy_InUse_Returns409(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	policyID := createCredentialPolicy(t, uid("del-inuse-cp"), headers)

	// Create a key that references the policy → seeds a service_keys row.
	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":                 "del-inuse-key",
		"product":              "del-inuse-test",
		"credential_policy_id": policyID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	_ = resp.Body.Close()

	require.Equal(t, 1, countServiceKeysForPolicy(t, policyID, testAccountID, testProjectID),
		"precondition: exactly one service key should reference the policy")

	status, body := deletePolicy(t, policyID, headers)
	assert.Equal(t, http.StatusConflict, status,
		"deleting a policy still referenced by an active service key must return 409 Conflict, not 500")
	assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])

	// The policy must still exist after a refused delete.
	getResp := get(t, adminPath("/credential-policies/"+policyID), headers)
	assert.Equal(t, http.StatusOK, getResp.StatusCode,
		"a refused (409) delete must leave the policy intact")
	_ = getResp.Body.Close()
}

// TestDeleteCredentialPolicy_AfterReferenceRemoved_Succeeds proves the in-use
// guard is a real reference count, not an always-true short-circuit: once the
// referencing service_keys row is gone, the same policy deletes cleanly (204).
// The reference is removed at the DB layer via the test bun handle; the API's
// own way to free the policy, revoking the key, is
// TestDeleteCredentialPolicy_RevokedKeyDoesNotHold.
func TestDeleteCredentialPolicy_AfterReferenceRemoved_Succeeds(t *testing.T) {
	headers := adminHeaders()
	headers["X-User-ID"] = "test-user"

	policyID := createCredentialPolicy(t, uid("del-freed-cp"), headers)

	resp := post(t, adminPath("/api-keys"), map[string]any{
		"name":                 "del-freed-key",
		"product":              "del-freed-test",
		"credential_policy_id": policyID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	created := decode(t, resp)
	keyID := created["id"].(string)
	require.NotEmpty(t, keyID)

	// While referenced, delete is refused.
	require.Equal(t, http.StatusConflict, deleteCredentialPolicy(t, policyID, headers))

	// Remove the reference directly, then the policy must delete cleanly.
	_, err := testDB.NewDelete().
		Model((*domain.APIKey)(nil)).
		Where("id = ?", keyID).
		Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, 0, countServiceKeysForPolicy(t, policyID, testAccountID, testProjectID),
		"precondition: reference must be gone before the clean-delete assertion")

	assert.Equal(t, http.StatusNoContent, deleteCredentialPolicy(t, policyID, headers),
		"once no service key references the policy, delete must return 204")
}

// TestDeleteCredentialPolicy_CrossTenant_NotFound verifies tenant isolation on
// delete: tenant B cannot delete tenant A's policy, and gets a 404 (not a 403
// or a 204) so existence in another tenant never leaks. Tenant A's policy must
// remain intact.
func TestDeleteCredentialPolicy_CrossTenant_NotFound(t *testing.T) {
	tenantA := tenantHeaders("acct-del-cp-a-"+uid(""), "proj-del-cp-a-"+uid(""))
	tenantB := tenantHeaders("acct-del-cp-b-"+uid(""), "proj-del-cp-b-"+uid(""))

	policyID := createCredentialPolicy(t, uid("del-xtenant-cp"), tenantA)

	status := deleteCredentialPolicy(t, policyID, tenantB)
	assert.Equal(t, http.StatusNotFound, status,
		"tenant B deleting tenant A's policy must get 404 — no cross-tenant deletion, no existence leak")

	// Tenant A's policy must survive the cross-tenant delete attempt.
	getResp := get(t, adminPath("/credential-policies/"+policyID), tenantA)
	assert.Equal(t, http.StatusOK, getResp.StatusCode,
		"cross-tenant delete attempt must not affect the owning tenant's policy")
	_ = getResp.Body.Close()
}

// TestDeleteCredentialPolicy_IdentityHolds_Returns409 covers the identity
// reference. identities.credential_policy_id is ON DELETE SET NULL (009), and
// an identity with no policy is governed by the tenant default policy, so a
// delete would silently move the identity onto the default. The delete is
// refused while any identity in the tenant names the policy, a deactivated
// one too (it can be activated again), and goes through once the identity is
// assigned another policy.
func TestDeleteCredentialPolicy_IdentityHolds_Returns409(t *testing.T) {
	ctx := context.Background()
	headers := tenantHeaders(uid("acct-del-ident"), uid("proj-del-ident"))
	headers["X-User-ID"] = "test-user"

	policyID := createCredentialPolicy(t, uid("del-ident-cp"), headers)
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":          uid("del-ident"),
		"trust_level":          "unverified",
		"owner_user_id":        "user-test-owner",
		"credential_policy_id": policyID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	identityID := decode(t, resp)["id"].(string)

	policyOf := func() string {
		var got string
		require.NoError(t, testDB.NewSelect().Table("identities").
			ColumnExpr("COALESCE(credential_policy_id::text, '')").
			Where("id = ?", identityID).Scan(ctx, &got))
		return got
	}

	resp = doRequest(t, http.MethodDelete, adminPath("/credential-policies/"+policyID), nil, headers)
	require.Equal(t, http.StatusConflict, resp.StatusCode,
		"deleting a policy an identity names must return 409, not move the identity onto the default policy")
	assert.Equal(t,
		"credential policy is still in use by one or more identities (credential_policy_id); assign them another policy first",
		decode(t, resp)["detail"])
	assert.Equal(t, policyID, policyOf(), "a refused delete must leave the identity's policy unchanged")

	_, err := testDB.NewUpdate().Table("identities").
		Set("status = ?", string(domain.IdentityStatusDeactivated)).
		Where("id = ?", identityID).Exec(ctx)
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, deleteCredentialPolicy(t, policyID, headers),
		"a deactivated identity can be activated again, so it still holds the policy")

	resp = doRequest(t, http.MethodPatch, adminPath("/identities/"+identityID),
		map[string]any{"credential_policy_id": ""}, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	require.NotEqual(t, policyID, policyOf(), "precondition: the identity is assigned the default policy")

	assert.Equal(t, http.StatusNoContent, deleteCredentialPolicy(t, policyID, headers),
		"once no identity names the policy, delete must return 204")
}

// TestDeleteCredentialPolicy_RevokedKeyDoesNotHold is the regression for a
// policy that could never be deleted once a key had named it (#536): revoked
// keys counted as references, and the foreign key refused the delete too. A
// revoked key can never authenticate again, so it no longer holds its policy.
// The delete goes through, and the key keeps its row, readable through the
// API, with no policy. Its audit history keeps the policy it had, and names
// who deleted it.
func TestDeleteCredentialPolicy_RevokedKeyDoesNotHold(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-revoked"), uid("proj-del-revoked"))
	policyID := createCredentialPolicy(t, uid("del-revoked-cp"), headers)
	keyID := createPolicyKey(t, policyID, "", headers)
	revokeAPIKey(t, keyID, headers)

	deleter := maps.Clone(headers)
	deleter["X-User-ID"] = "user-del-revoked"
	status, body := deletePolicy(t, policyID, deleter)
	require.Equal(t, http.StatusNoContent, status, "a policy only a revoked key names must delete: %v", body)
	assert.False(t, policyExists(t, policyID))
	assert.Empty(t, keyPolicyOf(t, keyID), "the revoked key keeps its row, with no policy")

	resp := get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	key := decode(t, resp)
	assert.Equal(t, "revoked", key["state"])
	assert.Equal(t, "", key["credential_policy_id"])

	resp = get(t, adminPath("/api-keys?state=revoked"), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var listed []string
	for _, k := range decode(t, resp)["keys"].([]any) {
		listed = append(listed, k.(map[string]any)["id"].(string))
	}
	assert.Contains(t, listed, keyID, "the list still returns the key")

	rows := keyAuditRows(t, key["identity_id"].(string))
	require.Equal(t, 1, countAction(rows, "UPDATE_KEY_POLICY"), "%+v", rows)
	for _, r := range rows {
		if r.Action == "UPDATE_KEY_POLICY" {
			assert.Equal(t, "user-del-revoked", r.CallerUserID, "the row names who deleted the policy")
			assert.Contains(t, r.OldData, policyID, "the key's history keeps the policy it had")
			assert.Contains(t, r.NewData, keyID)
			assert.Contains(t, r.NewData, `"credential_policy_id": null`)
		}
		assert.NotContains(t, r.OldData+r.NewData, "key_hash", "the audit row must never carry the key hash")
	}
}

// TestDeleteCredentialPolicy_IdentityAndRevokedKey follows the steps in #536:
// an identity whose own policy is P, and a key under P. While the key is
// active it holds P. Deactivating the identity revokes the key, so the key no
// longer holds P, but the identity still does, deactivated or not. Once the
// identity is assigned another policy, P deletes and the key is left with no
// policy.
func TestDeleteCredentialPolicy_IdentityAndRevokedKey(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-ident-key"), uid("proj-del-ident-key"))
	policyID := createCredentialPolicy(t, uid("del-ident-key-cp"), headers)
	identityID := registerIdentityWithPolicy(t, uid("del-ident-key"), policyID, "", nil, headers)
	keyID := createPolicyKey(t, policyID, identityID, headers)

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])

	resp := doRequest(t, http.MethodDelete, adminPath("/identities/"+identityID), nil, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	resp = get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "revoked", decode(t, resp)["state"], "precondition: deactivating the identity revokes its key")

	status, body = deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, policyHeldByIdentitiesDetail, body["detail"],
		"the revoked key no longer holds the policy; the deactivated identity still does")
	assert.Equal(t, policyID, keyPolicyOf(t, keyID), "a refused delete leaves the key's policy")

	resp = doRequest(t, http.MethodPatch, adminPath("/identities/"+identityID),
		map[string]any{"credential_policy_id": ""}, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	status, body = deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusNoContent, status, "%v", body)
	assert.Empty(t, keyPolicyOf(t, keyID))
}

// TestDeleteCredentialPolicy_ExpiredKeyHoldsUntilRevoked: a key past its
// expiry cannot authenticate, but its row still says active, and only a
// revoke ends it for good. It holds its policy until it is revoked.
func TestDeleteCredentialPolicy_ExpiredKeyHoldsUntilRevoked(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-expired"), uid("proj-del-expired"))
	policyID := createCredentialPolicy(t, uid("del-expired-cp"), headers)
	keyID := createPolicyKey(t, policyID, "", headers)
	_, err := testDB.NewUpdate().Table("service_keys").
		Set("expires_at = ?", time.Now().Add(-time.Hour)).
		Where("id = ?", keyID).
		Exec(context.Background())
	require.NoError(t, err)

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])
	assert.Equal(t, policyID, keyPolicyOf(t, keyID))

	revokeAPIKey(t, keyID, headers)
	status, body = deletePolicy(t, policyID, headers)
	assert.Equal(t, http.StatusNoContent, status, "%v", body)
	assert.Empty(t, keyPolicyOf(t, keyID))
}

// TestDeleteCredentialPolicy_ActiveKeyInAnotherTenantHolds: the foreign key
// no longer refuses the delete, so the guard is all that keeps a delete from
// clearing an active key's policy, and it counts active keys in every
// tenant. No API makes a key name another tenant's policy, but a row written
// directly can.
func TestDeleteCredentialPolicy_ActiveKeyInAnotherTenantHolds(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-xkey-a"), uid("proj-del-xkey-a"))
	other := tenantHeaders(uid("acct-del-xkey-b"), uid("proj-del-xkey-b"))
	policyID := createCredentialPolicy(t, uid("del-xkey-cp"), headers)
	keyID := createAPIKeyIn(t, other, uid("del-xkey"), uid("del-xkey-product"))
	_, err := testDB.NewUpdate().Table("service_keys").
		Set("credential_policy_id = ?", policyID).
		Where("id = ?", keyID).
		Exec(context.Background())
	require.NoError(t, err)

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])
	assert.Equal(t, policyID, keyPolicyOf(t, keyID), "the other tenant's active key keeps its policy")
}

// TestMigration084_KeyPolicyForeignKey checks the foreign key 084 and 085
// leave on service_keys.credential_policy_id, then replays the down
// migrations and the up ones in a transaction that is rolled back. 084 finds
// the key it replaces by its catalog entry, so the replay also renames it
// first, as a database whose table predates 006 may have named it.
func TestMigration084_KeyPolicyForeignKey(t *testing.T) {
	ctx := context.Background()
	type foreignKey struct {
		Name      string `bun:"conname"`
		OnDelete  string `bun:"on_delete"`
		Validated bool   `bun:"convalidated"`
	}
	keys := func(db bun.IDB) []foreignKey {
		var out []foreignKey
		require.NoError(t, db.NewRaw(`SELECT c.conname, c.confdeltype::text AS on_delete, c.convalidated
			FROM pg_constraint c
			JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
			WHERE c.conrelid = 'service_keys'::regclass AND c.contype = 'f'
			  AND c.confrelid = 'credential_policies'::regclass
			  AND a.attname = 'credential_policy_id'
			ORDER BY c.conname`).Scan(ctx, &out))
		return out
	}
	hasAuditTrigger := func(db bun.IDB) bool {
		var n int
		require.NoError(t, db.NewRaw(`SELECT count(*) FROM pg_trigger
			WHERE tgrelid = 'service_keys'::regclass AND tgname = 'service_key_audit_policy_trigger'`).Scan(ctx, &n))
		return n == 1
	}
	const name = "service_keys_credential_policy_id_fkey"
	// confdeltype: 'n' is SET NULL, 'a' NO ACTION.
	require.Equal(t, []foreignKey{{name, "n", true}}, keys(testDB))
	require.True(t, hasAuditTrigger(testDB))

	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, readMigration(t, "085_service_keys_policy_fk_validate.down.sql"))
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, readMigration(t, "084_service_keys_policy_fk_set_null.down.sql"))
	require.NoError(t, err)
	assert.Equal(t, []foreignKey{{name, "a", false}}, keys(tx), "the down restores 006's action")
	assert.False(t, hasAuditTrigger(tx))

	_, err = tx.ExecContext(ctx, "ALTER TABLE service_keys RENAME CONSTRAINT "+name+" TO service_keys_policy_fk_legacy")
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, readMigration(t, "084_service_keys_policy_fk_set_null.up.sql"))
	require.NoError(t, err)
	assert.Equal(t, []foreignKey{{name, "n", false}}, keys(tx), "the up replaces the key whatever its name, NOT VALID")
	assert.True(t, hasAuditTrigger(tx))
	_, err = tx.ExecContext(ctx, readMigration(t, "085_service_keys_policy_fk_validate.up.sql"))
	require.NoError(t, err)
	assert.Equal(t, []foreignKey{{name, "n", true}}, keys(tx))
}
