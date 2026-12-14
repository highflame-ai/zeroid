package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/highflame-ai/zeroid"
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

// keyPolicyAudits is the UPDATE_KEY_POLICY audit rows of one key, in any
// tenant, in feed order.
func keyPolicyAudits(t *testing.T, keyID string) []zeroid.AuditFeedEntry {
	t.Helper()
	var rows []zeroid.AuditFeedEntry
	require.NoError(t, testDB.NewSelect().Model(&rows).
		Where("table_name = 'service_keys'").
		Where("action = 'UPDATE_KEY_POLICY'").
		Where("new_data ->> 'key_id' = ?", keyID).
		OrderExpr("ial.txid, ial.seq").
		Scan(context.Background()))
	return rows
}

// assertKeyPolicyCleared checks what deleting policyID did to a revoked key
// that named it. The key keeps its row, with no policy, and has exactly one
// UPDATE_KEY_POLICY audit row: in the key's own tenant and identity, written
// in the delete's transaction, naming caller, as the policy's own DELETE row
// does, and the policy the key had, and never the key hash.
func assertKeyPolicyCleared(t *testing.T, keyID, policyID, accountID, projectID, identityID, caller string) {
	t.Helper()
	assert.Empty(t, keyPolicyOf(t, keyID), "the key keeps its row, with no policy")

	var policyDelete zeroid.AuditFeedEntry
	for _, r := range policyAuditRows(t, policyID) {
		if r.Action == "DELETE" {
			policyDelete = r
		}
	}
	require.Equal(t, "DELETE", policyDelete.Action, "the policy's own DELETE audit row")
	assert.Equal(t, caller, policyDelete.UserID)

	rows := keyPolicyAudits(t, keyID)
	require.Len(t, rows, 1, "one UPDATE_KEY_POLICY row per cleared key: %+v", rows)
	row := rows[0]
	assert.Equal(t, accountID, row.AccountID, "the row lands in the key's tenant")
	assert.Equal(t, projectID, row.ProjectID)
	assert.Equal(t, identityID, row.IdentityID)
	assert.Equal(t, caller, row.UserID, "the row names who deleted the policy")
	assert.Equal(t, policyDelete.TxID, row.TxID, "the row is written in the delete's transaction")
	assert.JSONEq(t, fmt.Sprintf(`{"key_id": %q, "credential_policy_id": %q}`, keyID, policyID), string(row.OldData),
		"the key's history keeps the policy it had")
	var newData map[string]any
	require.NoError(t, json.Unmarshal(row.NewData, &newData))
	assert.Equal(t, keyID, newData["key_id"])
	assert.Equal(t, "revoked", newData["state"])
	policy, named := newData["credential_policy_id"]
	assert.True(t, named, "new_data names the key's policy: %s", row.NewData)
	assert.Nil(t, policy, "and it is none")
	assert.NotContains(t, string(row.OldData)+string(row.NewData), "key_hash", "the audit row must never carry the key hash")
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
// The delete clears the policy of each revoked key that names it, here a
// product key and an identity's key, and goes through. Both keys keep their
// rows, readable through the API, with no policy, and each key's audit
// history keeps the policy it had and names who deleted it.
func TestDeleteCredentialPolicy_RevokedKeyDoesNotHold(t *testing.T) {
	acct, proj := uid("acct-del-revoked"), uid("proj-del-revoked")
	headers := tenantHeaders(acct, proj)
	policyID := createCredentialPolicy(t, uid("del-revoked-cp"), headers)
	productKey := createPolicyKey(t, policyID, "", headers)
	identityID := registerIdentityWithPolicy(t, uid("del-revoked"), "", "", nil, headers)
	identityKey := createPolicyKey(t, policyID, identityID, headers)
	revokeAPIKey(t, productKey, headers)
	revokeAPIKey(t, identityKey, headers)

	deleter := maps.Clone(headers)
	deleter["X-User-ID"] = "user-del-revoked"
	status, body := deletePolicy(t, policyID, deleter)
	require.Equal(t, http.StatusNoContent, status, "a policy only revoked keys name must delete: %v", body)
	assert.False(t, policyExists(t, policyID))

	listed := map[string]bool{}
	resp := get(t, adminPath("/api-keys?state=revoked"), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	for _, k := range decode(t, resp)["keys"].([]any) {
		listed[k.(map[string]any)["id"].(string)] = true
	}
	for _, keyID := range []string{productKey, identityKey} {
		resp := get(t, adminPath("/api-keys/"+keyID), headers)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		key := decode(t, resp)
		assert.Equal(t, "revoked", key["state"])
		assert.Equal(t, "", key["credential_policy_id"])
		assert.True(t, listed[keyID], "the list still returns the key")
		if keyID == identityKey {
			assert.Equal(t, identityID, key["identity_id"])
		}
		assertKeyPolicyCleared(t, keyID, policyID, acct, proj, key["identity_id"].(string), "user-del-revoked")
	}
}

// TestDeleteCredentialPolicy_IdentityAndRevokedKey follows the steps in #536:
// an identity whose own policy is P, and a key under P. While the key is
// active it holds P. Deactivating the identity revokes the key, so the key no
// longer holds P, but the identity still does, deactivated or not. Once the
// identity is assigned another policy, P deletes and the key is left with no
// policy.
func TestDeleteCredentialPolicy_IdentityAndRevokedKey(t *testing.T) {
	acct, proj := uid("acct-del-ident-key"), uid("proj-del-ident-key")
	headers := tenantHeaders(acct, proj)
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
	assert.Empty(t, keyPolicyAudits(t, keyID), "a refused delete writes no key audit row")

	resp = doRequest(t, http.MethodPatch, adminPath("/identities/"+identityID),
		map[string]any{"credential_policy_id": ""}, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	status, body = deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusNoContent, status, "%v", body)
	assertKeyPolicyCleared(t, keyID, policyID, acct, proj, identityID, headers["X-User-ID"])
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

// nameOtherTenantsPolicy points a key at a policy of another tenant, straight
// in the database. No API makes a key name another tenant's policy, but a row
// written directly can, and the foreign key refuses the policy's delete while
// any key names it, whatever the key's tenant.
func nameOtherTenantsPolicy(t *testing.T, keyID, policyID string) {
	t.Helper()
	_, err := testDB.NewUpdate().Table("service_keys").
		Set("credential_policy_id = ?", policyID).
		Where("id = ?", keyID).
		Exec(context.Background())
	require.NoError(t, err)
}

// TestDeleteCredentialPolicy_ActiveKeyInAnotherTenantHolds: the count of
// active keys covers every tenant, so an active key in another tenant that
// names the policy is reported as holding it (409) and keeps it, rather than
// failing the delete at the foreign key.
func TestDeleteCredentialPolicy_ActiveKeyInAnotherTenantHolds(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-xkey-a"), uid("proj-del-xkey-a"))
	other := tenantHeaders(uid("acct-del-xkey-b"), uid("proj-del-xkey-b"))
	policyID := createCredentialPolicy(t, uid("del-xkey-cp"), headers)
	keyID := createAPIKeyIn(t, other, uid("del-xkey"), uid("del-xkey-product"))
	nameOtherTenantsPolicy(t, keyID, policyID)

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])
	assert.Equal(t, policyID, keyPolicyOf(t, keyID), "the other tenant's active key keeps its policy")
	assert.True(t, policyExists(t, policyID))
}

// TestDeleteCredentialPolicy_IdentityInAnotherTenantHolds: the count of
// identities covers every tenant, as the count of active keys does. No API
// makes an identity name another tenant's policy, but a row written directly
// can, and identities.credential_policy_id is ON DELETE SET NULL (009): a
// delete would move that identity onto its own tenant's default policy with
// no error. It is reported as holding the policy (409), with the same detail
// as an identity in the policy's tenant, which names nothing of the other
// tenant, and the identity's row is left as it was. Once it names its own
// tenant's policy again, the policy deletes.
func TestDeleteCredentialPolicy_IdentityInAnotherTenantHolds(t *testing.T) {
	ctx := context.Background()
	headers := tenantHeaders(uid("acct-del-xident-a"), uid("proj-del-xident-a"))
	other := tenantHeaders(uid("acct-del-xident-b"), uid("proj-del-xident-b"))
	policyID := createCredentialPolicy(t, uid("del-xident-cp"), headers)
	identityID := registerIdentityWithPolicy(t, uid("del-xident"), "", "", nil, other)

	type identityRow struct {
		PolicyID  string    `bun:"policy_id"`
		Status    string    `bun:"status"`
		UpdatedAt time.Time `bun:"updated_at"`
	}
	rowOf := func() identityRow {
		t.Helper()
		var row identityRow
		require.NoError(t, testDB.NewSelect().Table("identities").
			ColumnExpr("COALESCE(credential_policy_id::text, '') AS policy_id, status, updated_at").
			Where("id = ?", identityID).Scan(ctx, &row))
		return row
	}
	ownPolicy := rowOf().PolicyID
	require.NotEmpty(t, ownPolicy, "precondition: the identity has its own tenant's default policy")

	_, err := testDB.NewUpdate().Table("identities").
		Set("credential_policy_id = ?", policyID).
		Where("id = ?", identityID).
		Exec(ctx)
	require.NoError(t, err)
	before := rowOf()
	require.Equal(t, policyID, before.PolicyID, "precondition: the identity names the other tenant's policy")

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusConflict, status,
		"an identity in another tenant that names the policy must hold it, not be moved onto its default: %v", body)
	assert.Equal(t, policyHeldByIdentitiesDetail, body["detail"])
	assert.True(t, policyExists(t, policyID))
	assert.Equal(t, before, rowOf(), "a refused delete leaves the other tenant's identity as it was")

	_, err = testDB.NewUpdate().Table("identities").
		Set("credential_policy_id = ?", ownPolicy).
		Where("id = ?", identityID).
		Exec(ctx)
	require.NoError(t, err)
	status, body = deletePolicy(t, policyID, headers)
	assert.Equal(t, http.StatusNoContent, status, "once no identity names the policy, it deletes: %v", body)
}

// TestDeleteCredentialPolicy_RevokedKeyInAnotherTenantIsCleared: the delete
// clears revoked keys in every tenant, or one elsewhere would make the
// foreign key refuse the delete for good. The key's audit row lands in the
// key's own tenant, and names the caller who deleted the policy.
func TestDeleteCredentialPolicy_RevokedKeyInAnotherTenantIsCleared(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-xrev-a"), uid("proj-del-xrev-a"))
	otherAcct, otherProj := uid("acct-del-xrev-b"), uid("proj-del-xrev-b")
	other := tenantHeaders(otherAcct, otherProj)
	policyID := createCredentialPolicy(t, uid("del-xrev-cp"), headers)
	keyID := createAPIKeyIn(t, other, uid("del-xrev"), uid("del-xrev-product"))
	revokeAPIKey(t, keyID, other)
	nameOtherTenantsPolicy(t, keyID, policyID)

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusNoContent, status, "%v", body)
	assert.False(t, policyExists(t, policyID))

	resp := get(t, adminPath("/api-keys/"+keyID), other)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	key := decode(t, resp)
	assert.Equal(t, "", key["credential_policy_id"])
	assertKeyPolicyCleared(t, keyID, policyID, otherAcct, otherProj, key["identity_id"].(string), headers["X-User-ID"])
}

// TestDeleteCredentialPolicy_ForeignKeyIsTheBackstop: the foreign key from
// service_keys.credential_policy_id (migration 006) is unchanged and has no
// ON DELETE action. A delete that skips the guard, straight in SQL, is
// refused while any key names the policy, active or revoked: only the API's
// delete clears a revoked key first.
func TestDeleteCredentialPolicy_ForeignKeyIsTheBackstop(t *testing.T) {
	headers := tenantHeaders(uid("acct-del-fk"), uid("proj-del-fk"))
	policyID := createCredentialPolicy(t, uid("del-fk-cp"), headers)
	keyID := createPolicyKey(t, policyID, "", headers)

	refused := func(msg string) {
		t.Helper()
		_, err := testDB.ExecContext(context.Background(), "DELETE FROM credential_policies WHERE id = ?", policyID)
		var pgErr pgdriver.Error
		require.ErrorAs(t, err, &pgErr, msg)
		assert.Equal(t, "23503", pgErr.Field('C'), "foreign_key_violation: %v", err)
		assert.Equal(t, "service_keys_credential_policy_id_fkey", pgErr.Field('n'))
		assert.True(t, policyExists(t, policyID), msg)
	}
	refused("an active key names the policy")
	revokeAPIKey(t, keyID, headers)
	refused("a revoked key names the policy, and the foreign key does not clear it")
	assert.Equal(t, policyID, keyPolicyOf(t, keyID))

	status, body := deletePolicy(t, policyID, headers)
	require.Equal(t, http.StatusNoContent, status, "%v", body)
	assert.Empty(t, keyPolicyOf(t, keyID))
}

// TestDeleteCredentialPolicy_LongCallerStillAudited: the key's audit row
// names the caller as the policy's own DELETE row does, cut to the column's
// 255 characters, so a long caller does not fail the delete.
func TestDeleteCredentialPolicy_LongCallerStillAudited(t *testing.T) {
	acct, proj := uid("acct-del-long"), uid("proj-del-long")
	headers := tenantHeaders(acct, proj)
	policyID := createCredentialPolicy(t, uid("del-long-cp"), headers)
	keyID := createPolicyKey(t, policyID, "", headers)
	revokeAPIKey(t, keyID, headers)

	deleter := maps.Clone(headers)
	deleter["X-User-ID"] = strings.Repeat("x", 300)
	status, body := deletePolicy(t, policyID, deleter)
	require.Equal(t, http.StatusNoContent, status, "%v", body)

	resp := get(t, adminPath("/api-keys/"+keyID), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertKeyPolicyCleared(t, keyID, policyID, acct, proj, decode(t, resp)["identity_id"].(string), strings.Repeat("x", 255))
}

// TestDeleteCredentialPolicy_RacingWriters: writers on the keys that a delete
// races. A revoke that has not committed leaves its key active, so the delete
// is refused (409) rather than failing at the foreign key, and goes through
// once the revoke commits. A writer that holds a revoked key's row makes the
// clear wait for it, and the clear then takes the key as the writer left it.
func TestDeleteCredentialPolicy_RacingWriters(t *testing.T) {
	ctx := context.Background()
	acct, proj := uid("acct-del-race"), uid("proj-del-race")
	headers := tenantHeaders(acct, proj)

	t.Run("a revoke that has not committed", func(t *testing.T) {
		policyID := createCredentialPolicy(t, uid("del-race-cp"), headers)
		keyID := createPolicyKey(t, policyID, "", headers)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.NewUpdate().Table("service_keys").
			Set("state = ?", domain.APIKeyStateRevoked).
			Set("revoked_by = ?", "racing-revoke").
			Where("id = ?", keyID).
			Exec(ctx)
		require.NoError(t, err)

		status, body := deletePolicy(t, policyID, headers)
		require.Equal(t, http.StatusConflict, status, "%v", body)
		assert.Equal(t, policyHeldByActiveKeysDetail, body["detail"])

		require.NoError(t, tx.Commit())
		status, body = deletePolicy(t, policyID, headers)
		require.Equal(t, http.StatusNoContent, status, "%v", body)
		assert.Empty(t, keyPolicyOf(t, keyID))
	})

	t.Run("a writer holding a revoked key's row", func(t *testing.T) {
		policyID := createCredentialPolicy(t, uid("del-race-cp"), headers)
		keyID := createPolicyKey(t, policyID, "", headers)
		revokeAPIKey(t, keyID, headers)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.NewUpdate().Table("service_keys").
			Set("revoke_reason = ?", "racing-writer").
			Where("id = ?", keyID).
			Exec(ctx)
		require.NoError(t, err)

		// The delete runs on its own goroutine, so it reports without t.
		type outcome struct {
			status int
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			req, err := http.NewRequest(http.MethodDelete, testServer.URL+adminPath("/credential-policies/"+policyID), nil)
			if err != nil {
				done <- outcome{err: err}
				return
			}
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				done <- outcome{err: err}
				return
			}
			_ = resp.Body.Close()
			done <- outcome{status: resp.StatusCode}
		}()

		require.Eventually(t, func() bool {
			var waiting int
			err := testDB.NewRaw(`SELECT count(*) FROM pg_stat_activity
				WHERE wait_event_type = 'Lock' AND query LIKE '%SET credential_policy_id = NULL%'`).Scan(ctx, &waiting)
			return err == nil && waiting == 1
		}, 10*time.Second, 10*time.Millisecond, "the clear waits for the writer's row")
		require.NoError(t, tx.Commit())

		select {
		case out := <-done:
			require.NoError(t, out.err)
			require.Equal(t, http.StatusNoContent, out.status)
		case <-time.After(10 * time.Second):
			t.Fatal("the delete did not finish once the writer committed")
		}
		resp := get(t, adminPath("/api-keys/"+keyID), headers)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		key := decode(t, resp)
		assert.Equal(t, "racing-writer", key["revoke_reason"], "the writer's change stays")
		assertKeyPolicyCleared(t, keyID, policyID, acct, proj, key["identity_id"].(string), headers["X-User-ID"])
	})
}
