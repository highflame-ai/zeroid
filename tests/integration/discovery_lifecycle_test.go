// Discovery inventory lifecycle (see docs/identity-lifecycle.md):
// ingest a discovered identity, reconcile idempotently, then drive it through
// adopt / dismiss. Pins the `discovered` state + `origin` provenance contract
// the discovery service and Studio depend on.

package integration_test

import (
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ingestDiscovered POSTs /identities/discovered and returns the decoded body
// ({identity, created}).
func ingestDiscovered(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered"), body, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode, "ingest discovered: expected 200")
	return decode(t, resp)
}

// TestDiscovered_IngestCreatesDiscoveredState verifies a discovered identity is
// created owner-less, credential-less, in the `discovered` state with external
// origin — the posture-only entry state.
func TestDiscovered_IngestCreatesDiscoveredState(t *testing.T) {
	ext := uid("okta-agent")
	out := ingestDiscovered(t, map[string]any{
		"external_id": ext,
		"origin":      "okta",
		"name":        "Okta Service Account",
	})
	assert.Equal(t, true, out["created"], "first ingest should report created=true")

	identity := out["identity"].(map[string]any)
	assert.Equal(t, ext, identity["external_id"])
	assert.Equal(t, "discovered", identity["status"], "discovered identities enter in the discovered state")
	assert.Equal(t, "okta", identity["origin"])
	assert.Equal(t, "", identity["owner_user_id"], "discovered identities are owner-optional")
	// WIMSE URI is still minted on the IdP object id (the reconciliation key).
	assert.Contains(t, identity["wimse_uri"].(string), "/"+ext)
}

// TestDiscovered_IngestIsIdempotent verifies a re-sync reconciles to the SAME
// row (created=false) and refreshes descriptive fields without duplicating.
func TestDiscovered_IngestIsIdempotent(t *testing.T) {
	ext := uid("entra-agent")
	first := ingestDiscovered(t, map[string]any{
		"external_id": ext,
		"origin":      "entra",
		"name":        "v1 name",
	})
	firstID := first["identity"].(map[string]any)["id"].(string)

	second := ingestDiscovered(t, map[string]any{
		"external_id": ext,
		"origin":      "entra",
		"name":        "v2 name",
	})
	assert.Equal(t, false, second["created"], "re-ingest should report created=false")
	secondIdentity := second["identity"].(map[string]any)
	assert.Equal(t, firstID, secondIdentity["id"], "re-ingest must reconcile to the same row")
	assert.Equal(t, "v2 name", secondIdentity["name"], "re-ingest refreshes descriptive fields")
}

// TestDiscovered_IngestRejectsNativeOrigin verifies the ingest endpoint refuses
// a native origin — discovered identities are external by definition.
func TestDiscovered_IngestRejectsNativeOrigin(t *testing.T) {
	resp := post(t, adminPath("/identities/discovered"), map[string]any{
		"external_id": uid("bad"),
		"origin":      "native",
	}, adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_IngestConflictsWithNative verifies discovery cannot clobber a
// natively-registered identity that shares an external_id.
func TestDiscovered_IngestConflictsWithNative(t *testing.T) {
	ext := uid("shared-id")
	registerIdentity(t, ext, nil) // native, active

	resp := post(t, adminPath("/identities/discovered"), map[string]any{
		"external_id": ext,
		"origin":      "okta",
		"name":        "should not overwrite native",
	}, adminHeaders())
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_AdoptAssignsOwnerAndPends verifies adopt moves discovered →
// pending and assigns the owner.
func TestDiscovered_AdoptAssignsOwnerAndPends(t *testing.T) {
	ext := uid("adopt-me")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-adopter",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "pending", body["status"], "adopt moves discovered → pending")
	assert.Equal(t, "user-adopter", body["owner_user_id"])
	assert.Equal(t, "okta", body["origin"], "origin is immutable provenance — adoption keeps it")
}

// TestDiscovered_AdoptWithoutOwnerRejected verifies adoption via a raw PATCH to
// status=pending on an owner-less discovered identity is rejected — adoption is
// the act of making an external agent accountable.
func TestDiscovered_AdoptWithoutOwnerRejected(t *testing.T) {
	ext := uid("ownerless")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{
		"status": "pending",
	}, adminHeaders())
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"adopting an owner-less discovered identity must be rejected")
	_ = resp.Body.Close()
}

// TestDiscovered_Dismiss verifies dismiss archives a discovered identity
// (discovered → deactivated) and is idempotent.
func TestDiscovered_Dismiss(t *testing.T) {
	ext := uid("dismiss-me")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "deactivated", decode(t, resp)["status"], "dismiss archives discovered → deactivated")

	// Idempotent: a second dismiss is a no-op success.
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_ListFilters verifies the discovery-inventory filters:
// status=discovered (the adoption inbox), origin=<idp>, and origin=external.
func TestDiscovered_ListFilters(t *testing.T) {
	ext := uid("filterable")
	ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})

	found := func(path string) bool {
		resp := get(t, adminPath(path), adminHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body := decode(t, resp)
		for _, raw := range body["identities"].([]any) {
			if raw.(map[string]any)["external_id"] == ext {
				return true
			}
		}
		return false
	}

	assert.True(t, found("/identities?status=discovered&limit=100"), "status=discovered must surface it")
	assert.True(t, found("/identities?status=discovered&origin=okta&limit=100"), "origin=okta must surface it")
	assert.True(t, found("/identities?status=discovered&origin=external&limit=100"), "origin=external must surface it")
}

// TestDiscovered_NativeRegistrationUnchanged is a regression guard: a normal
// registration is still origin=native, status=active.
func TestDiscovered_NativeRegistrationUnchanged(t *testing.T) {
	ext := uid("native-regress")
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":   ext,
		"owner_user_id": "user-test-owner",
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "active", body["status"])
	assert.Equal(t, "native", body["origin"])
}

// TestDiscovered_ReingestDoesNotRegressAdopted pins the headline upsert
// guarantee: once a discovered identity is adopted, a connector re-sync refreshes
// descriptive fields but never regresses lifecycle or drops the owner.
func TestDiscovered_ReingestDoesNotRegressAdopted(t *testing.T) {
	ext := uid("adopted-resync")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta", "name": "v1"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-owner",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "pending", decode(t, resp)["status"])

	// Re-sync must reconcile to the same row, keep it pending, keep the owner,
	// and still refresh descriptive fields.
	second := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta", "name": "v2"})
	assert.Equal(t, false, second["created"])
	got := second["identity"].(map[string]any)
	assert.Equal(t, id, got["id"], "re-sync reconciles to the same row")
	assert.Equal(t, "pending", got["status"], "re-sync must not regress an adopted identity")
	assert.Equal(t, "user-owner", got["owner_user_id"], "re-sync must preserve the owner")
	assert.Equal(t, "v2", got["name"], "re-sync still refreshes descriptive fields")
}

// TestDiscovered_OwnerOverridesAdoption: a connector whose platform records
// the agent's creator sends owner_overrides_adoption, and that verified owner
// replaces the adopter's pick on a re-sync. Only on the trusted owner path,
// never the trust level, never a clear.
func TestDiscovered_OwnerOverridesAdoption(t *testing.T) {
	ext := uid("creator-owner")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "databricks", "source_id": "src-a", "name": "app"})
	id := out["identity"].(map[string]any)["id"].(string)
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-adopter",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	sync := map[string]any{
		"external_id": ext, "origin": "databricks", "source_id": "src-a", "owner_resolved": true, "owner_overrides_adoption": true,
		"owner_user_id": "user-creator", "trust_level": "verified_third_party",
	}
	untrusted := post(t, adminPath("/identities/discovered"), sync, adminHeaders())
	assert.Equal(t, http.StatusForbidden, untrusted.StatusCode, "the flag needs the trusted owner path")
	_ = untrusted.Body.Close()

	trusted := adminHeaders()
	trusted[testTrustedOwnerWriteHeader] = "1"
	resp = post(t, adminPath("/identities/discovered"), sync, trusted)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got := decode(t, resp)["identity"].(map[string]any)
	assert.Equal(t, id, got["id"])
	assert.Equal(t, "pending", got["status"])
	assert.Equal(t, "user-creator", got["owner_user_id"], "the verified creator replaces the adopter's pick")
	assert.Equal(t, "unverified", got["trust_level"], "an adopted row's trust level is never set by discovery")

	other := maps.Clone(sync)
	other["source_id"], other["owner_user_id"] = "src-b", "user-other"
	resp = post(t, adminPath("/identities/discovered"), other, trusted)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "user-creator", decode(t, resp)["identity"].(map[string]any)["owner_user_id"], "only the row's own connector")

	sync["owner_user_id"] = ""
	resp = post(t, adminPath("/identities/discovered"), sync, trusted)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "user-creator", decode(t, resp)["identity"].(map[string]any)["owner_user_id"], "never cleared")
}

// TestDiscovered_ReingestDoesNotResurrectDismissed verifies a deliberately
// dismissed agent is not silently brought back by a later sync.
func TestDiscovered_ReingestDoesNotResurrectDismissed(t *testing.T) {
	ext := uid("dismissed-resync")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "deactivated", decode(t, resp)["status"])

	second := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	assert.Equal(t, false, second["created"])
	assert.Equal(t, "deactivated", second["identity"].(map[string]any)["status"],
		"a dismissed identity must stay dismissed on re-sync")
}

// TestDiscovered_AdoptThenActivate walks the full path to a usable identity:
// discovered → pending (adopt) → active.
func TestDiscovered_AdoptThenActivate(t *testing.T) {
	ext := uid("activate-me")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-owner",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "pending", decode(t, resp)["status"])

	resp, err = doRaw(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{
		"status": "active",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "active", decode(t, resp)["status"], "pending → active completes the path to a usable identity")
}

// TestPending_DismissRevertsToDiscovered verifies that dismissing a pending
// identity reverts the adoption: status returns to discovered, owner is cleared,
// and the identity reappears in the adoption inbox.
func TestPending_DismissRevertsToDiscovered(t *testing.T) {
	ext := uid("pending-dismiss")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	// Adopt → pending
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-to-revert",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "pending", decode(t, resp)["status"])

	// Dismiss from pending → should revert to discovered, clearing owner
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "discovered", body["status"], "dismiss from pending reverts to discovered")
	assert.Equal(t, "", body["owner_user_id"], "owner is cleared on dismiss from pending")

	// The identity should now appear in the adoption inbox again
	assert.True(t, func() bool {
		r := get(t, adminPath("/identities?status=discovered&limit=100"), adminHeaders())
		require.Equal(t, http.StatusOK, r.StatusCode)
		b := decode(t, r)
		for _, raw := range b["identities"].([]any) {
			if raw.(map[string]any)["id"] == id {
				return true
			}
		}
		return false
	}(), "dismissed-from-pending identity must reappear in the adoption inbox")
}

// TestPending_DismissRestoresExactDiscoveredState verifies that after dismiss
// from pending, every field matches the state of a freshly ingested discovered
// identity: status=discovered, owner cleared, credential_policy_id = tenant
// default (not NULL), wimse_uri/origin/external_id all unchanged.
func TestPending_DismissRestoresExactDiscoveredState(t *testing.T) {
	ext := uid("dismiss-state-check")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	ingestedIdentity := out["identity"].(map[string]any)
	id := ingestedIdentity["id"].(string)

	// Capture the fields that must survive the adopt→dismiss round-trip unchanged.
	ingestedPolicyID := ingestedIdentity["credential_policy_id"].(string)
	ingestedWIMSE := ingestedIdentity["wimse_uri"].(string)
	ingestedOrigin := ingestedIdentity["origin"].(string)
	ingestedExtID := ingestedIdentity["external_id"].(string)

	require.NotEmpty(t, ingestedPolicyID, "freshly ingested discovered identity must have credential_policy_id (tenant default)")

	// Adopt with the default policy (no explicit policy supplied).
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-state-check",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "pending", decode(t, resp)["status"])

	// Dismiss from pending.
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)

	assert.Equal(t, "discovered", body["status"], "status must revert to discovered")
	assert.Equal(t, "", body["owner_user_id"], "owner_user_id must be cleared")
	assert.Equal(t, ingestedPolicyID, body["credential_policy_id"],
		"credential_policy_id must be the tenant default (same as at ingest), not NULL")
	assert.Equal(t, ingestedWIMSE, body["wimse_uri"], "wimse_uri must be immutable through the lifecycle")
	assert.Equal(t, ingestedOrigin, body["origin"], "origin must be immutable through the lifecycle")
	assert.Equal(t, ingestedExtID, body["external_id"], "external_id must be immutable through the lifecycle")
}

// TestPending_DismissWithCustomPolicyRevertsToTenantDefault verifies that
// when adoption sets a specific (non-default) credential policy, dismiss
// reverts to the tenant default — not to the custom policy, and not to NULL.
func TestPending_DismissWithCustomPolicyRevertsToTenantDefault(t *testing.T) {
	ext := uid("dismiss-custom-policy")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)
	ingestedPolicyID := out["identity"].(map[string]any)["credential_policy_id"].(string)
	require.NotEmpty(t, ingestedPolicyID, "ingest must set the tenant default policy")

	// Create a custom policy and adopt with it.
	customPolicyID := createCredentialPolicy(t, uid("custom-policy"), adminHeaders())
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id":        "user-custom-policy",
		"credential_policy_id": customPolicyID,
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	adopted := decode(t, resp)
	require.Equal(t, "pending", adopted["status"])
	require.Equal(t, customPolicyID, adopted["credential_policy_id"],
		"adopt should apply the custom policy")

	// Dismiss — should revert to the tenant default, not keep the custom policy.
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)

	assert.Equal(t, "discovered", body["status"])
	assert.Equal(t, ingestedPolicyID, body["credential_policy_id"],
		"dismiss must restore the tenant default policy, not retain the custom adoption policy")
	assert.NotEqual(t, customPolicyID, body["credential_policy_id"],
		"custom policy from adoption must not persist after dismiss")
}

// TestPending_DismissAllowsReAdoption verifies the full second adopt cycle:
// dismiss from pending returns the identity to discovered so it can be
// re-adopted and activated without any stale state blocking the path.
func TestPending_DismissAllowsReAdoption(t *testing.T) {
	ext := uid("readopt-me")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	adopt := func(owner string) {
		t.Helper()
		resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
			"owner_user_id": owner,
		}, adminHeaders())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "pending", decode(t, resp)["status"])
	}
	dismiss := func() {
		t.Helper()
		resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "discovered", decode(t, resp)["status"])
	}

	// First cycle: adopt → dismiss.
	adopt("user-first-owner")
	dismiss()

	// Second cycle: re-adopt with a different owner → activate.
	adopt("user-second-owner")

	resp, err := doRaw(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{
		"status": "active",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)
	assert.Equal(t, "active", body["status"], "re-adopted identity must be activatable")
	assert.Equal(t, "user-second-owner", body["owner_user_id"], "second owner must be set after re-adoption")
}

// TestPending_DismissedIdentityNotResurrectedByReIngest verifies that after
// pending → dismiss (→ discovered), a connector re-sync keeps the identity
// in discovered and does not alter its status or owner.
func TestPending_DismissedIdentityNotResurrectedByReIngest(t *testing.T) {
	ext := uid("dismiss-reingest")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	// Adopt → pending.
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-to-dismiss",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Dismiss → discovered.
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "discovered", decode(t, resp)["status"])

	// Re-ingest: connector sees the same agent again.
	second := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta", "name": "updated-name"})
	assert.Equal(t, false, second["created"], "re-ingest must reconcile to the same row")
	got := second["identity"].(map[string]any)
	assert.Equal(t, id, got["id"], "re-ingest must not create a new row")
	assert.Equal(t, "discovered", got["status"],
		"re-ingest after dismiss-from-pending must keep status=discovered")
	assert.Equal(t, "", got["owner_user_id"],
		"re-ingest must not restore the cleared owner")
}

// TestPending_ActiveExternalAgentCannotBeDismissed verifies that an adopted
// and activated external agent (status=active) is rejected by dismiss — dismiss
// is only for discovered or pending identities.
func TestPending_ActiveExternalAgentCannotBeDismissed(t *testing.T) {
	ext := uid("active-external-dismiss")
	out := ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})
	id := out["identity"].(map[string]any)["id"].(string)

	// Adopt → pending.
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-owner",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Activate → active.
	resp, err = doRaw(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{
		"status": "active",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "active", decode(t, resp)["status"])

	// Dismiss must be rejected for an active external agent.
	resp, err = doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"dismiss must refuse an active external agent — use deactivate instead")
	_ = resp.Body.Close()
}

// TestDiscovered_DismissNonDiscoveredRejected verifies dismiss is only for
// discovered or pending identities — a live native identity is deactivated via DELETE.
func TestDiscovered_DismissNonDiscoveredRejected(t *testing.T) {
	reg := registerIdentity(t, uid("native-dismiss"), nil)
	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+reg.ID+"/dismiss"), nil, adminHeaders())
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"dismiss must refuse a non-discovered identity")
	_ = resp.Body.Close()
}

// TestDiscovered_Facets verifies the discovery posture facets: the origin
// breakdown and the ownerless count.
func TestDiscovered_Facets(t *testing.T) {
	ingestDiscovered(t, map[string]any{"external_id": uid("facet-okta"), "origin": "okta"})

	resp := get(t, adminPath("/agents/registry/facets"), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decode(t, resp)

	origins, ok := body["origins"].([]any)
	require.True(t, ok, "facets must include an origins breakdown")
	var oktaCount float64
	for _, raw := range origins {
		f := raw.(map[string]any)
		if f["value"] == "okta" {
			oktaCount = f["count"].(float64)
		}
	}
	assert.Greater(t, oktaCount, float64(0), "origins facet must count the okta-discovered identity")

	discovered, ok := body["discovered"].(float64)
	require.True(t, ok, "facets must include a discovered count")
	assert.Greater(t, discovered, float64(0), "discovered count must reflect the ingested discovered identity")
}

// TestDiscovered_IngestRejectsInvalidOriginShape verifies an origin that isn't a
// clean lowercase identifier is rejected (consistently, regardless of whether a
// row already exists).
func TestDiscovered_IngestRejectsInvalidOriginShape(t *testing.T) {
	resp := post(t, adminPath("/identities/discovered"), map[string]any{
		"external_id": uid("bad-shape"),
		"origin":      "Okta-Prod",
	}, adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_ListRejectsInvalidStatusFilter verifies the list endpoint
// validates the status filter rather than silently returning nothing.
func TestDiscovered_ListRejectsInvalidStatusFilter(t *testing.T) {
	resp := get(t, adminPath("/identities?status=bogus"), adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_AgentsEndpointSurfacesOrigin pins that the /agents/registry
// list (the endpoint admin/Studio proxy for the inventory) surfaces `origin` on
// each agent and honors the origin/status filters — not just the /identities
// surface. Without this the unified native∪discovered inventory wouldn't reach
// Studio through admin.
func TestDiscovered_AgentsEndpointSurfacesOrigin(t *testing.T) {
	ext := uid("agents-origin")
	ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta"})

	find := func(path string) (bool, string, string) {
		resp := get(t, adminPath(path), adminHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body := decode(t, resp)
		for _, raw := range body["agents"].([]any) {
			a := raw.(map[string]any)
			if a["external_id"] == ext {
				return true, a["origin"].(string), a["status"].(string)
			}
		}
		return false, "", ""
	}

	ok, origin, status := find("/agents/registry?status=discovered&origin=okta&limit=100")
	assert.True(t, ok, "origin=okta filter must surface the discovered agent via /agents/registry")
	assert.Equal(t, "okta", origin, "the agents endpoint must surface origin")
	assert.Equal(t, "discovered", status)

	okStatus, _, _ := find("/agents/registry?status=discovered&limit=100")
	assert.True(t, okStatus, "status=discovered filter must work on /agents/registry")

	// Invalid origin filter is rejected (not silently empty).
	bad := get(t, adminPath("/agents/registry?origin=Okta-Prod"), adminHeaders())
	assert.Equal(t, http.StatusBadRequest, bad.StatusCode)
	_ = bad.Body.Close()
}

// ── Connector-sync: bulk ingest + stale prune ────────────────────────────────

// ingestBatch POSTs /identities/discovered/batch and returns the decoded
// {created, reconciled, failed} summary.
func ingestBatch(t *testing.T, agents []map[string]any) map[string]any {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered/batch"), map[string]any{"agents": agents}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode, "bulk ingest: expected 200")
	return decode(t, resp)
}

// pruneStale POSTs /identities/discovered/prune and returns the deactivated count.
func pruneStale(t *testing.T, origin, sourceID, notSeenSince string) int {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered/prune"), map[string]any{
		"origin": origin, "source_id": sourceID, "not_seen_since": notSeenSince,
	}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode, "prune: expected 200")
	return int(decode(t, resp)["deactivated"].(float64))
}

// identityStatus GETs an identity by id and returns its status.
func identityStatus(t *testing.T, id string) string {
	t.Helper()
	resp := get(t, adminPath("/identities/"+id), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["status"].(string)
}

// TestDiscovered_BulkIngest verifies bulk upsert creates all agents and a
// re-batch reconciles them (idempotent).
func TestDiscovered_BulkIngest(t *testing.T) {
	src := uid("bulk-src")
	a, b := uid("bulk-a"), uid("bulk-b")
	res := ingestBatch(t, []map[string]any{
		{"external_id": a, "origin": "okta", "source_id": src, "name": "A"},
		{"external_id": b, "origin": "entra", "source_id": src, "name": "B"},
	})
	assert.Equal(t, float64(2), res["created"])
	assert.Equal(t, float64(0), res["reconciled"])
	assert.Empty(t, res["failed"], "no failures expected")

	res2 := ingestBatch(t, []map[string]any{
		{"external_id": a, "origin": "okta", "source_id": src},
		{"external_id": b, "origin": "entra", "source_id": src},
	})
	assert.Equal(t, float64(0), res2["created"], "re-batch creates nothing")
	assert.Equal(t, float64(2), res2["reconciled"], "re-batch reconciles both")
}

// TestDiscovered_SourceIDRoundtrip verifies source_id is stored and returned.
func TestDiscovered_SourceIDRoundtrip(t *testing.T) {
	src := uid("conn-id")
	out := ingestDiscovered(t, map[string]any{"external_id": uid("with-src"), "origin": "okta", "source_id": src})
	identity := out["identity"].(map[string]any)
	assert.Equal(t, src, identity["source_id"], "source_id set on ingest")

	resp := get(t, adminPath("/identities/"+identity["id"].(string)), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, src, decode(t, resp)["source_id"], "source_id round-trips through GET")
}

// TestDiscovered_PruneStale verifies a sync's prune deactivates exactly the
// discovered rows it no longer saw (last updated before the sync start), and
// leaves the re-seen ones discovered.
func TestDiscovered_PruneStale(t *testing.T) {
	src := uid("prune-src")
	keepExt, staleExt := uid("keep"), uid("stale")
	keep := ingestDiscovered(t, map[string]any{"external_id": keepExt, "origin": "okta", "source_id": src})
	stale := ingestDiscovered(t, map[string]any{"external_id": staleExt, "origin": "okta", "source_id": src})
	keepID := keep["identity"].(map[string]any)["id"].(string)
	staleID := stale["identity"].(map[string]any)["id"].(string)

	// The connector records the sync start, then re-ingests only what it still
	// sees ("keep"), advancing keep's updated_at past the sync start.
	syncStart := time.Now().UTC()
	ingestDiscovered(t, map[string]any{"external_id": keepExt, "origin": "okta", "source_id": src})

	n := pruneStale(t, "okta", src, syncStart.Format(time.RFC3339Nano))
	assert.Equal(t, 1, n, "exactly the not-re-seen identity is pruned")
	assert.Equal(t, "discovered", identityStatus(t, keepID), "re-seen identity stays discovered")
	assert.Equal(t, "deactivated", identityStatus(t, staleID), "stale identity is deactivated")
}

// TestDiscovered_PruneIsSourceScoped verifies a prune for one source never
// touches another connector's agents of the same origin.
func TestDiscovered_PruneIsSourceScoped(t *testing.T) {
	srcA, srcB := uid("connA"), uid("connB")
	a := ingestDiscovered(t, map[string]any{"external_id": uid("a"), "origin": "okta", "source_id": srcA})
	b := ingestDiscovered(t, map[string]any{"external_id": uid("b"), "origin": "okta", "source_id": srcB})
	aID := a["identity"].(map[string]any)["id"].(string)
	bID := b["identity"].(map[string]any)["id"].(string)

	// not_seen_since = now (after the ingests): every source-A discovered row is
	// stale; source B's rows are a different source and untouched.
	pruneAt := time.Now().UTC()
	n := pruneStale(t, "okta", srcA, pruneAt.Format(time.RFC3339Nano))
	assert.Equal(t, 1, n, "prune only affects source A")
	assert.Equal(t, "deactivated", identityStatus(t, aID))
	assert.Equal(t, "discovered", identityStatus(t, bID), "source B is untouched by source A's prune")
}

// TestDiscovered_PruneLeavesAdoptedUntouched verifies prune only acts on
// still-discovered rows — an adopted identity is never auto-deactivated.
func TestDiscovered_PruneLeavesAdoptedUntouched(t *testing.T) {
	src := uid("adopt-src")
	out := ingestDiscovered(t, map[string]any{"external_id": uid("adopted"), "origin": "okta", "source_id": src})
	id := out["identity"].(map[string]any)["id"].(string)

	resp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{"owner_user_id": "user-owner"}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	pruneAt := time.Now().UTC()
	pruneStale(t, "okta", src, pruneAt.Format(time.RFC3339Nano))
	assert.Equal(t, "pending", identityStatus(t, id), "prune never touches an adopted identity")
}

// TestDiscovered_PruneRejectsFutureTimestamp verifies a future not_seen_since is
// rejected — it would otherwise deactivate every still-discovered row of the
// source (a connector-bug foot-gun).
func TestDiscovered_PruneRejectsFutureTimestamp(t *testing.T) {
	resp := post(t, adminPath("/identities/discovered/prune"), map[string]any{
		"origin":         "okta",
		"source_id":      "conn-x",
		"not_seen_since": time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_PruneRejectsNativeOrigin verifies a prune can't be scoped to
// native — it only operates on discovered (external) inventory.
func TestDiscovered_PruneRejectsNativeOrigin(t *testing.T) {
	resp := post(t, adminPath("/identities/discovered/prune"), map[string]any{
		"origin": "native", "source_id": "conn-x", "not_seen_since": time.Now().UTC().Format(time.RFC3339Nano),
	}, adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestDiscovered_PruneRejectsBadTimestamp verifies not_seen_since must be RFC3339.
func TestDiscovered_PruneRejectsBadTimestamp(t *testing.T) {
	resp := post(t, adminPath("/identities/discovered/prune"), map[string]any{
		"origin": "okta", "source_id": "conn-x", "not_seen_since": "not-a-timestamp",
	}, adminHeaders())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// subtypePruneFixture ingests, for one source, a stale and a re-seen row of
// subtype oauth_app, a stale row of subtype agent and a stale row with no
// agent_subtype, and returns the source, the sync start and the ids.
func subtypePruneFixture(t *testing.T) (src, syncStart string, ids map[string]string) {
	t.Helper()
	src = uid("subtype-src")
	ingest := func(ext string, metadata map[string]any) string {
		body := map[string]any{"external_id": ext, "origin": "okta", "source_id": src}
		if metadata != nil {
			body["metadata"] = metadata
		}
		return ingestDiscovered(t, body)["identity"].(map[string]any)["id"].(string)
	}
	keptExt := uid("oauth-kept")
	ids = map[string]string{
		"oauth_stale": ingest(uid("oauth-stale"), map[string]any{"agent_subtype": "oauth_app"}),
		"oauth_kept":  ingest(keptExt, map[string]any{"agent_subtype": "oauth_app"}),
		"agent_stale": ingest(uid("agent-stale"), map[string]any{"agent_subtype": "agent"}),
		"no_subtype":  ingest(uid("no-subtype"), nil),
	}
	syncStart = time.Now().UTC().Format(time.RFC3339Nano)
	ingest(keptExt, map[string]any{"agent_subtype": "oauth_app"})
	return src, syncStart, ids
}

// TestDiscovered_PruneByAgentSubtypes verifies a prune that names
// agent_subtypes deactivates only the stale rows of those subtypes, and one
// without them, or with an empty list, every stale row as before. The re-seen
// row always stays.
func TestDiscovered_PruneByAgentSubtypes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		subtypes []string
		want     map[string]string
	}{
		{"scoped", []string{"oauth_app"}, map[string]string{"oauth_stale": "deactivated", "agent_stale": "discovered", "no_subtype": "discovered"}},
		{"absent", nil, map[string]string{"oauth_stale": "deactivated", "agent_stale": "deactivated", "no_subtype": "deactivated"}},
		{"empty", []string{}, map[string]string{"oauth_stale": "deactivated", "agent_stale": "deactivated", "no_subtype": "deactivated"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, syncStart, ids := subtypePruneFixture(t)
			body := map[string]any{"origin": "okta", "source_id": src, "not_seen_since": syncStart}
			if tc.subtypes != nil {
				body["agent_subtypes"] = tc.subtypes
			}
			resp := post(t, adminPath("/identities/discovered/prune"), body, adminHeaders())
			require.Equal(t, http.StatusOK, resp.StatusCode)
			pruned := 0
			for _, st := range tc.want {
				if st == "deactivated" {
					pruned++
				}
			}
			assert.Equal(t, float64(pruned), decode(t, resp)["deactivated"])
			assert.Equal(t, "discovered", identityStatus(t, ids["oauth_kept"]), "a re-seen row stays")
			for k, st := range tc.want {
				assert.Equal(t, st, identityStatus(t, ids[k]), k)
			}
		})
	}
}

// TestDiscovered_PruneRejectsBadAgentSubtypes verifies an empty value is a 400
// and a list over the schema's 32 a 422.
func TestDiscovered_PruneRejectsBadAgentSubtypes(t *testing.T) {
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("subtype_%d", i)
	}
	for _, tc := range []struct {
		name     string
		subtypes []string
		want     int
	}{
		{"empty string", []string{"oauth_app", ""}, http.StatusBadRequest},
		{"over the cap", tooMany, http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := post(t, adminPath("/identities/discovered/prune"), map[string]any{
				"origin": "okta", "source_id": "conn-x", "not_seen_since": time.Now().UTC().Format(time.RFC3339),
				"agent_subtypes": tc.subtypes,
			}, adminHeaders())
			assert.Equal(t, tc.want, resp.StatusCode)
			_ = resp.Body.Close()
		})
	}
}

// ── Source release on connector delete ──────────────────────────────────────

// releaseDiscoveredSource POSTs /identities/discovered/release-source and
// returns the decoded body ({released}).
func releaseDiscoveredSource(t *testing.T, origin, sourceID string) map[string]any {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered/release-source"), map[string]any{
		"origin": origin, "source_id": sourceID,
	}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode, "release source: expected 200")
	return decode(t, resp)
}

// TestDiscovered_ReleaseSourceLetsAReplacementConnectorAdopt is the whole point
// of the endpoint.
//
// Reconcile adopts a source_id only onto a row that has none, so that one live
// connector cannot claim another's rows. The consequence: a DELETED connector's
// rows stay bound to it forever — it never syncs again, and prune is scoped
// `WHERE source_id = ?`, so nothing can sweep them. They sit as `discovered`
// indefinitely, reading as live inventory. Releasing at delete time restores
// them to adoptable.
func TestDiscovered_ReleaseSourceLetsAReplacementConnectorAdopt(t *testing.T) {
	var (
		ext     = uid("okta-agent")
		oldConn = uid("connector-old")
		newConn = uid("connector-new")
		notSeen = time.Now().Add(time.Hour) // deliberately future-ish for the later assert
	)
	_ = notSeen

	// The original connector discovers the agent and claims the row.
	first := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": oldConn,
	})
	id := first["identity"].(map[string]any)["id"].(string)
	require.Equal(t, oldConn, first["identity"].(map[string]any)["source_id"])

	// A replacement connector rediscovers the same agent. WITHOUT a release it
	// cannot take ownership — this is the guard that strands the row.
	stillOld := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": newConn,
	})
	require.Equal(t, id, stillOld["identity"].(map[string]any)["id"], "must reconcile to the same row")
	assert.Equal(t, oldConn, stillOld["identity"].(map[string]any)["source_id"],
		"reconcile must NOT overwrite a live source_id — that guard is what this endpoint works around")

	// Delete-time release unclaims it.
	out := releaseDiscoveredSource(t, "okta", oldConn)
	assert.Equal(t, float64(1), out["released"], "the stranded row must be released")

	// Now the replacement's next sync claims it, and the row is back in prune scope.
	adopted := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": newConn,
	})
	require.Equal(t, id, adopted["identity"].(map[string]any)["id"], "still the same row — no duplicate")
	assert.Equal(t, newConn, adopted["identity"].(map[string]any)["source_id"],
		"after release, the replacement connector must be able to adopt the row")
}

// TestDiscovered_ReleaseSourceIsScopedToItsSource guards the blast radius: a
// release must never unclaim another connector's rows, or a whole tenant's.
func TestDiscovered_ReleaseSourceIsScopedToItsSource(t *testing.T) {
	var (
		mine     = uid("connector-mine")
		theirs   = uid("connector-theirs")
		extMine  = uid("okta-mine")
		extOther = uid("okta-theirs")
	)

	ingestDiscovered(t, map[string]any{
		"external_id": extMine, "origin": "okta", "name": "mine", "source_id": mine,
	})
	other := ingestDiscovered(t, map[string]any{
		"external_id": extOther, "origin": "okta", "name": "theirs", "source_id": theirs,
	})
	otherID := other["identity"].(map[string]any)["id"].(string)

	out := releaseDiscoveredSource(t, "okta", mine)
	assert.Equal(t, float64(1), out["released"], "only this source's row may be released")

	// The other connector's row is untouched — still claimed, still prunable by it.
	resp := get(t, adminPath("/identities/"+otherID), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got := decode(t, resp)
	assert.Equal(t, theirs, got["source_id"],
		"a release must never unclaim another connector's rows")
}

// TestDiscovered_ReleaseSourceLeavesAdoptedProvenance: an adopted identity is
// outside prune scope, so its source_id is history, not a claim. Clearing it
// would destroy the record of where the identity came from.
func TestDiscovered_ReleaseSourceLeavesAdoptedProvenance(t *testing.T) {
	var (
		ext  = uid("okta-adopted")
		conn = uid("connector-adopted")
	)

	created := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "adopted agent", "source_id": conn,
	})
	id := created["identity"].(map[string]any)["id"].(string)

	adoptResp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+id+"/adopt"), map[string]any{
		"owner_user_id": "user-adopter",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, adoptResp.StatusCode)

	out := releaseDiscoveredSource(t, "okta", conn)
	assert.Equal(t, float64(0), out["released"], "an adopted row is not a pending claim and must not be released")

	resp := get(t, adminPath("/identities/"+id), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got := decode(t, resp)
	assert.Equal(t, conn, got["source_id"], "adopted identities keep source_id as provenance")
}

// TestDiscovered_ReleaseSourceValidation: scoping is mandatory, so a release can
// never sweep a tenant.
func TestDiscovered_ReleaseSourceValidation(t *testing.T) {
	t.Run("native origin rejected", func(t *testing.T) {
		resp := post(t, adminPath("/identities/discovered/release-source"), map[string]any{
			"origin": "native", "source_id": uid("c"),
		}, adminHeaders())
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("missing source_id rejected", func(t *testing.T) {
		resp := post(t, adminPath("/identities/discovered/release-source"), map[string]any{
			"origin": "okta",
		}, adminHeaders())
		assert.GreaterOrEqual(t, resp.StatusCode, http.StatusBadRequest,
			"source_id is required — an unscoped release could unclaim a whole tenant")
	})

	// IsExternal only rejects "" and "native", so a malformed origin would
	// otherwise reach the WHERE clause, match nothing, and report released=0 —
	// indistinguishable from "nothing to release". A typo must not read as success.
	for _, bad := range []string{"Okta", "okta-prod", "OKTA"} {
		t.Run("malformed origin rejected: "+bad, func(t *testing.T) {
			resp := post(t, adminPath("/identities/discovered/release-source"), map[string]any{
				"origin": bad, "source_id": uid("c"),
			}, adminHeaders())
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
				"a malformed origin must be rejected, not silently released as 0")
		})
	}
}

// ── Source purge on connector delete ───────────────

// purgeDiscoveredSource POSTs /identities/discovered/purge-source and returns
// the decoded body ({removed}).
func purgeDiscoveredSource(t *testing.T, origin, sourceID string) map[string]any {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered/purge-source"), map[string]any{
		"origin": origin, "source_id": sourceID,
	}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode, "purge source: expected 200")
	return decode(t, resp)
}

// TestDiscovered_PurgeSourceRemovesTheConnectorsAgents is the acceptance
// criterion: removing a connection removes the agents it found, and nothing
// stale stays visible.
func TestDiscovered_PurgeSourceRemovesTheConnectorsAgents(t *testing.T) {
	var (
		ext  = uid("okta-purge")
		conn = uid("connector-purged")
	)

	created := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": conn,
	})
	id := created["identity"].(map[string]any)["id"].(string)

	out := purgeDiscoveredSource(t, "okta", conn)
	assert.Equal(t, float64(1), out["removed"], "the connector's discovered agent must be removed")

	// Gone, not merely hidden — a user cannot act on what does not exist.
	resp := get(t, adminPath("/identities/"+id), adminHeaders())
	assert.Equal(t, http.StatusNotFound, resp.StatusCode,
		"a purged agent must no longer be retrievable")
	_ = resp.Body.Close()
}

// TestDiscovered_PurgeSourceThenReAddRediscovers is why this is a DELETE and
// not a deactivation.
//
// `deactivated` is terminal — CanTransitionTo permits only →active — and
// reconcile never touches lifecycle. Had purge flipped status instead, re-adding
// the same connector would rediscover the agent, reconcile onto the dead row,
// and leave it invisible forever. Deleting lets the re-added connector rebuild
// its inventory.
func TestDiscovered_PurgeSourceThenReAddRediscovers(t *testing.T) {
	var (
		ext     = uid("okta-readd")
		oldConn = uid("connector-before")
		newConn = uid("connector-after")
	)

	first := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": oldConn,
	})
	firstID := first["identity"].(map[string]any)["id"].(string)

	purgeDiscoveredSource(t, "okta", oldConn)

	// Re-add the connection: the agent must come back, as a live discovered row
	// owned by the NEW connector (so its prune scope works too).
	readded := ingestDiscovered(t, map[string]any{
		"external_id": ext, "origin": "okta", "name": "agent", "source_id": newConn,
	})
	assert.Equal(t, true, readded["created"],
		"after a purge the agent must be rediscovered as a new row, not resurrected")
	identity := readded["identity"].(map[string]any)
	assert.NotEqual(t, firstID, identity["id"], "the purged row is gone; this is a fresh one")
	assert.Equal(t, "discovered", identity["status"],
		"a re-added connector's agents must be visible again — the failure mode a status flip would cause")
	assert.Equal(t, newConn, identity["source_id"],
		"the new connector owns the rediscovered row, so its prune is scoped correctly")
}

// TestDiscovered_PurgeSourceSpares_HumanActedRows: removing a connection must
// not delete identities somebody has taken accountability for. Those graduated
// past inventory; retiring them is a deliberate identity decision.
func TestDiscovered_PurgeSourceSpares_HumanActedRows(t *testing.T) {
	var (
		conn        = uid("connector-mixed")
		extPending  = uid("okta-adopted")
		extUntouche = uid("okta-untouched")
	)

	adopted := ingestDiscovered(t, map[string]any{
		"external_id": extPending, "origin": "okta", "name": "adopted", "source_id": conn,
	})
	adoptedID := adopted["identity"].(map[string]any)["id"].(string)

	ingestDiscovered(t, map[string]any{
		"external_id": extUntouche, "origin": "okta", "name": "untouched", "source_id": conn,
	})

	// A human adopts one of them (discovered → pending).
	adoptResp, err := doRaw(t, http.MethodPost, adminPath("/identities/"+adoptedID+"/adopt"), map[string]any{
		"owner_user_id": "user-adopter",
	}, adminHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, adoptResp.StatusCode)

	out := purgeDiscoveredSource(t, "okta", conn)
	assert.Equal(t, float64(1), out["removed"],
		"only the still-discovered row may be removed")

	// The adopted identity survives, with its provenance intact.
	resp := get(t, adminPath("/identities/"+adoptedID), adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"an adopted identity must survive its connector being removed")
	got := decode(t, resp)
	assert.Equal(t, "pending", got["status"], "its lifecycle state is untouched")
	assert.Equal(t, conn, got["source_id"], "and it keeps source_id as provenance")
}

// TestDiscovered_PurgeSourceIsScopedToItsSource: a purge must never reach
// another connector's agents, or a whole tenant's.
func TestDiscovered_PurgeSourceIsScopedToItsSource(t *testing.T) {
	var (
		mine     = uid("connector-doomed")
		theirs   = uid("connector-spared")
		extMine  = uid("okta-doomed")
		extOther = uid("okta-spared")
	)

	ingestDiscovered(t, map[string]any{
		"external_id": extMine, "origin": "okta", "name": "doomed", "source_id": mine,
	})
	other := ingestDiscovered(t, map[string]any{
		"external_id": extOther, "origin": "okta", "name": "spared", "source_id": theirs,
	})
	otherID := other["identity"].(map[string]any)["id"].(string)

	out := purgeDiscoveredSource(t, "okta", mine)
	assert.Equal(t, float64(1), out["removed"], "only this source's rows may be removed")

	resp := get(t, adminPath("/identities/"+otherID), adminHeaders())
	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"another connector's agents must survive")
	_ = resp.Body.Close()
}

// TestDiscovered_PurgeSourceValidation: scoping is mandatory, so a purge can
// never sweep a tenant, and a typo'd origin must not read as "nothing to remove".
func TestDiscovered_PurgeSourceValidation(t *testing.T) {
	cases := map[string]map[string]any{
		"native origin":     {"origin": "native", "source_id": uid("c")},
		"missing source_id": {"origin": "okta"},
		"malformed origin":  {"origin": "Okta", "source_id": uid("c")},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			resp := post(t, adminPath("/identities/discovered/purge-source"), body, adminHeaders())
			assert.GreaterOrEqual(t, resp.StatusCode, http.StatusBadRequest,
				"an unscoped or malformed purge must be rejected, never silently applied")
			_ = resp.Body.Close()
		})
	}
}
