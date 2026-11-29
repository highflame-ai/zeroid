package integration_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIdentityTree_CallerListsOnlyItsChildren verifies that a request made by
// a calling identity lists only the identities it registered, on both list
// routes, and can never widen that to the tenant or another identity's tree.
func TestIdentityTree_CallerListsOnlyItsChildren(t *testing.T) {
	tn := newTreeTenant()
	orch := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-alice"})
	other := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-bob"})
	a, _ := mustTreeAgent(t, tn.as(orch.ID), map[string]any{})
	b, _ := mustTreeAgent(t, tn.as(orch.ID), map[string]any{})
	notMine, _ := mustTreeAgent(t, tn.as(other.ID), map[string]any{})

	for _, route := range []struct{ path, key string }{
		{adminPath("/agents/registry"), "agents"},
		{adminPath("/identities"), "identities"},
	} {
		status, ids := treeListAs(t, route.path, route.key, tn.as(orch.ID))
		require.Equal(t, http.StatusOK, status, route.path)
		assert.ElementsMatch(t, []string{a.ID, b.ID}, ids, "%s as the orchestrator: its children only", route.path)

		status, ids = treeListAs(t, route.path+"?parent_identity_id="+orch.ID, route.key, tn.as(orch.ID))
		require.Equal(t, http.StatusOK, status, "naming itself is the same list")
		assert.ElementsMatch(t, []string{a.ID, b.ID}, ids)

		status, _ = treeListAs(t, route.path+"?parent_identity_id="+other.ID, route.key, tn.as(orch.ID))
		assert.Equal(t, http.StatusForbidden, status, "%s: another identity's children are refused, not listed", route.path)

		status, ids = treeList(t, route.path, route.key, tn)
		require.Equal(t, http.StatusOK, status)
		assert.Subset(t, ids, []string{orch.ID, other.ID, a.ID, b.ID, notMine.ID}, "%s without a caller still lists the tenant", route.path)
	}

	status, _ := treeListAs(t, adminPath("/agents/registry?include_parents=true"), "agents", tn.as(orch.ID))
	assert.Equal(t, http.StatusForbidden, status, "include_parents follows registrant-written metadata, so a caller may not use it")

	status, _ = treeRequest(t, http.MethodGet, adminPath("/agents/registry/facets"), nil, tn.as(orch.ID))
	assert.Equal(t, http.StatusForbidden, status, "facets count the whole tenant")

	ghost := tn.as("00000000-0000-4000-8000-000000000000")
	status, _ = treeListAs(t, adminPath("/agents/registry"), "agents", ghost)
	assert.Equal(t, http.StatusForbidden, status, "a caller that is not an identity in the tenant is refused")
}
