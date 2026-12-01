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

// TestIdentityTree_CallerListStaysInsideItsChildren verifies that the other
// list filters only narrow a calling identity's children: a grandchild, a
// sibling's child and a search for a stranger's name stay out, and a caller
// named by its WIMSE URI gets the same list.
func TestIdentityTree_CallerListStaysInsideItsChildren(t *testing.T) {
	tn := newTreeTenant()
	orch := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-alice"})
	other := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-bob"})
	child, _ := mustTreeAgent(t, tn.as(orch.ID), map[string]any{})
	grandchild, _ := mustTreeAgent(t, tn.as(child.ID), map[string]any{})
	stranger, _ := mustTreeAgent(t, tn.as(other.ID), map[string]any{})

	status, ids := treeListAs(t, adminPath("/agents/registry"), "agents", tn.as(orch.ID))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{child.ID}, ids, "direct children only, not the grandchild %s", grandchild.ID)

	search := adminPath("/agents/registry?search=" + stranger.ExternalID)
	status, ids = treeListAs(t, search, "agents", tn.headers())
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []string{stranger.ID}, ids, "precondition: the search finds the stranger for an admin")

	status, ids = treeListAs(t, search, "agents", tn.as(orch.ID))
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, ids, "a search cannot reach outside the caller's children")

	byURI := tn.headers()
	byURI[testCallerWIMSEHeader] = orch.WIMSEURI
	status, ids = treeListAs(t, adminPath("/identities"), "identities", byURI)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{child.ID}, ids, "a caller named by WIMSE URI lists the same children")
}

// TestIdentityTree_CallerReadsOnlyItsChildren verifies that a calling identity
// reads one identity only when it registered it, on every single-identity
// read, and cannot use the identity OAuth-client routes at all.
func TestIdentityTree_CallerReadsOnlyItsChildren(t *testing.T) {
	tn := newTreeTenant()
	orch := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-alice"})
	other := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-bob"})
	child, _ := mustTreeAgent(t, tn.as(orch.ID), map[string]any{})
	stranger, _ := mustTreeAgent(t, tn.as(other.ID), map[string]any{})

	for _, path := range []string{"/agents/registry/", "/identities/"} {
		status, _ := treeRequest(t, http.MethodGet, adminPath(path+child.ID), nil, tn.as(orch.ID))
		assert.Equal(t, http.StatusOK, status, "%s its own child", path)

		status, _ = treeRequest(t, http.MethodGet, adminPath(path+stranger.ID), nil, tn.as(orch.ID))
		assert.Equal(t, http.StatusNotFound, status, "%s another identity's child reads as missing", path)

		status, _ = treeRequest(t, http.MethodGet, adminPath(path+orch.ID), nil, tn.as(orch.ID))
		assert.Equal(t, http.StatusNotFound, status, "%s not even itself: it is nobody's child here", path)

		status, _ = treeRequest(t, http.MethodGet, adminPath(path+stranger.ID), nil, tn.headers())
		assert.Equal(t, http.StatusOK, status, "%s without a caller is unchanged", path)
	}

	status, _ := treeRequest(t, http.MethodGet, adminPath("/identities/by-wimse?uri="+child.WIMSEURI), nil, tn.as(orch.ID))
	assert.Equal(t, http.StatusOK, status)
	status, _ = treeRequest(t, http.MethodGet, adminPath("/identities/by-wimse?uri="+stranger.WIMSEURI), nil, tn.as(orch.ID))
	assert.Equal(t, http.StatusNotFound, status)

	status, _ = treeRequest(t, http.MethodGet, adminPath("/identities/"+child.ID+"/oauth-clients"), nil, tn.as(orch.ID))
	assert.Equal(t, http.StatusForbidden, status, "the OAuth-client routes are not a calling identity's")
}
