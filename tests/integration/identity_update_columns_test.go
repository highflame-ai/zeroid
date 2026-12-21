package integration_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// An identity update writes only the columns it changes, so two updates that
// read the same row and change different fields both persist.

func createPlainIdentity(t *testing.T) string {
	t.Helper()
	ext := uid("upd-cols")
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id, _ := decode(t, resp)["id"].(string)
	require.NotEmpty(t, id)
	return id
}

func TestIdentityUpdateKeepsConcurrentChangesToOtherColumns(t *testing.T) {
	ctx := context.Background()
	repo := postgres.NewIdentityRepository(testDB)
	acct, proj := testAccountID, testProjectID

	read := func(t *testing.T, id string) (row, prior *domain.Identity) {
		t.Helper()
		got, err := repo.GetByID(ctx, id, acct, proj)
		require.NoError(t, err)
		return got, postgres.SnapshotIdentity(got)
	}
	update := func(t *testing.T, row, prior *domain.Identity) error {
		t.Helper()
		return repo.Update(ctx, row, postgres.IdentityUpdate{PriorStatus: prior.Status, PriorSubType: prior.SubType, Prior: prior})
	}

	t.Run("two stale writers to different fields", func(t *testing.T) {
		id := createPlainIdentity(t)
		a, aPrior := read(t, id)
		b, bPrior := read(t, id)

		a.Description = "from writer a"
		require.NoError(t, update(t, a, aPrior))
		b.AllowedScopes = []string{"orders:read"}
		require.NoError(t, update(t, b, bPrior))

		got, _ := read(t, id)
		require.Equal(t, "from writer a", got.Description, "b did not write back the description it read")
		require.Equal(t, []string{"orders:read"}, got.AllowedScopes)
	})

	t.Run("two writers to the same field resolve to the later one", func(t *testing.T) {
		id := createPlainIdentity(t)
		a, aPrior := read(t, id)
		b, bPrior := read(t, id)

		a.Description = "first"
		require.NoError(t, update(t, a, aPrior))
		b.Description = "second"
		require.NoError(t, update(t, b, bPrior))

		got, _ := read(t, id)
		require.Equal(t, "second", got.Description)
	})

	t.Run("an in-place change to a list still counts as a change", func(t *testing.T) {
		id := createPlainIdentity(t)
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET allowed_scopes = ARRAY['orders:read'] WHERE id = ?", id)
		require.NoError(t, err)
		a, aPrior := read(t, id)
		require.Equal(t, []string{"orders:read"}, a.AllowedScopes)

		// Changes the element in the slice the read returned. A snapshot that
		// shared that storage would see the same value and write nothing.
		a.AllowedScopes[0] = "orders:write"
		require.NoError(t, update(t, a, aPrior))

		got, _ := read(t, id)
		require.Equal(t, []string{"orders:write"}, got.AllowedScopes)
	})

	t.Run("a status write needs the owner it read", func(t *testing.T) {
		id := createPlainIdentity(t)
		a, aPrior := read(t, id)

		// The owner is cleared after a read it.
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET owner_user_id = '' WHERE id = ?", id)
		require.NoError(t, err)

		a.Status = domain.IdentityStatusSuspended
		require.ErrorIs(t, update(t, a, aPrior), postgres.ErrIdentityChanged)
	})

	t.Run("a sub_type write needs the identity_type it read", func(t *testing.T) {
		id := createPlainIdentity(t)
		a, aPrior := read(t, id)

		// The type changes after a read it.
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET identity_type = 'mcp_server' WHERE id = ?", id)
		require.NoError(t, err)

		a.SubType = domain.SubType("api_service")
		require.ErrorIs(t, update(t, a, aPrior), postgres.ErrIdentityChanged)
	})

	t.Run("a stale write keeps a released source", func(t *testing.T) {
		id := createPlainIdentity(t)
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET source_id = 'src-a' WHERE id = ?", id)
		require.NoError(t, err)
		a, aPrior := read(t, id)

		// The source is released after a read it.
		_, err = testDB.ExecContext(ctx, "UPDATE identities SET source_id = NULL WHERE id = ?", id)
		require.NoError(t, err)

		a.Name = "renamed by a sync"
		require.NoError(t, update(t, a, aPrior))
		got, _ := read(t, id)
		require.Empty(t, got.SourceID, "the sync did not restore the released source")
		require.Equal(t, "renamed by a sync", got.Name)
	})

	t.Run("a source is claimed only while the row has the one read", func(t *testing.T) {
		id := createPlainIdentity(t)
		a, aPrior := read(t, id)

		// Another connector claims the row after a read it.
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET source_id = 'src-b' WHERE id = ?", id)
		require.NoError(t, err)

		a.SourceID = "src-a"
		require.ErrorIs(t, update(t, a, aPrior), postgres.ErrIdentityChanged)
		got, _ := read(t, id)
		require.Equal(t, "src-b", got.SourceID)
	})
}

// TestIdentityPatchesToDifferentFieldsAllPersist sends concurrent PATCHes that
// each set a different field of one identity. Every field persists.
func TestIdentityPatchesToDifferentFieldsAllPersist(t *testing.T) {
	for round := range 5 {
		id := createPlainIdentity(t)
		fields := map[string]string{
			"description": "d", "framework": "f", "version": "v", "publisher": "p", "name": uid("n"),
		}
		var wg sync.WaitGroup
		for field, value := range fields {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := doRequest(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{field: value}, adminHeaders())
				_ = resp.Body.Close()
			}()
		}
		wg.Wait()

		got := get(t, adminPath("/identities/"+id), adminHeaders())
		require.Equal(t, http.StatusOK, got.StatusCode)
		body := decode(t, got)
		for field, value := range fields {
			require.Equal(t, value, body[field], "round %d: field %s", round, field)
		}
	}
}
