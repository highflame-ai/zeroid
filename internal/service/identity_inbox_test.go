package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

func TestDiscoveredWinner(t *testing.T) {
	now := time.Now()
	row := func(id string, updated, created time.Time) *domain.Identity {
		return &domain.Identity{ID: id, UpdatedAt: updated, CreatedAt: created}
	}
	t.Run("the most recently refreshed wins", func(t *testing.T) {
		a := row("00000000-0000-4000-8000-000000000001", now.Add(-time.Minute), now.Add(-time.Hour))
		b := row("00000000-0000-4000-8000-000000000002", now, now)
		assert.Same(t, b, discoveredWinner([]*domain.Identity{a, b}))
		assert.Same(t, b, discoveredWinner([]*domain.Identity{b, a}))
	})
	t.Run("then the oldest", func(t *testing.T) {
		a := row("00000000-0000-4000-8000-000000000002", now, now.Add(-time.Hour))
		b := row("00000000-0000-4000-8000-000000000001", now, now)
		assert.Same(t, a, discoveredWinner([]*domain.Identity{b, a}))
	})
	t.Run("then the lowest id", func(t *testing.T) {
		a := row("0a000000-0000-4000-8000-000000000000", now, now)
		b := row("0B000000-0000-4000-8000-000000000000", now, now)
		c := row("09000000-0000-4000-8000-000000000000", now, now)
		assert.Same(t, c, discoveredWinner([]*domain.Identity{a, b, c}))
	})
	t.Run("none", func(t *testing.T) {
		assert.Nil(t, discoveredWinner(nil))
	})
}

func TestSameDiscoveredAgent(t *testing.T) {
	base := &domain.Identity{AccountID: "a", Origin: "okta", ExternalID: "x", Status: domain.IdentityStatusPending}
	other := func(mut func(*domain.Identity)) *domain.Identity {
		o := &domain.Identity{AccountID: "a", Origin: "okta", ExternalID: "x", Status: domain.IdentityStatusDiscovered, ProjectID: "inbox"}
		if mut != nil {
			mut(o)
		}
		return o
	}
	assert.True(t, sameDiscoveredAgent(base, other(nil)))
	assert.False(t, sameDiscoveredAgent(base, other(func(o *domain.Identity) { o.Origin = "entra" })), "another origin is another agent")
	assert.False(t, sameDiscoveredAgent(base, other(func(o *domain.Identity) { o.Status = domain.IdentityStatusActive })), "only a discovered row is merged")
	assert.False(t, sameDiscoveredAgent(base, other(func(o *domain.Identity) { o.AccountID = "b" })))
}

func TestValidMoveProject(t *testing.T) {
	for name, tc := range map[string]struct {
		project string
		ok      bool
	}{
		"a project id":       {"proj-1_a.b", true},
		"empty":              {"", false},
		"blank":              {"  ", false},
		"a slash":            {"a/b", false},
		"too long":           {string(make([]byte, 256)), false},
		"a non-ascii letter": {"projé", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := validMoveProject("project_id", tc.project)
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			var me *IdentityMoveError
			require.True(t, errors.As(err, &me))
			assert.Equal(t, 400, me.Status)
			assert.Equal(t, MoveCodeInvalidField, me.Code)
		})
	}
}

// The input checks run before anything is read, so a refusal needs no store.
func TestAdoptIntoProject_InputRefusals(t *testing.T) {
	s := &IdentityService{}
	ctx := context.Background()
	for name, req := range map[string]AdoptIntoProjectRequest{
		"no project":       {OwnerUserID: "u"},
		"the same project": {ProjectID: "inbox", OwnerUserID: "u"},
		"no owner":         {ProjectID: "proj-a"},
		"a blank owner":    {ProjectID: "proj-a", OwnerUserID: " "},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := s.AdoptIntoProject(ctx, "id", "acct", "inbox", req)
			var me *IdentityMoveError
			require.True(t, errors.As(err, &me), "%v", err)
			assert.Equal(t, 400, me.Status)
			assert.Equal(t, MoveCodeInvalidField, me.Code)
		})
	}
	t.Run("a calling identity", func(t *testing.T) {
		_, err := s.AdoptIntoProject(WithCallerIdentity(ctx, CallerIdentity{IdentityID: "x"}), "id", "acct", "inbox",
			AdoptIntoProjectRequest{ProjectID: "proj-a", OwnerUserID: "u"})
		var me *IdentityMoveError
		require.True(t, errors.As(err, &me))
		assert.Equal(t, 403, me.Status)
	})
}

func TestRelocateDiscovered_LimitBounds(t *testing.T) {
	s := &IdentityService{}
	for _, limit := range []int{-1, MaxRelocateLimit + 1} {
		_, err := s.RelocateDiscovered(context.Background(), "acct", "inbox", false, limit)
		var me *IdentityMoveError
		require.True(t, errors.As(err, &me), "limit %d", limit)
		assert.Equal(t, MoveCodeInvalidField, me.Code)
	}
}

func TestLocateDiscovered_Validation(t *testing.T) {
	s := &IdentityService{}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		origin  domain.Origin
		ids     []string
		sources []string
	}{
		"native":                  {domain.OriginNative, []string{"x"}, nil},
		"an invalid one":          {"Okta", []string{"x"}, nil},
		"no ids":                  {"okta", nil, nil},
		"more than a cap":         {"okta", make([]string, MaxLocateExternalIDs+1), nil},
		"more sources than a cap": {"okta", nil, make([]string, MaxLocateExternalIDs+1)},
		"both modes at once":      {"okta", []string{"x"}, []string{"conn-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := s.LocateDiscovered(ctx, "acct", tc.origin, tc.ids, tc.sources)
			var me *IdentityMoveError
			require.True(t, errors.As(err, &me))
			assert.Equal(t, 400, me.Status)
		})
	}
}

// fakePgError stands in for a pgdriver error: Field('C') is the SQLSTATE,
// Field('n') the constraint.
type fakePgError map[byte]string

func (e fakePgError) Error() string       { return "pg error " + e['C'] }
func (e fakePgError) Field(k byte) string { return e[k] }

func TestDiscoveredRowConflict(t *testing.T) {
	got := discoveredRowConflict(fmt.Errorf("update: %w", fakePgError{'C': "23505", 'n': discoveredRowIndex}))
	var me *IdentityMoveError
	require.ErrorAs(t, got, &me)
	assert.Equal(t, 409, me.Status)
	assert.Equal(t, MoveCodeExternalIDTaken, me.Code)

	other := fakePgError{'C': "23505", 'n': "identities_account_project_external_uq"}
	assert.Equal(t, error(other), discoveredRowConflict(other), "another unique index is left alone")
	plain := errors.New("boom")
	assert.Equal(t, plain, discoveredRowConflict(plain))
}

func TestMergeStoreError(t *testing.T) {
	var me *IdentityMoveError
	require.ErrorAs(t, mergeStoreError(fmt.Errorf("merge: %w", postgres.ErrApprovalChannelMerge)), &me)
	assert.Equal(t, 409, me.Status)
	assert.Equal(t, MoveCodeIdentityIsApprovalChannel, me.Code)
	plain := errors.New("boom")
	assert.Equal(t, plain, mergeStoreError(plain))
}
