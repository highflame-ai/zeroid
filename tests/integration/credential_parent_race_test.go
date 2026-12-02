package integration_test

// A child credential issued while its parent is being revoked: whichever
// commits first, the child never outlives the parent. Two connections race
// for real; each test waits until Postgres reports the second one blocked on
// a lock before letting the first commit.

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// raceParent is a live agent token's row, and a child of it ready to
// insert.
func raceParent(t *testing.T) (*postgres.CredentialRepository, *domain.IssuedCredential, *domain.IssuedCredential) {
	t.Helper()
	a := newAAuthFed(t, "aauth_agent")
	_, token := a.enroll(t)
	repo := postgres.NewCredentialRepository(testDB)
	parent, err := repo.GetByJTI(context.Background(), decodeJWTPayload(t, token)["jti"].(string))
	require.NoError(t, err)
	child := *parent
	child.ID, child.JTI, child.ParentJTI = uuid.NewString(), uuid.NewString(), parent.JTI
	return repo, parent, &child
}

// waitForLockWait waits until a session is blocked on a lock.
func waitForLockWait(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		var n int
		err := testDB.NewRaw(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()`).
			Scan(context.Background(), &n)
		return err == nil && n > 0
	}, 5*time.Second, 10*time.Millisecond, "the other side never waited on the lock")
}

func TestCredentialChildRacingItsParentsRevocation(t *testing.T) {
	ctx := context.Background()

	t.Run("the child commits first: the revocation sweeps it up", func(t *testing.T) {
		repo, parent, child := raceParent(t)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), child), "the child, inserted under the parent's lock")

		revoked := make(chan []postgres.RevokedCredential, 1)
		go func() {
			rows, _ := repo.Revoke(ctx, parent.ID, parent.AccountID, parent.ProjectID, "race")
			revoked <- rows
		}()
		waitForLockWait(t)
		require.NoError(t, tx.Commit())

		rows := <-revoked
		var jtis []string
		for _, r := range rows {
			jtis = append(jtis, r.JTI)
		}
		assert.Contains(t, jtis, child.JTI, "the revocation reports the child it swept, for the notifiers")
		got, err := repo.GetByJTI(ctx, child.JTI)
		require.NoError(t, err)
		assert.True(t, got.IsRevoked, "the child died with its parent")
	})

	t.Run("the revocation commits first: the child is refused", func(t *testing.T) {
		repo, parent, child := raceParent(t)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		_, err = repo.Revoke(postgres.WithTx(ctx, tx), parent.ID, parent.AccountID, parent.ProjectID, "race")
		require.NoError(t, err)

		created := make(chan error, 1)
		go func() { created <- repo.Create(ctx, child) }()
		waitForLockWait(t)
		require.NoError(t, tx.Commit())

		require.ErrorIs(t, <-created, domain.ErrParentRevoked)
		_, err = repo.GetByJTI(ctx, child.JTI)
		assert.Error(t, err, "no child row")
	})
}
