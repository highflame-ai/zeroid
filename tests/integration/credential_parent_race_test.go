package integration_test

// A child credential issued while its parent is being revoked: whichever
// commits first, the child never outlives the parent. Two connections race
// for real; each test waits until Postgres reports the second one blocked on
// a lock before letting the first commit.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// raceParent is a live credential row (an agent token's: any would do),
// and a child of it ready to insert.
func raceParent(t *testing.T) (*postgres.CredentialRepository, *domain.IssuedCredential, *domain.IssuedCredential) {
	t.Helper()
	a := newAAuthFed(t, "aauth_agent")
	res := a.bootstrap(t, newAgentKey(t), a.assertion(t, nil))
	require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
	token := res.body["agent_token"].(string)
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

// TestRevocationSweepsInFlightIssuance: a revocation walks its set in one
// snapshot, so a credential whose insert commits after the walk is missed,
// even with no lock between them: a bulk revocation (identity, owner,
// person), or a child under an expired token in a revoked chain. The sweep
// after service.RevocationSweepDelay revokes what was issued before the
// revocation, and leaves what was issued after it.
func TestRevocationSweepsInFlightIssuance(t *testing.T) {
	ctx := context.Background()
	old := service.RevocationSweepDelay
	service.RevocationSweepDelay = 200 * time.Millisecond
	t.Cleanup(func() { service.RevocationSweepDelay = old })
	svc := service.NewCredentialService(postgres.NewCredentialRepository(testDB), nil, nil, nil, federationIssuer, 900, 3600, 30)
	revokedSoon := func(t *testing.T, repo *postgres.CredentialRepository, jti string) {
		t.Helper()
		require.Eventually(t, func() bool {
			got, err := repo.GetByJTI(ctx, jti)
			return err == nil && got.IsRevoked
		}, 5*time.Second, 50*time.Millisecond, "the sweep revoked %s", jti)
	}

	t.Run("an identity's credential committed after its revocation ran", func(t *testing.T) {
		repo, parent, cred := raceParent(t)
		cred.ParentJTI = ""
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), cred))
		_, err = svc.RevokeAllActiveForIdentity(ctx, *parent.IdentityID, "race")
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		got, err := repo.GetByJTI(ctx, cred.JTI)
		require.NoError(t, err)
		require.False(t, got.IsRevoked, "the walk missed it")
		revokedSoon(t, repo, cred.JTI)
	})

	t.Run("an issuance that checked the identity just before it was deactivated", func(t *testing.T) {
		repo, parent, late := raceParent(t)
		late.ParentJTI = ""
		_, err := testDB.NewRaw(`UPDATE identities SET status = 'deactivated' WHERE id = ?`, *parent.IdentityID).Exec(ctx)
		require.NoError(t, err)
		_, err = svc.RevokeAllActiveForIdentity(ctx, *parent.IdentityID, "deactivated")
		require.NoError(t, err)
		// It saw the identity active, and inserts only now: after the walk,
		// and after the revocation ended.
		require.NoError(t, repo.Create(ctx, late))
		revokedSoon(t, repo, late.JTI)
	})

	t.Run("an identity revoked but left active keeps what it is issued afterwards", func(t *testing.T) {
		repo, parent, later := raceParent(t)
		later.ParentJTI = ""
		_, err := svc.RevokeAllActiveForIdentity(ctx, *parent.IdentityID, "cae_signal")
		require.NoError(t, err)
		require.NoError(t, repo.Create(ctx, later))
		time.Sleep(500 * time.Millisecond)
		got, err := repo.GetByJTI(ctx, later.JTI)
		require.NoError(t, err)
		assert.False(t, got.IsRevoked, "issued after the revocation, to an active identity")
	})

	t.Run("a child under an expired token in a revoked chain", func(t *testing.T) {
		repo, root, mid := raceParent(t)
		mid.ExpiresAt = time.Now().Add(-time.Minute) // expired, never revoked: the walk does not lock it
		require.NoError(t, repo.Create(ctx, mid))
		child := *mid
		child.ID, child.JTI, child.ParentJTI, child.ExpiresAt = uuid.NewString(), uuid.NewString(), mid.JTI, root.ExpiresAt
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), &child))
		require.NoError(t, svc.RevokeCredential(ctx, root.ID, root.AccountID, root.ProjectID, "race"))
		require.NoError(t, tx.Commit())
		revokedSoon(t, repo, child.JTI)
	})

	t.Run("an owner's revocation sweeps what was in flight, not what came after", func(t *testing.T) {
		repo, parent, inFlight := raceParent(t)
		inFlight.ParentJTI = ""
		owner := "owner-" + uid("o")
		_, err := testDB.NewRaw(`UPDATE identities SET owner_user_id = ? WHERE id = ?`, owner, *parent.IdentityID).Exec(ctx)
		require.NoError(t, err)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), inFlight))
		_, err = svc.RevokeAllActiveForOwner(ctx, owner, parent.AccountID, "race")
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		// Inserted at once after the revocation ended, as an agent
		// re-authenticating does: left alone, whatever its issued_at says.
		later := *inFlight
		later.ID, later.JTI = uuid.NewString(), uuid.NewString()
		require.NoError(t, repo.Create(ctx, &later))

		revokedSoon(t, repo, inFlight.JTI)
		time.Sleep(300 * time.Millisecond)
		got, err := repo.GetByJTI(ctx, later.JTI)
		require.NoError(t, err)
		assert.False(t, got.IsRevoked, "issued after the revocation: left alone")
	})
}
