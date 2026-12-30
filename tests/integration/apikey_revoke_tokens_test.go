package integration_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

func revokeKey(t *testing.T, id string, headers map[string]string) int {
	t.Helper()
	resp := post(t, adminPath("/api-keys/"+id+"/revoke"), map[string]any{"reason": "leaked"}, headers)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Revoking a key ends the tokens issued from it and those delegated from them,
// and nothing else: not another key's tokens on the same identity, and not a
// row in another account that names one as its parent.
func TestRevokeAPIKey_RevokesItsTokens(t *testing.T) {
	agent := registerIdentity(t, uid("key-revoke"), []string{"data:read"})
	keyA, secretA := createIdentityKey(t, agent.ID, "")
	_, secretB := createIdentityKey(t, agent.ID, "")

	tokenA, tokenB := mustAPIKeyToken(t, secretA), mustAPIKeyToken(t, secretB)
	childA := exchangeForSubAgent(t, tokenA, "key-revoke-child")
	foreign := seedCredentialInAccount(t, uid("other-account"), uniqueJTI(t, "foreign-child"), jtiOf(t, tokenA), "https://idp.example.com", "person")

	require.Equal(t, http.StatusNotFound, revokeKey(t, keyA, tenantHeaders(uid("other-acct"), uid("other-proj"))))
	assert.Equal(t, true, introspect(t, tokenA)["active"], "another tenant cannot revoke the key's tokens")

	require.Equal(t, http.StatusOK, revokeKey(t, keyA, adminHeaders()))

	for name, token := range map[string]string{"the key's token": tokenA, "its delegated child": childA} {
		assert.Equal(t, false, introspect(t, token)["active"], name)
		events := revocationCapture.forJTI(jtiOf(t, token))
		require.Len(t, events, 1, name)
		assert.Equal(t, "api_key_revoked", events[0].Reason)
	}
	assert.Equal(t, true, introspect(t, tokenB)["active"], "the other key's token")
	assert.Empty(t, revocationCapture.forJTI(jtiOf(t, tokenB)))
	assert.False(t, credentialIsRevoked(t, foreign), "the cascade stays in the account")

	assert.Equal(t, http.StatusNotFound, revokeKey(t, keyA, adminHeaders()), "nothing left to revoke")
}

// A revoke that failed between the key and its tokens left the key revoked.
// Asking again must still end the tokens.
func TestRevokeAPIKey_RetryRevokesTheTokens(t *testing.T) {
	agent := registerIdentity(t, uid("key-revoke-retry"), []string{"data:read"})
	key, secret := createIdentityKey(t, agent.ID, "")
	token := mustAPIKeyToken(t, secret)
	_, err := testDB.NewRaw("UPDATE service_keys SET state = ? WHERE id = ?", domain.APIKeyStateRevoked, key).Exec(context.Background())
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, revokeKey(t, key, adminHeaders()))
	assert.Equal(t, false, introspect(t, token)["active"])
}

// What an issuance in flight inserts after the revocation's walk is revoked
// too: a token of the key by the sweep, a delegated child at once, because its
// insert holds a lock the walk waits on.
func TestRevokeAPIKey_RevokesWhatWasInFlight(t *testing.T) {
	ctx := context.Background()
	old := service.RevocationSweepDelay
	service.RevocationSweepDelay = 200 * time.Millisecond
	t.Cleanup(func() { service.RevocationSweepDelay = old })
	repo := postgres.NewCredentialRepository(testDB)
	svc := service.NewCredentialService(repo, nil, nil, nil, federationIssuer, 900, 3600, 30)

	t.Run("a token of the key", func(t *testing.T) {
		_, _, cred := raceParent(t)
		cred.ParentJTI, cred.APIKeyID = "", uuidV4(t)
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), cred))
		n, err := svc.RevokeAllActiveForAPIKey(ctx, cred.APIKeyID, cred.AccountID, "race")
		require.NoError(t, err)
		require.Zero(t, n, "the walk missed it")
		require.NoError(t, tx.Commit())
		require.Eventually(t, func() bool { return credentialIsRevoked(t, cred.JTI) }, 5*time.Second, 50*time.Millisecond)
	})

	t.Run("a delegated child", func(t *testing.T) {
		_, _, parent := raceParent(t)
		parent.ParentJTI, parent.APIKeyID = "", uuidV4(t)
		require.NoError(t, repo.Create(ctx, parent))
		child := *parent
		child.ID, child.JTI, child.ParentJTI, child.APIKeyID = uuidV4(t), uuidV4(t), parent.JTI, ""
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, repo.Create(postgres.WithTx(ctx, tx), &child))

		revoked := make(chan int, 1)
		go func() {
			rows, _ := repo.RevokeAllActiveForAPIKey(ctx, parent.APIKeyID, parent.AccountID, "race")
			revoked <- len(rows)
		}()
		waitForLockWait(t)
		require.NoError(t, tx.Commit())
		assert.Equal(t, 2, <-revoked)
		assert.True(t, credentialIsRevoked(t, child.JTI))
	})
}

// A caller that disconnects once the key is revoked does not stop the
// revocation of its tokens.
func TestRevokeAPIKey_FinishesWhenTheCallerDisconnects(t *testing.T) {
	agent := registerIdentity(t, uid("key-revoke-gone"), []string{"data:read"})
	key, secret := createIdentityKey(t, agent.ID, "")
	jti := jtiOf(t, mustAPIKeyToken(t, secret))
	creds := service.NewCredentialService(postgres.NewCredentialRepository(testDB), nil, nil, nil, federationIssuer, 900, 3600, 30)
	t.Cleanup(creds.StopSweeps)
	svc := service.NewAPIKeyService(postgres.NewAPIKeyRepository(testDB), nil, nil, creds)

	// Hold the token's row, so the call is cancelled between the key and the token.
	tx, err := testDB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.NewRaw("SELECT 1 FROM issued_credentials WHERE jti = ? FOR SHARE", jti).Exec(context.Background())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := svc.RevokeKey(ctx, key, testAccountID, testProjectID, "", "leaked")
		done <- err
	}()
	waitForLockWait(t)
	cancel()
	require.NoError(t, tx.Rollback())
	require.NoError(t, <-done)
	assert.True(t, credentialIsRevoked(t, jti))
}
