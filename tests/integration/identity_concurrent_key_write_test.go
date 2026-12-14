package integration_test

// An identity update reads the identity, applies the change it was asked for
// in memory, and writes the row back. These tests commit another write to the
// same identity between that read and that write, and pin what the update's
// write keeps:
//
//   - A write that does not change the public key leaves the key as stored,
//     so an edit or a deactivation that read the identity before its key was
//     replaced keeps the replacement.
//   - A change of the public key writes the key and nothing else, so a
//     rotation that read the identity before an edit keeps the edit.
//   - A self-service rotation is authorized by the key it replaces, so it is
//     refused, and the key left as it is, when another key was written after
//     the rotation read the identity.
//
// The interleaving is deterministic. The other write runs in a transaction
// the test holds open, which holds the row's lock. The request reads the
// identity without waiting (a read sees the last committed row), waits on the
// lock at its own write, and only then does the test commit.

import (
	"context"
	"crypto/ecdsa"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// holdIdentityWrite runs query, a write to an identity row, in a transaction
// it leaves open. The returned function commits it once another session
// waits on the row's lock.
func holdIdentityWrite(t *testing.T, query string, args ...any) (commitWhenWaitedOn func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	var pid int
	require.NoError(t, tx.NewRaw("SELECT pg_backend_pid()").Scan(ctx, &pid))
	_, err = tx.ExecContext(ctx, query, args...)
	require.NoError(t, err)
	return func() {
		t.Helper()
		waitBlockedBy(t, pid)
		require.NoError(t, tx.Commit())
	}
}

// sendWhileHeld sends req from another goroutine, commits the held write once
// the request waits on it, and returns the request's response.
func sendWhileHeld(t *testing.T, commit func(), req *http.Request) *http.Response {
	t.Helper()
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		done <- result{resp, err}
	}()
	commit()
	select {
	case r := <-done:
		require.NoError(t, r.err)
		return r.resp
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not finish after the held write committed")
		return nil
	}
}

// storedIdentity reads the identity as the store holds it.
func storedIdentity(t *testing.T, id string) *domain.Identity {
	t.Helper()
	identity, err := postgres.NewIdentityRepository(testDB).GetByID(context.Background(), id, testAccountID, testProjectID)
	require.NoError(t, err)
	return identity
}

// jwtBearerStatus is the status of a jwt-bearer grant whose assertion key
// signed for the identity wimse.
func jwtBearerStatus(t *testing.T, key *ecdsa.PrivateKey, wimse string) int {
	t.Helper()
	resp := jwtBearerScope(t, buildAssertion(t, key, wimse), "")
	_ = decode(t, resp)
	return resp.StatusCode
}

// ownToken is the identity's own access token, from a jwt-bearer grant with
// key.
func ownToken(t *testing.T, key *ecdsa.PrivateKey, wimse string) string {
	t.Helper()
	resp := jwtBearerScope(t, buildAssertion(t, key, wimse), "")
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	token, _ := body["access_token"].(string)
	require.NotEmpty(t, token)
	return token
}

// rotationRequest is a self-service rotation from current to next on the
// identity's own token, with a proof of each key.
func rotationRequest(t *testing.T, token, wimse string, current, next *ecdsa.PrivateKey) *http.Request {
	t.Helper()
	return newRequest(t, http.MethodPost, "/agents/self/public-key", map[string]any{
		"new_public_key_pem": ecPublicKeyPEM(t, next),
		"new_key_proof":      selfKeyProof(t, next, wimse, nil),
		"current_key_proof":  selfKeyProof(t, current, wimse, next),
	}, map[string]string{"Authorization": "Bearer " + token})
}

// TestIdentityWriteRacingAKeyChangeKeepsTheNewerKey: an update that does not
// change the public key, and read the identity before its key was replaced,
// leaves the replacement in place, both key columns included.
func TestIdentityWriteRacingAKeyChangeKeepsTheNewerKey(t *testing.T) {
	// replaceKey holds the key change that commits between the update's read
	// and its write.
	replaceKey := func(t *testing.T, id string, key *ecdsa.PrivateKey) func() {
		t.Helper()
		return holdIdentityWrite(t,
			"UPDATE identities SET public_key_pem = ?, public_key_channel_trusted = true WHERE id = ?",
			ecPublicKeyPEM(t, key), id)
	}

	t.Run("an edit", func(t *testing.T) {
		old, next := generateKey(t), generateKey(t)
		agent := registerIdentity(t, uid("key-race-edit"), nil, ecPublicKeyPEM(t, old))

		resp := sendWhileHeld(t, replaceKey(t, agent.ID, next), newRequest(t, http.MethodPatch,
			adminPath("/identities/"+agent.ID), map[string]any{"description": "edited"}, adminHeaders()))
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		assert.Equal(t, ecPublicKeyPEM(t, next), body["public_key_pem"], "the response shows the key in force")

		stored := storedIdentity(t, agent.ID)
		assert.Equal(t, "edited", stored.Description, "the edit is written")
		assert.Equal(t, ecPublicKeyPEM(t, next), stored.PublicKeyPEM, "the edit leaves the newer key")
		assert.True(t, stored.PublicKeyChannelTrusted, "and the newer key's record of how it was written")
		assert.Equal(t, http.StatusOK, jwtBearerStatus(t, next, agent.WIMSEURI), "the newer key authenticates")
		assert.Equal(t, http.StatusBadRequest, jwtBearerStatus(t, old, agent.WIMSEURI), "the replaced key does not")
	})

	t.Run("a deactivation", func(t *testing.T) {
		old, next := generateKey(t), generateKey(t)
		agent := registerIdentity(t, uid("key-race-deactivate"), nil, ecPublicKeyPEM(t, old))

		resp := sendWhileHeld(t, replaceKey(t, agent.ID, next), newRequest(t, http.MethodDelete,
			adminPath("/identities/"+agent.ID), nil, adminHeaders()))
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)

		stored := storedIdentity(t, agent.ID)
		assert.Equal(t, domain.IdentityStatusDeactivated, stored.Status)
		assert.Equal(t, ecPublicKeyPEM(t, next), stored.PublicKeyPEM, "the deactivation leaves the newer key")

		// Brought back, the identity authenticates with the newer key only.
		resp = doRequest(t, http.MethodPatch, adminPath("/identities/"+agent.ID),
			map[string]any{"status": "active"}, adminHeaders())
		body = decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		assert.Equal(t, http.StatusOK, jwtBearerStatus(t, next, agent.WIMSEURI), "the newer key authenticates")
		assert.Equal(t, http.StatusBadRequest, jwtBearerStatus(t, old, agent.WIMSEURI), "the replaced key does not")
	})
}

// TestPublicKeyChangeRacingAnEditKeepsTheEdit: a change of the public key that
// read the identity before an edit committed writes the key and leaves the
// edit in place.
func TestPublicKeyChangeRacingAnEditKeepsTheEdit(t *testing.T) {
	old, next := generateKey(t), generateKey(t)
	agent := registerIdentity(t, uid("key-race-rotate"), []string{"data:read", "data:write"}, ecPublicKeyPEM(t, old))
	token := ownToken(t, old, agent.WIMSEURI)

	edit := holdIdentityWrite(t,
		"UPDATE identities SET allowed_scopes = ARRAY['data:read'], description = 'edited' WHERE id = ?", agent.ID)
	resp := sendWhileHeld(t, edit, rotationRequest(t, token, agent.WIMSEURI, old, next))
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)

	stored := storedIdentity(t, agent.ID)
	assert.Equal(t, ecPublicKeyPEM(t, next), stored.PublicKeyPEM, "the rotation is written")
	assert.Equal(t, []string{"data:read"}, stored.AllowedScopes, "the rotation leaves the narrowed scopes")
	assert.Equal(t, "edited", stored.Description, "and the rest of the edit")
}

// TestSelfServiceRotationRefusedWhenTheKeyWasReplaced: a self-service change
// of an identity's key is checked against the key the identity has when the
// request reads it: a rotation proves possession of that key, and a first
// enrollment needs the identity to have none. When another key is written
// after that read, the request is refused and the other key stays.
func TestSelfServiceRotationRefusedWhenTheKeyWasReplaced(t *testing.T) {
	t.Run("a rotation", func(t *testing.T) {
		old, replacement, next := generateKey(t), generateKey(t), generateKey(t)
		agent := registerIdentity(t, uid("key-race-replaced"), nil, ecPublicKeyPEM(t, old))
		token := ownToken(t, old, agent.WIMSEURI)

		replace := holdIdentityWrite(t, "UPDATE identities SET public_key_pem = ? WHERE id = ?",
			ecPublicKeyPEM(t, replacement), agent.ID)
		resp := sendWhileHeld(t, replace, rotationRequest(t, token, agent.WIMSEURI, old, next))
		body := decode(t, resp)
		require.Equal(t, http.StatusConflict, resp.StatusCode, "%v", body)

		assert.Equal(t, ecPublicKeyPEM(t, replacement), storedIdentity(t, agent.ID).PublicKeyPEM, "the key written in between stays")
		assert.Equal(t, http.StatusOK, jwtBearerStatus(t, replacement, agent.WIMSEURI), "and authenticates")
		assert.Equal(t, http.StatusBadRequest, jwtBearerStatus(t, next, agent.WIMSEURI), "the refused key does not")
	})

	t.Run("a first enrollment", func(t *testing.T) {
		agent := registerAgent(t, uid("key-race-first"))
		resp := post(t, "/oauth2/token", map[string]any{"grant_type": "api_key", "api_key": agent.APIKey}, nil)
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		token, _ := body["access_token"].(string)
		wimse := storedIdentity(t, agent.AgentID).WIMSEURI
		replacement, next := generateKey(t), generateKey(t)

		replace := holdIdentityWrite(t, "UPDATE identities SET public_key_pem = ? WHERE id = ?",
			ecPublicKeyPEM(t, replacement), agent.AgentID)
		resp = sendWhileHeld(t, replace, newRequest(t, http.MethodPost, "/agents/self/public-key", map[string]any{
			"new_public_key_pem": ecPublicKeyPEM(t, next),
			"new_key_proof":      selfKeyProof(t, next, wimse, nil),
		}, map[string]string{"Authorization": "Bearer " + token}))
		body = decode(t, resp)
		require.Equal(t, http.StatusConflict, resp.StatusCode, "%v", body)

		assert.Equal(t, ecPublicKeyPEM(t, replacement), storedIdentity(t, agent.AgentID).PublicKeyPEM, "the key written in between stays")
	})
}

// TestIdentityStaleWriteLeavesThePublicKey: a repository write of an identity
// that does not set the public key leaves the stored key, and returns it,
// instead of writing back the key it read. It is the write an edit, a status
// change and a discovery sync make after their unlocked read.
func TestIdentityStaleWriteLeavesThePublicKey(t *testing.T) {
	ctx := context.Background()
	repo := postgres.NewIdentityRepository(testDB)
	old, next := generateKey(t), generateKey(t)
	agent := registerIdentity(t, uid("key-stale-write"), nil, ecPublicKeyPEM(t, old))

	stale, err := repo.GetByID(ctx, agent.ID, testAccountID, testProjectID)
	require.NoError(t, err)
	_, err = testDB.ExecContext(ctx, "UPDATE identities SET public_key_pem = ?, public_key_channel_trusted = true WHERE id = ?",
		ecPublicKeyPEM(t, next), agent.ID)
	require.NoError(t, err)

	stale.Description = "stale"
	require.NoError(t, repo.Update(ctx, stale, postgres.IdentityUpdate{PriorStatus: stale.Status, PriorSubType: stale.SubType}))

	stored := storedIdentity(t, agent.ID)
	assert.Equal(t, "stale", stored.Description, "the write goes through")
	assert.Equal(t, ecPublicKeyPEM(t, next), stored.PublicKeyPEM, "and leaves the stored key")
	assert.True(t, stored.PublicKeyChannelTrusted)
	assert.Equal(t, ecPublicKeyPEM(t, next), stale.PublicKeyPEM, "the written identity carries the stored key")
	assert.True(t, stale.PublicKeyChannelTrusted)
}

// TestReplacePublicKeyWritesOnlyTheKey: the repository's key replacement
// writes the key columns and nothing else, and only while the identity still
// has the key the caller read.
func TestReplacePublicKeyWritesOnlyTheKey(t *testing.T) {
	ctx := context.Background()
	repo := postgres.NewIdentityRepository(testDB)
	old, next, other := generateKey(t), generateKey(t), generateKey(t)
	agent := registerIdentity(t, uid("key-replace"), []string{"data:read", "data:write"}, ecPublicKeyPEM(t, old))

	stale, err := repo.GetByID(ctx, agent.ID, testAccountID, testProjectID)
	require.NoError(t, err)
	_, err = testDB.ExecContext(ctx,
		"UPDATE identities SET allowed_scopes = ARRAY['data:read'], description = 'edited' WHERE id = ?", agent.ID)
	require.NoError(t, err)

	stale.PublicKeyPEM = ecPublicKeyPEM(t, next)
	stale.PublicKeyChannelTrusted = true
	require.NoError(t, repo.ReplacePublicKey(ctx, stale, stale.Status, stale.SubType, ecPublicKeyPEM(t, old)))
	stored := storedIdentity(t, agent.ID)
	assert.Equal(t, ecPublicKeyPEM(t, next), stored.PublicKeyPEM, "the key is written")
	assert.True(t, stored.PublicKeyChannelTrusted, "with its record of how it was written")
	assert.Equal(t, []string{"data:read"}, stored.AllowedScopes, "the edit's scopes stay")
	assert.Equal(t, "edited", stored.Description, "and its description")
	assert.Equal(t, []string{"data:read"}, stale.AllowedScopes, "the written identity is the stored row")

	// The key is no longer the one this identity value was read with.
	stale.PublicKeyPEM = ecPublicKeyPEM(t, other)
	err = repo.ReplacePublicKey(ctx, stale, stale.Status, stale.SubType, ecPublicKeyPEM(t, old))
	require.ErrorIs(t, err, postgres.ErrIdentityChanged)
	assert.Equal(t, ecPublicKeyPEM(t, next), storedIdentity(t, agent.ID).PublicKeyPEM, "nothing is written")
}
