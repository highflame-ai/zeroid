// The account boundary in every recursive revocation cascade (migration 081).
//
// Each cascade seeds inside one account and then descends on parent_jti. Until
// 081, only the per-principal cascade (fixed in 079) checked the account on the
// way down: the identity cascade, the single-token cascade and the owner
// cascade followed a parent_jti link into ANY account. A credential in another
// account whose parent named a revoked root died with it.
//
// Token exchange refuses a subject and actor in different tenants, so the mint
// path never writes such a row today. These tests seed it by hand, because the
// point is the database's own guarantee: the cascade is shared by every mint
// path, and the guard lives in only one of them.

package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// foreignChildOf seeds a live credential in a DIFFERENT account whose parent is
// rootJTI: the row a cascade must not follow.
func foreignChildOf(t *testing.T, rootJTI string) string {
	t.Helper()

	return seedCredentialInAccount(t, uid("acct-foreign"), uniqueJTI(t, "foreign-child"), rootJTI,
		"https://idp.example.com", "someone-else")
}

// credentialIDOf returns a credential's row id, which the single-token cascade
// is keyed on.
func credentialIDOf(t *testing.T, jti string) string {
	t.Helper()

	var id string
	require.NoError(t, testDB.NewRaw("SELECT id FROM issued_credentials WHERE jti = ?", jti).
		Scan(context.Background(), &id))

	return id
}

func TestCredentialsCascade_StaysInsideTheAccount(t *testing.T) {
	identityID, rootJTI := seedIdentityWithCredential(t, "", uid("ident-cascade"))
	foreign := foreignChildOf(t, rootJTI)

	var revoked []string
	require.NoError(t, testDB.NewRaw(
		"SELECT jti FROM revoke_credentials_cascade(?, ?, ?)", identityID, time.Now(), "account boundary test",
	).Scan(context.Background(), &revoked))

	assert.True(t, credentialIsRevoked(t, rootJTI), "the identity's own credential dies")
	assert.False(t, credentialIsRevoked(t, foreign),
		"a child in another account must not die with it: the identity cascade is account-scoped")
}

func TestCredentialCascade_StaysInsideTheAccount(t *testing.T) {
	_, rootJTI := seedIdentityWithCredential(t, "", uid("token-cascade"))
	foreign := foreignChildOf(t, rootJTI)

	var revoked []string
	require.NoError(t, testDB.NewRaw(
		"SELECT jti FROM revoke_credential_cascade(?, ?, ?, ?, ?)",
		credentialIDOf(t, rootJTI), testAccountID, testProjectID, time.Now(), "account boundary test",
	).Scan(context.Background(), &revoked))

	assert.True(t, credentialIsRevoked(t, rootJTI), "the token itself dies")
	assert.False(t, credentialIsRevoked(t, foreign),
		"a child in another account must not die with it: the single-token cascade is account-scoped")
}

func TestRevokeByOwner_StaysInsideTheAccount(t *testing.T) {
	owner := uid("owner")
	_, rootJTI := seedIdentityWithCredential(t, owner, uid("owner-cascade"))
	foreign := foreignChildOf(t, rootJTI)

	_, err := callRevokeByOwner(t, owner, testAccountID, "account boundary test")
	require.NoError(t, err)

	assert.True(t, credentialIsRevoked(t, rootJTI), "the owned identity's credential dies")
	assert.False(t, credentialIsRevoked(t, foreign),
		"a child in another account must not die with it: the owner cascade is account-scoped")
}
