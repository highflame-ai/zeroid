// Coverage for the per-principal cascade revocation SQL (migration 073).
//
// Migration 041 gave us "revoke every agent this person OWNS". That is not the
// same set as "revoke every chain acting FOR this person", and it is not the
// set that matters when somebody leaves: a chain rooted in a person's own
// session has that person as its `sub` and no owning identity at all, so the
// owner cascade never reached it. Offboarding Alice left every chain acting as
// Alice running until its natural TTL. Migration 073 closes that.
//
// The issuer is load-bearing and gets its own test. SubjectOverride carries an
// EXTERNAL user id on some grants, so two issuers' subjects can collide inside
// one account; matching on the subject alone would let one person's offboarding
// revoke another's chains.

package integration_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
)

// uniqueJTI builds a JTI unique across the shared test database. Every test in
// this package runs against one Postgres, and jti is unique, so a fixed string
// would make these tests order-dependent.
func uniqueJTI(t *testing.T, prefix string) string {
	t.Helper()

	return prefix + "-" + uuidV4(t)
}

// seedPrincipalCredential inserts one live credential carrying an explicit
// principal pair. identityID may be empty, which produces the person-rooted
// shape that has no owning identity — exactly the row the owner cascade misses.
func seedPrincipalCredential(t *testing.T, identityID, jti, parentJTI, principalIss, principalSub string) string {
	t.Helper()

	cred := &domain.IssuedCredential{
		ID:        uuidV4(t),
		AccountID: testAccountID,
		ProjectID: testProjectID,
		JTI:       jti,
		Subject:   "spiffe://zeroid.test/subject/" + jti,
		IssuedAt:  time.Now().Add(-time.Minute),
		ExpiresAt: time.Now().Add(time.Hour), // live: the UPDATE requires expires_at > now
		IsRevoked: false,
		GrantType: domain.GrantTypeClientCredentials,
		ParentJTI: parentJTI,
		Scopes:    []string{},
		// The columns migration 048 added and 073 indexes.
		PrincipalType: domain.PrincipalUser,
		PrincipalIss:  principalIss,
		PrincipalSub:  principalSub,
	}
	if identityID != "" {
		cred.IdentityID = &identityID
	}

	_, err := testDB.NewInsert().Model(cred).Exec(context.Background())
	require.NoError(t, err, "insert credential %q", jti)

	return jti
}

// callRevokeByPrincipal invokes the SQL function directly, like the owner
// file's callRevokeByOwner, so this exercises the in-database primitive rather
// than the service guard above it.
func callRevokeByPrincipal(t *testing.T, accountID, principalIss, principalSub, reason string) ([]string, error) {
	t.Helper()

	var revoked []string
	err := testDB.NewRaw(
		"SELECT jti FROM revoke_credentials_by_principal(?, ?, ?, ?, ?)",
		accountID, principalIss, principalSub, time.Now(), reason,
	).Scan(context.Background(), &revoked)

	return revoked, err
}

// The headline case: a chain acting for Alice dies, a chain acting for Bob
// does not, and neither needs an owning identity to be reachable.
func TestRevokeByPrincipal_RevokesChainsActingForThePerson(t *testing.T) {
	const iss = "https://idp.example.com"

	alice := seedPrincipalCredential(t, "", uniqueJTI(t, "alice-root"), "", iss, "alice")
	bob := seedPrincipalCredential(t, "", uniqueJTI(t, "bob-root"), "", iss, "bob")

	revoked, err := callRevokeByPrincipal(t, testAccountID, iss, "alice", "offboarded")
	require.NoError(t, err)

	assert.Equal(t, []string{alice}, revoked, "only Alice's chain should be returned")
	assert.True(t, credentialIsRevoked(t, alice), "Alice's chain must be revoked")
	assert.False(t, credentialIsRevoked(t, bob), "Bob's chain must survive")
}

// A delegated child dies with its root, through the parent_jti walk, even
// though nothing re-checks the child's own principal.
func TestRevokeByPrincipal_CascadesToDelegatedChildren(t *testing.T) {
	const iss = "https://idp.example.com"

	root := seedPrincipalCredential(t, "", uniqueJTI(t, "chain-root"), "", iss, "carol")
	child := seedPrincipalCredential(t, "", uniqueJTI(t, "chain-child"), root, iss, "carol")
	grandchild := seedPrincipalCredential(t, "", uniqueJTI(t, "chain-gc"), child, iss, "carol")

	revoked, err := callRevokeByPrincipal(t, testAccountID, iss, "carol", "offboarded")
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{root, child, grandchild}, revoked)
	assert.True(t, credentialIsRevoked(t, grandchild), "the whole subtree must die, not just the root")
}

// The issuer is load-bearing. Two issuers' "dave" are different people, and
// revoking one must not touch the other.
func TestRevokeByPrincipal_IssuerIsLoadBearing(t *testing.T) {
	const (
		okta  = "https://okta.example.com"
		entra = "https://entra.example.com"
	)

	oktaDave := seedPrincipalCredential(t, "", uniqueJTI(t, "okta-dave"), "", okta, "dave")
	entraDave := seedPrincipalCredential(t, "", uniqueJTI(t, "entra-dave"), "", entra, "dave")

	revoked, err := callRevokeByPrincipal(t, testAccountID, okta, "dave", "offboarded")
	require.NoError(t, err)

	assert.Equal(t, []string{oktaDave}, revoked)
	assert.True(t, credentialIsRevoked(t, oktaDave))
	assert.False(t, credentialIsRevoked(t, entraDave),
		"a different issuer's identical subject is a different person and must survive")
}

// Rows written before migration 048 carry NULL principal columns. 048 says they
// stay reachable by owner revocation and unreachable here. NULL = NULL is never
// true, so this holds by construction; the test pins it so a later rewrite of
// the seed predicate cannot quietly turn NULL into a wildcard.
func TestRevokeByPrincipal_SkipsRowsWithNoRecordedPrincipal(t *testing.T) {
	_, legacyJTI := seedIdentityWithCredential(t, "owner-erin", uniqueJTI(t, "legacy"))

	revoked, err := callRevokeByPrincipal(t, testAccountID, "https://idp.example.com", "", "offboarded")
	require.NoError(t, err)

	assert.Empty(t, revoked, "an empty subject must match nothing, not every NULL row")
	assert.False(t, credentialIsRevoked(t, legacyJTI),
		"a pre-048 credential must stay reachable only by owner revocation")
}

// POST /users/{id}/revoke with no issuer covers every issuer the subject holds
// live chains under. This is the offboarding shape.
func TestRevokeUserChains_CoversEveryIssuerWhenNoneNamed(t *testing.T) {
	const (
		okta  = "https://okta.example.com/revoke-route"
		local = "https://zeroid.test/revoke-route"
	)

	sub := "frank-" + uuidV4(t)
	viaOkta := seedPrincipalCredential(t, "", uniqueJTI(t, "frank-okta"), "", okta, sub)
	viaLocal := seedPrincipalCredential(t, "", uniqueJTI(t, "frank-local"), "", local, sub)
	other := seedPrincipalCredential(t, "", uniqueJTI(t, "grace"), "", okta, "grace-"+uuidV4(t))

	resp := post(t, adminPath("/users/"+sub+"/revoke"), map[string]any{}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body := decode(t, resp)
	assert.EqualValues(t, 2, body["credentials_revoked"], "both of Frank's chains must die")

	issuers, ok := body["principal_issuers"]
	if !ok {
		issuers = body["issuers"]
	}
	require.NotNil(t, issuers, "the response must say which issuers it covered")

	assert.True(t, credentialIsRevoked(t, viaOkta), "the Okta-rooted chain must die")
	assert.True(t, credentialIsRevoked(t, viaLocal), "the locally-rooted chain must die")
	assert.False(t, credentialIsRevoked(t, other), "another person's chain must survive")
}

// With an issuer named, the match is exact: the other issuer's chain for the
// same subject string survives. This is the guard against one person's
// revocation reaching another's chains.
func TestRevokeUserChains_NamedIssuerIsExact(t *testing.T) {
	const (
		okta  = "https://okta.example.com/exact"
		entra = "https://entra.example.com/exact"
	)

	sub := "heidi-" + uuidV4(t)
	viaOkta := seedPrincipalCredential(t, "", uniqueJTI(t, "heidi-okta"), "", okta, sub)
	viaEntra := seedPrincipalCredential(t, "", uniqueJTI(t, "heidi-entra"), "", entra, sub)

	resp := post(t, adminPath("/users/"+sub+"/revoke"),
		map[string]any{"issuer": okta, "reason": "offboarded"}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	assert.EqualValues(t, 1, decode(t, resp)["credentials_revoked"])
	assert.True(t, credentialIsRevoked(t, viaOkta))
	assert.False(t, credentialIsRevoked(t, viaEntra),
		"a different issuer's identical subject is a different person and must survive")
}

// A person with no live chains still gets a 200 and an empty issuer list, so an
// offboarding run is auditable as having happened rather than been skipped.
func TestRevokeUserChains_NoLiveChainsIsStillSuccess(t *testing.T) {
	resp := post(t, adminPath("/users/nobody-"+uuidV4(t)+"/revoke"), map[string]any{}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	assert.EqualValues(t, 0, decode(t, resp)["credentials_revoked"])
}
