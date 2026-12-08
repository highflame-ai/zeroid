// End-to-end coverage for the person-revocation ROUTE: POST /users/{id}/revoke.
//
// revoke_by_principal_test.go seeds credential rows and calls the SQL function
// directly. That proves the cascade, but not the thing an operator actually
// invokes, and not the thing the feature exists for. This file drives the route
// with real tokens minted through the real grants, and covers what the SQL
// tests cannot reach: the handler's tenant scoping, the response body,
// idempotency, the CAEP fan-out, and — the point of the whole feature — that a
// live token stops working the moment the person is revoked.
//
// Every case builds its own tenant and its own people. A run touches no other
// test's rows, so these cases are safe to run against a shared database and
// safe to run in any order.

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

// revokeUser drives the route the way an operator does. An empty issuer omits
// the field, which is the offboarding case: cover every issuer the person holds
// live chains under.
func revokeUser(t *testing.T, tn hrdTenant, userID, issuer, reason string) (int, map[string]any) {
	t.Helper()

	body := map[string]any{"reason": reason}
	if issuer != "" {
		body["issuer"] = issuer
	}

	resp := post(t, adminPath("/users/"+userID+"/revoke"), body, tn.headers)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}

	return resp.StatusCode, decode(t, resp)
}

// personRoot mints a root token for a NAMED person through the trusted-broker
// grant. hrdTenant.userRoot generates the id itself; the account-boundary case
// needs the same person in two tenants, so this one takes the id.
func personRoot(t *testing.T, tn hrdTenant, userID string, scopes []string) string {
	t.Helper()

	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": testUserSessionGrant,
		"account_id": tn.account,
		"project_id": tn.project,
		"user_id":    userID,
		"scope":      scopesToString(scopes),
	}, map[string]string{testTrustedServiceHeader: "trusted-service"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "broker root for %s", userID)

	defer func() { _ = resp.Body.Close() }()

	return decode(t, resp)["access_token"].(string)
}

// introspectAs reads a token through the tenant that owns it. The shared
// introspect helper asks as the default test account, which is not the account
// any of these cases run in.
func introspectAs(t *testing.T, tn hrdTenant, token string) map[string]any {
	t.Helper()

	resp := post(t, "/oauth2/token/introspect", map[string]string{"token": token}, tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	defer func() { _ = resp.Body.Close() }()

	return decode(t, resp)
}

// seedCredentialInAccount inserts one live credential into a NAMED account.
// The route cannot mint a chain whose parent lives in another account, so the
// account-boundary cascade case builds that row by hand.
func seedCredentialInAccount(t *testing.T, accountID, jti, parentJTI, principalIss, principalSub string) string {
	t.Helper()

	cred := &domain.IssuedCredential{
		ID:            uuidV4(t),
		AccountID:     accountID,
		ProjectID:     "hrd-proj",
		JTI:           jti,
		Subject:       "spiffe://zeroid.test/subject/" + jti,
		IssuedAt:      time.Now().Add(-time.Minute),
		ExpiresAt:     time.Now().Add(time.Hour),
		IsRevoked:     false,
		GrantType:     domain.GrantTypeClientCredentials,
		ParentJTI:     parentJTI,
		Scopes:        []string{},
		PrincipalType: domain.PrincipalUser,
		PrincipalIss:  principalIss,
		PrincipalSub:  principalSub,
	}

	_, err := testDB.NewInsert().Model(cred).Exec(context.Background())
	require.NoError(t, err, "insert credential %q", jti)

	return jti
}

// The headline case. Alice holds a three-hop chain and Bob holds a two-hop
// chain in the same tenant. Revoking Alice kills all three of hers, leaves both
// of Bob's, and — the part no SQL test can show — her deepest token stops
// introspecting active while his still does.
func TestRevokeUserChains_RouteKillsTheChainAndStopsTheLiveToken(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	alice := uid("alice")
	aliceRoot := personRoot(t, tn, alice, scopes)
	hop1Body, _ := tn.exchange(t, policyID, uid("alice-hop1"), scopes, aliceRoot)
	aliceHop1 := hop1Body["access_token"].(string)
	hop2Body, _ := tn.exchange(t, policyID, uid("alice-hop2"), scopes, aliceHop1)
	aliceHop2 := hop2Body["access_token"].(string)

	bob := uid("bob")
	bobRoot := personRoot(t, tn, bob, scopes)
	bobHopBody, _ := tn.exchange(t, policyID, uid("bob-hop1"), scopes, bobRoot)
	bobHop := bobHopBody["access_token"].(string)

	require.True(t, introspectAs(t, tn, aliceHop2)["active"].(bool), "alice's leaf is live before the revocation")

	status, body := revokeUser(t, tn, alice, "", "offboarded")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, float64(3), body["credentials_revoked"], "the root and both delegated hops")
	assert.NotEmpty(t, body["issuers"], "the issuer actually covered is reported")

	for name, tok := range map[string]string{"root": aliceRoot, "hop1": aliceHop1, "hop2": aliceHop2} {
		assert.True(t, credentialIsRevoked(t, jtiOf(t, tok)), "alice's %s must be revoked", name)
	}

	for name, tok := range map[string]string{"root": bobRoot, "hop1": bobHop} {
		assert.False(t, credentialIsRevoked(t, jtiOf(t, tok)), "bob's %s must survive", name)
	}

	assert.False(t, introspectAs(t, tn, aliceHop2)["active"].(bool), "alice's leaf must stop working")
	assert.True(t, introspectAs(t, tn, bobHop)["active"].(bool), "bob's chain must keep working")
}

// The multi-tenancy invariant. One person id can exist in two accounts — an
// email, say, at a customer who runs two tenants. Revoking them in one account
// must not reach into the other.
func TestRevokeUserChains_StopsAtTheAccountBoundary(t *testing.T) {
	scopes := []string{"data:read"}
	person := uid("shared-person")

	mine := newTenant(t, "rfc8693")
	theirs := newTenant(t, "rfc8693")

	myRoot := personRoot(t, mine, person, scopes)
	theirRoot := personRoot(t, theirs, person, scopes)

	status, body := revokeUser(t, mine, person, "", "offboarded")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, float64(1), body["credentials_revoked"], "only this account's chain")

	assert.True(t, credentialIsRevoked(t, jtiOf(t, myRoot)))
	assert.False(t, credentialIsRevoked(t, jtiOf(t, theirRoot)),
		"the same person's chain in another account must survive")
}

// The cascade must hold the same boundary the seed does. The recursive walk
// joins on parent_jti alone, so this seeds a child row in another account that
// names the revoked root as its parent and checks the walk does not follow it.
func TestRevokeUserChains_CascadeStaysInsideTheAccount(t *testing.T) {
	scopes := []string{"data:read"}
	person := uid("cascade-person")

	mine := newTenant(t, "rfc8693")
	theirs := newTenant(t, "rfc8693")

	myRoot := personRoot(t, mine, person, scopes)
	rootJTI := jtiOf(t, myRoot)
	iss := principalOf(t, myRoot).Iss
	require.NotEmpty(t, iss, "the broker root records its issuer")

	foreign := seedCredentialInAccount(t, theirs.account, uniqueJTI(t, "foreign-child"), rootJTI, iss, person)

	status, _ := revokeUser(t, mine, person, "", "offboarded")
	require.Equal(t, http.StatusOK, status)

	assert.True(t, credentialIsRevoked(t, rootJTI), "the root in this account dies")
	assert.False(t, credentialIsRevoked(t, foreign),
		"a child in another account must not die with it: the cascade is account-scoped")
}

// The route is documented idempotent, because the SCIM offboarding worker
// retries it until it gets a 200. A second call changes nothing and still
// succeeds.
func TestRevokeUserChains_IsIdempotent(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	person := uid("retry-person")
	root := personRoot(t, tn, person, scopes)

	status, first := revokeUser(t, tn, person, "", "offboarded")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, float64(1), first["credentials_revoked"])

	status, second := revokeUser(t, tn, person, "", "offboarded")
	require.Equal(t, http.StatusOK, status, "a retry must still succeed")
	assert.Equal(t, float64(0), second["credentials_revoked"], "nothing left to revoke")
	assert.True(t, credentialIsRevoked(t, jtiOf(t, root)))
}

// With an issuer in the body the match is exact. Naming an issuer the person
// does not hold chains under revokes nothing and still returns 200, so a
// caller that guesses the issuer fails safe rather than over-revoking.
func TestRevokeUserChains_NamedIssuerIsExactOnTheRoute(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	person := uid("issuer-person")
	root := personRoot(t, tn, person, scopes)
	theirIssuer := principalOf(t, root).Iss
	require.NotEmpty(t, theirIssuer)

	status, body := revokeUser(t, tn, person, "https://not-their-idp.example.com", "offboarded")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, float64(0), body["credentials_revoked"], "a different issuer is a different person")
	assert.False(t, credentialIsRevoked(t, jtiOf(t, root)), "their chain must survive")

	status, body = revokeUser(t, tn, person, theirIssuer, "offboarded")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, float64(1), body["credentials_revoked"])
	assert.True(t, credentialIsRevoked(t, jtiOf(t, root)))
}

// Every revoked JTI reaches the RevocationNotifier exactly once, so a
// subscriber's deny set covers the whole chain. A surviving person's JTI must
// produce no event at all.
func TestRevokeUserChains_EmitsOneEventPerRevokedJTI(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	person := uid("signal-person")
	root := personRoot(t, tn, person, scopes)
	hopBody, _ := tn.exchange(t, policyID, uid("signal-hop"), scopes, root)
	hop := hopBody["access_token"].(string)

	bystander := uid("signal-bystander")
	bystanderRoot := personRoot(t, tn, bystander, scopes)

	rootJTI, hopJTI, bystanderJTI := jtiOf(t, root), jtiOf(t, hop), jtiOf(t, bystanderRoot)
	require.Empty(t, revocationCapture.forJTI(rootJTI), "no event before the revocation")

	status, _ := revokeUser(t, tn, person, "", "offboarded")
	require.Equal(t, http.StatusOK, status)

	assert.Len(t, revocationCapture.forJTI(rootJTI), 1, "exactly one event for the root")
	assert.Len(t, revocationCapture.forJTI(hopJTI), 1, "exactly one event for the delegated hop")
	assert.Empty(t, revocationCapture.forJTI(bystanderJTI), "the other person produces no event")

	e := revocationCapture.forJTI(hopJTI)[0]
	assert.Equal(t, tn.account, e.AccountID, "the event names the tenant it happened in")
	assert.False(t, e.ExpiresAt.IsZero(), "subscribers size their deny set from ExpiresAt")
}

// The offboarding path must revoke the chains acting for the departing person,
// not only the agents they own. That is the whole reason the per-principal
// cascade exists: a chain rooted in a person's own session has no owning
// identity, so the owner sweep never reaches it.
//
// OffboardOwner runs both cascades and reports the second as
// chains_revoked_acting_for. Nothing covered that field before this test.
func TestOffboardByOwner_RevokesChainsActingForThePerson(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	// The person's own session, and one hop delegated from it. Neither has an
	// owning identity, so only the principal cascade can reach them.
	person := uid("leaver")
	root := personRoot(t, tn, person, scopes)
	hopBody, _ := tn.exchange(t, policyID, uid("leaver-hop"), scopes, root)
	hop := hopBody["access_token"].(string)

	resp := post(t, adminPath("/identities/offboard-by-owner"),
		map[string]any{"owner_user_id": person, "reason": "left the company"}, tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body := decode(t, resp)
	_ = resp.Body.Close()

	assert.Equal(t, float64(2), body["chains_revoked_acting_for"],
		"the person's own session and its delegated hop")
	assert.True(t, credentialIsRevoked(t, jtiOf(t, root)), "the person's session must be revoked")
	assert.True(t, credentialIsRevoked(t, jtiOf(t, hop)), "the delegated hop must be revoked")
}
