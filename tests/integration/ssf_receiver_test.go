// Coverage for the Shared Signals receiver (highflame-authn#242).
//
// The gap it closes: ZeroID mints short-lived tokens from a person's ID-JAG,
// and those tokens keep working after the IdP has ended the session they came
// from. Nothing in the grant flow can fix that, because the IdP never speaks
// to ZeroID again after the assertion. The signal has to be pushed.

package integration_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/mockidp"
)

const (
	caepSessionRevoked   = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	riscAccountDisabled  = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	secEventJWTMediaType = "secevent+jwt"
)

// seedChainFor inserts one live credential whose principal is (iss, sub) in a
// named tenant, with no owning identity: the person-rooted shape the owner
// cascade cannot reach.
func seedChainFor(t *testing.T, accountID, projectID, jti, principalIss, principalSub string) string {
	t.Helper()

	cred := &domain.IssuedCredential{
		ID:            uuidV4(t),
		AccountID:     accountID,
		ProjectID:     projectID,
		JTI:           jti,
		Subject:       "spiffe://zeroid.test/subject/" + jti,
		IssuedAt:      time.Now().Add(-time.Minute),
		ExpiresAt:     time.Now().Add(time.Hour),
		IsRevoked:     false,
		GrantType:     domain.GrantTypeClientCredentials,
		Scopes:        []string{},
		PrincipalType: domain.PrincipalUser,
		PrincipalIss:  principalIss,
		PrincipalSub:  principalSub,
	}

	_, err := testDB.NewInsert().Model(cred).Exec(context.Background())
	require.NoError(t, err, "insert credential %q", jti)

	return jti
}

// mintSET signs a Security Event Token with the mock Okta key.
func mintSET(t *testing.T, f *dbFederation, claims map[string]any) string {
	t.Helper()

	typ := secEventJWTMediaType
	tok, _, err := f.idp.Mint(mockidp.MintRequest{
		Profile:   mockidp.ProfileOktaIDJAG,
		HeaderTyp: &typ,
		Claims:    claims,
	})
	require.NoError(t, err)

	return tok
}

// pushSET delivers a SET the way RFC 8935 says to: a raw compact JWS body
// with the secevent media type, not JSON.
func pushSET(t *testing.T, f *dbFederation, setJWT string) (int, string) {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		f.http.URL+"/ssf/events", strings.NewReader(setJWT))
	require.NoError(t, err)

	req.Header.Set("Content-Type", "application/"+secEventJWTMediaType)

	resp, err := f.http.Client().Do(req)
	require.NoError(t, err)

	defer resp.Body.Close() //nolint:errcheck

	body, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, string(body)
}

func sessionRevokedClaims(f *dbFederation, sub string) map[string]any {
	return map[string]any{
		"aud": federationIssuer,
		"jti": uid("set"),
		"iat": time.Now().Unix(),
		"events": map[string]any{
			caepSessionRevoked: map[string]any{
				"subject": map[string]any{"format": "iss_sub", "iss": f.idp.OktaIssuer(), "sub": sub},
			},
		},
	}
}

// sharedEntraRow creates a person row for the SHARED mock Entra issuer, pinned
// on the hd claim. A shared issuer is the only kind several accounts may each
// hold a row for: the writer refuses a second row for an ordinary issuer with
// issuer_already_trusted, whatever its constraints.
func sharedEntraRow(t *testing.T, f *dbFederation, tn tiTenant, hd string) map[string]any {
	t.Helper()

	status, body := f.call(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind":              "person",
		"display_name":      "Shared Entra " + hd,
		"issuer":            f.idp.EntraIssuer(sharedTenant),
		"algorithms":        []string{"RS256"},
		"claim_mapping":     map[string]string{"user_id": "oid"},
		"claim_constraints": map[string][]string{"hd": {hd}},
	}, tn.headers)
	require.Equal(t, http.StatusCreated, status, "create shared entra row for %s: %v", hd, body)

	return body
}

// The acceptance test: an IdP says the session is gone, and the chains acting
// for that person die.
func TestSSF_SessionRevokedRevokesChain(t *testing.T) {
	f := newDBFederation(t)
	tn := newTITenant(t)
	f.oktaRow(t, tn)

	alice := "alice-" + uid("sub")
	chain := seedChainFor(t, tn.account, tn.project, uniqueJTI(t, "ssf-alice"), f.idp.OktaIssuer(), alice)
	bob := seedChainFor(t, tn.account, tn.project, uniqueJTI(t, "ssf-bob"), f.idp.OktaIssuer(), "bob-"+uid("sub"))

	status, body := pushSET(t, f, mintSET(t, f, sessionRevokedClaims(f, alice)))
	require.Equal(t, http.StatusAccepted, status, "body: %s", body)

	assert.True(t, credentialIsRevoked(t, chain), "the chain acting for Alice must die")
	assert.False(t, credentialIsRevoked(t, bob), "another person's chain must survive")
}

// RISC account-disabled is treated the same: the person can no longer
// authenticate, so nothing may keep acting for them.
func TestSSF_AccountDisabledRevokesChain(t *testing.T) {
	f := newDBFederation(t)
	tn := newTITenant(t)
	f.oktaRow(t, tn)

	carol := "carol-" + uid("sub")
	chain := seedChainFor(t, tn.account, tn.project, uniqueJTI(t, "ssf-carol"), f.idp.OktaIssuer(), carol)

	claims := sessionRevokedClaims(f, carol)
	claims["events"] = map[string]any{
		riscAccountDisabled: map[string]any{
			"subject": map[string]any{"format": "iss_sub", "iss": f.idp.OktaIssuer(), "sub": carol},
		},
	}

	status, body := pushSET(t, f, mintSET(t, f, claims))
	require.Equal(t, http.StatusAccepted, status, "body: %s", body)
	assert.True(t, credentialIsRevoked(t, chain))
}

// One signal reaches every tenant that trusts the issuer. This is why the
// receiver iterates rows instead of calling ResolvePerson, which refuses an
// ambiguous issuer.
func TestSSF_OneSignalReachesEveryTenantTrustingTheIssuer(t *testing.T) {
	f := newDBFederation(t)
	first, second := newTITenant(t), newTITenant(t)

	// external_issuers is unique on (issuer, kind, constraints_key) with NO
	// account_id, and the writer refuses a second row for an ordinary issuer
	// outright. A SHARED issuer pinned on a claim is therefore the only shape
	// in which one signal has several rows to reach, which is exactly the
	// case this test exists for.
	sharedEntraRow(t, f, first, "first.example")
	sharedEntraRow(t, f, second, "second.example")

	iss := f.idp.EntraIssuer(sharedTenant)
	dave := "dave-" + uid("sub")
	inFirst := seedChainFor(t, first.account, first.project, uniqueJTI(t, "ssf-d1"), iss, dave)
	inSecond := seedChainFor(t, second.account, second.project, uniqueJTI(t, "ssf-d2"), iss, dave)

	typ := secEventJWTMediaType
	setJWT, _, err := f.idp.Mint(mockidp.MintRequest{
		Profile:   mockidp.ProfileEntraIDToken,
		Tenant:    sharedTenant,
		HeaderTyp: &typ,
		Claims: map[string]any{
			"aud": federationIssuer,
			"jti": uid("set"),
			"iat": time.Now().Unix(),
			"events": map[string]any{
				caepSessionRevoked: map[string]any{
					"subject": map[string]any{"format": "iss_sub", "iss": iss, "sub": dave},
				},
			},
		},
	})
	require.NoError(t, err)

	status, body := pushSET(t, f, setJWT)
	require.Equal(t, http.StatusAccepted, status, "body: %s", body)

	assert.True(t, credentialIsRevoked(t, inFirst), "the first tenant's chain must die")
	assert.True(t, credentialIsRevoked(t, inSecond),
		"the second tenant's chain must die too: refusing the signal as ambiguous would leave it running")
}

// An IdP may not revoke people in another IdP's namespace. The subject's own
// iss is chosen by whoever signed the SET, so it must match the signer.
func TestSSF_SubjectIssuerMustMatchTheSigner(t *testing.T) {
	f := newDBFederation(t)
	tn := newTITenant(t)
	f.oktaRow(t, tn)

	erin := "erin-" + uid("sub")
	chain := seedChainFor(t, tn.account, tn.project, uniqueJTI(t, "ssf-erin"), "https://other-idp.example.com", erin)

	claims := sessionRevokedClaims(f, erin)
	claims["events"] = map[string]any{
		caepSessionRevoked: map[string]any{
			// Signed by the mock Okta, but naming a different issuer's person.
			"subject": map[string]any{"format": "iss_sub", "iss": "https://other-idp.example.com", "sub": erin},
		},
	}

	status, body := pushSET(t, f, mintSET(t, f, claims))
	assert.Equal(t, http.StatusBadRequest, status,
		"a SET must not name a subject in another issuer's namespace; body: %s", body)
	assert.False(t, credentialIsRevoked(t, chain), "the other issuer's chain must survive")
}

// An ID token is not a SET. Without the RFC 8417 typ header, an ID token
// signed by the same key would parse as a SET carrying no events.
func TestSSF_RejectsATokenThatIsNotASET(t *testing.T) {
	f := newDBFederation(t)
	tn := newTITenant(t)
	f.oktaRow(t, tn)

	frank := "frank-" + uid("sub")
	chain := seedChainFor(t, tn.account, tn.project, uniqueJTI(t, "ssf-frank"), f.idp.OktaIssuer(), frank)

	// Same claims, default JWT typ header.
	notASET := f.mint(t, mockidp.ProfileOktaIDJAG, sessionRevokedClaims(f, frank))

	status, body := pushSET(t, f, notASET)
	assert.Equal(t, http.StatusUnauthorized, status,
		"a token without typ=secevent+jwt is not a SET; body: %s", body)
	assert.False(t, credentialIsRevoked(t, chain))
}
