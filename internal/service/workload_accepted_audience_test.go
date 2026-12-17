package service

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

const (
	acceptedAudIssuer = "https://platform.accepted.example/oidc"
	acceptedAudSelf   = "https://auth.zeroid.example"
	// acceptedAudValue is what a platform that cannot mint for a chosen
	// audience puts in aud: its own tenant's id.
	acceptedAudValue = "1234567890123456"
)

// acceptedAudFixture is one enabled workload row on a fake JWKS, and the
// service that verifies assertions under it.
type acceptedAudFixture struct {
	jwks *fakeJWKSServer
	reg  *ExternalIssuerRegistry
	svc  *OAuthService
}

func newAcceptedAudFixture(t *testing.T) *acceptedAudFixture {
	t.Helper()
	srv := newFakeJWKSServer(t, "k1")
	t.Cleanup(srv.Close)
	reg := NewDBExternalIssuerRegistry(&fakeIssuerRows{}, true, nil, jwks.WithHTTPClient(insecureHTTPClient(2*time.Second)))
	t.Cleanup(reg.Close)
	return &acceptedAudFixture{jwks: srv, reg: reg, svc: &OAuthService{issuer: acceptedAudSelf}}
}

func (f *acceptedAudFixture) row(accepted string, audiences ...string) *domain.ExternalIssuer {
	r := issuerRow("w1", "acct-a", acceptedAudIssuer, domain.IssuerKindWorkload, f.jwks.URL())
	r.Audiences = append([]string{acceptedAudSelf}, audiences...)
	r.AcceptedAudience = accepted
	return r
}

func (f *acceptedAudFixture) token(t *testing.T, aud any) string {
	t.Helper()
	now := time.Now()
	return signWithTyp(t, f.jwks.curPriv, "k1", "JWT", map[string]any{
		"iss": acceptedAudIssuer, "sub": "app-1", "aud": aud, "jti": "jti-1",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
}

func (f *acceptedAudFixture) verify(t *testing.T, row *domain.ExternalIssuer, tok string) (*WorkloadAssertion, error) {
	t.Helper()
	entry, err := f.reg.EntryForRow(row)
	require.NoError(t, err)
	return f.svc.VerifyWorkloadAssertion(context.Background(), tok, entry, "client_assertion", nil)
}

// A row's accepted_audience is accepted as aud under that row, beside this
// server's own audiences, and aud must still be single-valued.
func TestVerifyWorkloadAssertion_AcceptedAudience(t *testing.T) {
	f := newAcceptedAudFixture(t)
	withIt := f.row(acceptedAudValue)

	t.Run("the row's accepted audience", func(t *testing.T) {
		wa, err := f.verify(t, withIt, f.token(t, acceptedAudValue))
		require.NoError(t, err)
		require.Equal(t, "app-1", wa.Subject)
		require.True(t, wa.PlatformAudience)
	})
	t.Run("this server's issuer still", func(t *testing.T) {
		wa, err := f.verify(t, withIt, f.token(t, acceptedAudSelf))
		require.NoError(t, err)
		require.False(t, wa.PlatformAudience)
	})
	t.Run("this server's token endpoint still", func(t *testing.T) {
		_, err := f.verify(t, withIt, f.token(t, acceptedAudSelf+"/oauth2/token"))
		require.NoError(t, err)
	})
	t.Run("the accepted audience beside another is not single-valued", func(t *testing.T) {
		_, err := f.verify(t, withIt, f.token(t, []string{acceptedAudValue, acceptedAudSelf}))
		requireOAuthDescription(t, err, http.StatusUnauthorized, "client_assertion aud must name exactly one audience")
	})
	t.Run("any other value", func(t *testing.T) {
		_, err := f.verify(t, withIt, f.token(t, "6543210987654321"))
		requireOAuthDescription(t, err, http.StatusUnauthorized, "invalid client credentials")
	})
}

// No row without the field accepts the value, even one that lists it in
// audiences: audiences only narrows which of this server's names a row takes,
// and the single-audience check still refuses anything else.
func TestVerifyWorkloadAssertion_AcceptedAudienceIsPerRow(t *testing.T) {
	f := newAcceptedAudFixture(t)
	tok := f.token(t, acceptedAudValue)

	t.Run("a row without it", func(t *testing.T) {
		_, err := f.verify(t, f.row(""), tok)
		requireOAuthDescription(t, err, http.StatusUnauthorized, "invalid client credentials")
	})
	t.Run("a row that lists it in audiences instead", func(t *testing.T) {
		_, err := f.verify(t, f.row("", acceptedAudValue), tok)
		requireOAuthDescription(t, err, http.StatusUnauthorized, "client_assertion aud must be this server's issuer or token endpoint")
	})
	t.Run("a row that accepts a different value", func(t *testing.T) {
		_, err := f.verify(t, f.row("6543210987654321"), tok)
		requireOAuthDescription(t, err, http.StatusUnauthorized, "invalid client credentials")
	})
}

// The proof of control must be a token minted for the challenge alone: a
// challenge equal to the row's accepted audience would let an ordinary
// assertion stand in for it.
func TestVerifyWorkloadToken_ChallengeIsNotTheAcceptedAudience(t *testing.T) {
	f := newWorkloadVerifyFixture(t, nil)
	f.row.AcceptedAudience = acceptedAudValue
	_, err := f.verifyWorkload(f.row, f.workloadToken(t, map[string]any{"aud": acceptedAudValue}), acceptedAudValue)
	requireIssuerCode(t, err, http.StatusUnprocessableEntity, "audience_not_a_challenge")
}

// Setting an accepted_audience widens what the row trusts, so the whole row
// is re-validated and re-checked for uniqueness. Clearing one only narrows
// it, like a disable, so it is never refused; with an enable it is re-checked.
func TestIssuerPatch_AcceptedAudienceIsNotHarmless(t *testing.T) {
	name, empty, aud, on := "renamed", "", acceptedAudValue, true
	require.False(t, IssuerPatch{AcceptedAudience: &aud}.onlyNameFirstContactOrDisable())
	require.False(t, IssuerPatch{DisplayName: &name, AcceptedAudience: &aud}.onlyNameFirstContactOrDisable())
	require.True(t, IssuerPatch{AcceptedAudience: &empty}.onlyNameFirstContactOrDisable())
	require.False(t, IssuerPatch{AcceptedAudience: &empty, Enabled: &on}.onlyNameFirstContactOrDisable())
}

func TestStampAcceptedAudience(t *testing.T) {
	setAt := time.Unix(1, 0).UTC()
	t.Run("a new row without one is not stamped", func(t *testing.T) {
		r := &domain.ExternalIssuer{}
		stampAcceptedAudience(r, nil, "user-a")
		require.Empty(t, r.AcceptedAudienceUpdatedBy)
		require.Nil(t, r.AcceptedAudienceUpdatedAt)
	})
	t.Run("a new row with one is", func(t *testing.T) {
		r := &domain.ExternalIssuer{AcceptedAudience: acceptedAudValue}
		stampAcceptedAudience(r, nil, "user-a")
		require.Equal(t, "user-a", r.AcceptedAudienceUpdatedBy)
		require.NotNil(t, r.AcceptedAudienceUpdatedAt)
	})
	t.Run("a write that leaves it keeps the stamp", func(t *testing.T) {
		before := domain.ExternalIssuer{AcceptedAudience: acceptedAudValue, AcceptedAudienceUpdatedBy: "user-a", AcceptedAudienceUpdatedAt: &setAt}
		r := before
		r.DisplayName = "renamed"
		stampAcceptedAudience(&r, &before, "user-b")
		require.Equal(t, "user-a", r.AcceptedAudienceUpdatedBy)
		require.Equal(t, &setAt, r.AcceptedAudienceUpdatedAt)
	})
	t.Run("a change, clearing included, is stamped", func(t *testing.T) {
		before := domain.ExternalIssuer{AcceptedAudience: acceptedAudValue, AcceptedAudienceUpdatedBy: "user-a", AcceptedAudienceUpdatedAt: &setAt}
		r := before
		r.AcceptedAudience = ""
		stampAcceptedAudience(&r, &before, "user-b")
		require.Equal(t, "user-b", r.AcceptedAudienceUpdatedBy)
		require.True(t, r.AcceptedAudienceUpdatedAt.After(setAt))
	})
}

func requireOAuthDescription(t *testing.T, err error, status int, description string) {
	t.Helper()
	var oe *OAuthError
	require.ErrorAs(t, err, &oe)
	require.Equal(t, status, oe.HTTPStatus)
	require.Equal(t, description, oe.Description)
}

// A row stored before accepted_audience refused this server's own audience
// still treats such a token as a sign-in token, never a platform token.
func TestVerifyWorkloadAssertion_ServerAudienceIsNeverPlatform(t *testing.T) {
	f := newAcceptedAudFixture(t)
	wa, err := f.verify(t, f.row(acceptedAudSelf), f.token(t, acceptedAudSelf))
	require.NoError(t, err)
	require.False(t, wa.PlatformAudience)
}
