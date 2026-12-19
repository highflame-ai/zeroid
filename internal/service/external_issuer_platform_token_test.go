package service

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// platformProofFixture is a disabled workload row with an accepted_audience,
// and an issuer service whose platform token proofs share one single-use
// store with the sign-in path (oauth).
type platformProofFixture struct {
	*verifyFixture
	oauth  *OAuthService
	replay *fakeReplay
}

func newPlatformProofFixture(t *testing.T, shared []domain.SharedIssuer) *platformProofFixture {
	t.Helper()
	f := newWorkloadVerifyFixture(t, shared)
	f.row.AcceptedAudience = acceptedAudValue
	// A platform such as this mints hour-long tokens; the row must allow
	// that lifetime for a sign-in to work at all.
	f.row.MaxTokenAgeSeconds = 3600
	replay := newFakeReplay()
	oauth := &OAuthService{issuer: workloadVerifySelf, clientAssertionReplay: replay}
	f.svc.cfg.WorkloadAssertions = oauth
	return &platformProofFixture{verifyFixture: f, oauth: oauth, replay: replay}
}

// token is a platform token for the row's accepted audience, minted age ago
// with a lifetime of an hour, plus extra claims (nil deletes one).
func (f *platformProofFixture) token(t *testing.T, age time.Duration, extra map[string]any) string {
	t.Helper()
	iat := time.Now().Add(-age)
	c := map[string]any{"aud": acceptedAudValue, "jti": "jti-proof", "iat": iat.Unix(), "nbf": iat.Unix(), "exp": iat.Add(time.Hour).Unix()}
	for k, v := range extra {
		c[k] = v
	}
	return f.workloadToken(t, c)
}

func (f *platformProofFixture) prove(tok string) (*WorkloadTokenVerification, error) {
	return f.svc.verifyWorkloadTokenForRow(context.Background(), f.row, VerifyWorkloadTokenInput{Token: tok, Mode: WorkloadProofPlatformToken})
}

// signIn runs the sign-in path's own checks and spend on tok, as the
// federated client_credentials grant does before it mints.
func (f *platformProofFixture) signIn(t *testing.T, tok string) error {
	t.Helper()
	row := *f.row
	row.Enabled = true
	entry, err := f.svc.cfg.Registry.EntryForRow(&row)
	require.NoError(t, err)
	wa, err := f.oauth.VerifyWorkloadAssertion(context.Background(), tok, entry, "client_assertion", nil)
	require.NoError(t, err)
	return f.oauth.SpendSingleUse(context.Background(), wa.ReplayKey, wa.ExpiresAt)
}

func TestVerifyPlatformToken_AcceptedOnADisabledRowAndSpent(t *testing.T) {
	f := newPlatformProofFixture(t, nil)
	got, err := f.prove(f.token(t, time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, &WorkloadTokenVerification{IssuerID: verifyRowID, Issuer: workloadVerifyIssuer, Subject: workloadVerifySubject}, got)
	require.Len(t, f.replay.seen, 1)
}

func TestVerifyPlatformToken_SingleUseSharedWithSignIn(t *testing.T) {
	t.Run("a proof token twice", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		tok := f.token(t, 0, nil)
		_, err := f.prove(tok)
		require.NoError(t, err)
		_, err = f.prove(tok)
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_already_used")
	})
	t.Run("a proof token then a sign-in", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		tok := f.token(t, 0, nil)
		_, err := f.prove(tok)
		require.NoError(t, err)
		require.ErrorIs(t, f.signIn(t, tok), dpop.ErrReplay)
	})
	t.Run("a sign-in token then a proof", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		tok := f.token(t, 0, nil)
		require.NoError(t, f.signIn(t, tok))
		_, err := f.prove(tok)
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_already_used")
	})
	t.Run("a token with no jti is keyed on its claims", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		tok := f.token(t, 0, map[string]any{"jti": nil})
		_, err := f.prove(tok)
		require.NoError(t, err)
		_, err = f.prove(tok)
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_already_used")
	})
}

func TestVerifyPlatformToken_Refusals(t *testing.T) {
	t.Run("older than five minutes, though the row allows an hour", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		_, err := f.prove(f.token(t, 6*time.Minute, nil))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_too_old")
		require.Empty(t, f.replay.seen)
	})
	t.Run("a row without an accepted audience", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		f.row.AcceptedAudience = ""
		_, err := f.prove(f.token(t, 0, nil))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "no_accepted_audience")
	})
	t.Run("a token minted for this server is a sign-in, not this proof", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		_, err := f.prove(f.token(t, 0, map[string]any{"aud": workloadVerifySelf}))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "audience_mismatch")
		require.Empty(t, f.replay.seen, "a refused proof must not spend the token")
	})
	t.Run("another audience", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		_, err := f.prove(f.token(t, 0, map[string]any{"aud": "6543210987654321"}))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "audience_mismatch")
	})
	t.Run("a multi-valued aud", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		_, err := f.prove(f.token(t, 0, map[string]any{"aud": []string{acceptedAudValue, workloadVerifySelf}}))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_invalid")
	})
	t.Run("a lifetime past the row's cap", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		f.row.MaxTokenAgeSeconds = 600
		_, err := f.prove(f.token(t, 0, nil))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "token_invalid")
	})
	t.Run("a person row", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		f.row.Kind = domain.IssuerKindPerson
		_, err := f.prove(f.token(t, 0, nil))
		requireIssuerCode(t, err, http.StatusUnprocessableEntity, "wrong_kind")
	})
	t.Run("no sign-in path configured", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		f.svc.cfg.WorkloadAssertions = nil
		_, err := f.prove(f.token(t, 0, nil))
		requireIssuerCode(t, err, http.StatusServiceUnavailable, "verification_not_configured")
	})
	t.Run("a store failure is not a proof", func(t *testing.T) {
		f := newPlatformProofFixture(t, nil)
		f.oauth.clientAssertionReplay = failingReplay{}
		_, err := f.prove(f.token(t, 0, nil))
		requireIssuerCode(t, err, http.StatusServiceUnavailable, "verification_unavailable")
	})
}

// A row stored with this server's Agent Provider issuer as its accepted
// audience still never takes a token minted for that issuer as a proof.
func TestVerifyPlatformToken_ServerAliasIsNeverAProof(t *testing.T) {
	const ap = "https://ap.zeroid.example"
	f := newPlatformProofFixture(t, nil)
	f.svc.cfg.ServerAliases = []string{ap}
	f.row.AcceptedAudience = ap
	_, err := f.prove(f.token(t, 0, map[string]any{"aud": ap}))
	requireIssuerCode(t, err, http.StatusUnprocessableEntity, "audience_mismatch")
	require.Empty(t, f.replay.seen)
}

func TestVerifyPlatformToken_SharedPinNotSingle(t *testing.T) {
	shared := []domain.SharedIssuer{{Issuer: workloadVerifyIssuer, PinClaim: "sub"}}
	f := newPlatformProofFixture(t, shared)
	f.row.ClaimConstraints = map[string][]string{"sub": {workloadVerifySubject, "other"}}
	_, err := f.prove(f.token(t, 0, nil))
	requireIssuerCode(t, err, http.StatusUnprocessableEntity, "pin_not_single")
}

func TestValidateVerifyWorkloadTokenInput_Modes(t *testing.T) {
	cases := []struct {
		name string
		in   VerifyWorkloadTokenInput
		ok   bool
	}{
		{"challenge by default", VerifyWorkloadTokenInput{Token: "t", Audience: "a"}, true},
		{"challenge named", VerifyWorkloadTokenInput{Token: "t", Audience: "a", Mode: WorkloadProofChallenge}, true},
		{"challenge without audience", VerifyWorkloadTokenInput{Token: "t", Mode: WorkloadProofChallenge}, false},
		{"platform token", VerifyWorkloadTokenInput{Token: "t", Mode: WorkloadProofPlatformToken}, true},
		{"platform token with an audience", VerifyWorkloadTokenInput{Token: "t", Audience: "a", Mode: WorkloadProofPlatformToken}, false},
		{"unknown mode", VerifyWorkloadTokenInput{Token: "t", Audience: "a", Mode: "other"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateVerifyWorkloadTokenInput(c.in)
			if c.ok {
				require.NoError(t, err)
				return
			}
			requireIssuerCode(t, err, http.StatusBadRequest, "invalid_request")
		})
	}
}

type failingReplay struct{}

func (failingReplay) Insert(context.Context, string, time.Time) error {
	return errors.New("store down")
}
