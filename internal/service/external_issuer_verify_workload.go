package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// Workload issuer proof of control (for workload
// issuers): the deployer hands the account a one-time challenge, the account
// obtains a token from its issuer with the challenge as the audience
// (`aws sts get-web-identity-token --audience`, `kubectl create token
// --audience`, a JWT-SVID for that audience) and the deployer asks ZeroID to
// verify it under the row. A row is written disabled until then. This route
// is the ZeroID half; the deployer records the result and enables the row.
// The contract is docs/external-issuers.md.

// maxVerifyWorkloadTokenBytes caps the token; an STS, Kubernetes or SPIFFE
// JWT is a few kilobytes. maxVerifyAudienceBytes caps the challenge.
const (
	maxVerifyWorkloadTokenBytes = 16 << 10
	maxVerifyAudienceBytes      = 512
)

var errIssuerNotWorkloadRow = issuerErr(http.StatusUnprocessableEntity, "wrong_kind",
	"this route is for workload issuers; the issuer is a person issuer")

// Proof modes of VerifyWorkloadToken. In challenge mode (the default) the
// token is minted for a one-time audience the deployer chose. In platform
// token mode, for a row with an accepted_audience, it is a fresh token minted
// for that audience, spent at once in the sign-in single-use store.
const (
	WorkloadProofChallenge     = "challenge"
	WorkloadProofPlatformToken = "platform_token"
)

// platformTokenMaxAge caps a platform token proof's age (now minus iat),
// whatever the row's max_token_age allows a sign-in.
const platformTokenMaxAge = 5 * time.Minute

// VerifyWorkloadTokenInput is a VerifyWorkloadToken request. Mode is
// WorkloadProofChallenge ("" too) or WorkloadProofPlatformToken. In challenge
// mode Audience is the challenge the deployer issued, and the token must be
// minted for it alone; in platform token mode Audience is empty.
type VerifyWorkloadTokenInput struct {
	Token    string
	Audience string
	Mode     string
}

// WorkloadTokenVerification is a verified challenge token's issuer and
// subject.
type WorkloadTokenVerification struct {
	IssuerID string `json:"issuer_id"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
}

// VerifyWorkloadToken verifies a token under one of accountID's workload
// issuer rows the way a federated client assertion (P2) is verified, with the
// same routine (validateExternalAssertion): signature against the row's JWKS,
// iss, the row's claim constraints or shared-issuer pin, sub, exp, iat, the
// row's token-age cap on age and on lifetime. Its aud must be exactly
// in.Audience, a value no P2 assertion carries, so a captured assertion is
// not a proof. Unlike P2 it accepts a disabled row, since a row waits
// disabled for this proof. It needs no binding, mints nothing and records no
// jti. Every refusal is a 422 with a code; the token never appears in a
// refusal or a log line. Platform token mode is verifyPlatformToken.
func (s *ExternalIssuerService) VerifyWorkloadToken(ctx context.Context, accountID, id string, in VerifyWorkloadTokenInput) (*WorkloadTokenVerification, error) {
	if err := validateVerifyWorkloadTokenInput(in); err != nil {
		return nil, err
	}
	row, err := s.Get(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	out, err := s.verifyWorkloadTokenForRow(ctx, row, in)
	code := "ok"
	if err != nil {
		var apiErr *IssuerAPIError
		code = "error"
		if errors.As(err, &apiErr) {
			code = apiErr.Code
		}
	}
	log.Info().Str("account_id", accountID).Str("issuer_id", row.ID).Str("result", code).Msg("issuer workload token verification")
	return out, err
}

func validateVerifyWorkloadTokenInput(in VerifyWorkloadTokenInput) error {
	if in.Token == "" || len(in.Token) > maxVerifyWorkloadTokenBytes {
		return issuerErr(http.StatusBadRequest, "invalid_request", fmt.Sprintf("token is required (at most %d bytes)", maxVerifyWorkloadTokenBytes))
	}
	switch in.Mode {
	case "", WorkloadProofChallenge:
		if in.Audience == "" || len(in.Audience) > maxVerifyAudienceBytes {
			return issuerErr(http.StatusBadRequest, "invalid_request", fmt.Sprintf("audience is required (at most %d bytes)", maxVerifyAudienceBytes))
		}
	case WorkloadProofPlatformToken:
		if in.Audience != "" {
			return issuerErr(http.StatusBadRequest, "invalid_request",
				"audience is not sent in platform_token mode: the token is minted for the row's accepted_audience")
		}
	default:
		return issuerErr(http.StatusBadRequest, "invalid_request", "mode must be challenge or platform_token")
	}
	return nil
}

func (s *ExternalIssuerService) verifyWorkloadTokenForRow(ctx context.Context, row *domain.ExternalIssuer, in VerifyWorkloadTokenInput) (*WorkloadTokenVerification, error) {
	if row.Kind != domain.IssuerKindWorkload {
		return nil, errIssuerNotWorkloadRow
	}
	if in.Mode == WorkloadProofPlatformToken {
		return s.verifyPlatformToken(ctx, row, in.Token)
	}
	// A challenge equal to an audience the row or this server accepts would
	// let an ordinary P2 assertion, captured in transit, stand in for proof.
	if slices.Contains(row.Audiences, in.Audience) || (row.AcceptedAudience != "" && in.Audience == row.AcceptedAudience) ||
		(s.cfg.SelfIssuer != "" && domain.CanonicalIssuer(in.Audience) == domain.CanonicalIssuer(s.cfg.SelfIssuer)) {
		return nil, issuerErr(http.StatusUnprocessableEntity, "audience_not_a_challenge",
			"audience must be a one-time challenge, not an audience the issuer or this server accepts")
	}
	if err := s.refuseMultiPin(row); err != nil {
		return nil, err
	}
	entry, err := s.cfg.Registry.EntryForRow(row)
	if err != nil {
		return nil, err
	}
	tok, err := validateExternalAssertion(ctx, in.Token, entry, "token", requirePlainSub, in.Audience)
	if err != nil {
		return nil, workloadTokenRefusal(err)
	}
	// validateExternalAssertion accepts the row's audiences too; the proof is
	// a token minted for the challenge and nothing else.
	if aud, _ := tok.Audience(); len(aud) != 1 || aud[0] != in.Audience {
		return nil, issuerErr(http.StatusUnprocessableEntity, "audience_mismatch",
			"the token's aud must be exactly the challenge")
	}
	exp, _ := tok.Expiration()
	iat, _ := tok.IssuedAt()
	if maxLifetime := time.Duration(row.MaxTokenAgeSeconds) * time.Second; exp.Sub(iat) > maxLifetime {
		return nil, issuerErr(http.StatusUnprocessableEntity, "token_invalid",
			fmt.Sprintf("the token's lifetime exceeds the issuer's max_token_age (%s)", maxLifetime))
	}
	sub, _ := tok.Subject()
	return &WorkloadTokenVerification{IssuerID: row.ID, Issuer: row.Issuer, Subject: sub}, nil
}

// refuseMultiPin refuses a proof for a shared issuer's row that pins more
// than one value. Such a row may pin several (up to the constraint cap), and
// a token carries one: a proof with one value must not stand for a row that
// also pins another customer's.
func (s *ExternalIssuerService) refuseMultiPin(row *domain.ExternalIssuer) error {
	if pin := s.sharedPin(row.Issuer, row.Kind); pin != "" && len(row.ClaimConstraints[pin]) != 1 {
		return issuerErr(http.StatusUnprocessableEntity, "pin_not_single",
			fmt.Sprintf("a shared issuer's workload row is proven only when it pins exactly one %s value", pin))
	}
	return nil
}

// verifyPlatformToken is platform token mode, for a row with an
// accepted_audience: a platform that only mints for its own audience cannot
// answer a challenge. The token is verified as a sign-in under the row would
// be (VerifyWorkloadAssertion), must carry the row's accepted_audience, must
// be at most platformTokenMaxAge old, and is then spent in the sign-in
// single-use store. So a proof token never signs in, and a token that signed
// in is never a proof. It proves the caller holds a fresh token from the
// issuer, not which tenant the caller is (docs/external-issuers.md).
func (s *ExternalIssuerService) verifyPlatformToken(ctx context.Context, row *domain.ExternalIssuer, token string) (*WorkloadTokenVerification, error) {
	if row.AcceptedAudience == "" {
		return nil, issuerErr(http.StatusUnprocessableEntity, "no_accepted_audience",
			"platform_token mode is for a workload row with an accepted_audience; prove this row with a challenge")
	}
	if err := s.refuseMultiPin(row); err != nil {
		return nil, err
	}
	if s.cfg.WorkloadAssertions == nil {
		return nil, issuerErr(http.StatusServiceUnavailable, "verification_not_configured",
			"platform token verification is not configured on this server")
	}
	entry, err := s.cfg.Registry.EntryForRow(row)
	if err != nil {
		return nil, err
	}
	// EntryForRow builds a fresh entry, so this tightens the age check for
	// this call only. The row's own cap still bounds the lifetime (exp - iat).
	entry.Config.MaxTokenAge = min(entry.Config.MaxTokenAge, platformTokenMaxAge)
	wa, err := s.cfg.WorkloadAssertions.VerifyWorkloadAssertion(ctx, token, entry, "token", nil)
	if err != nil {
		return nil, platformTokenRefusal(err)
	}
	// A token minted for this server is a sign-in credential, not this proof.
	if !wa.PlatformAudience {
		return nil, issuerErr(http.StatusUnprocessableEntity, "audience_mismatch",
			"the token's aud must be exactly the row's accepted_audience")
	}
	// Spent last, so a refused proof never burns a token that could still
	// sign in.
	if err := s.cfg.WorkloadAssertions.SpendSingleUse(ctx, wa.ReplayKey, wa.ExpiresAt); err != nil {
		if errors.Is(err, dpop.ErrReplay) {
			return nil, issuerErr(http.StatusUnprocessableEntity, "token_already_used",
				"the token was already used, for a proof or a sign-in; mint a new one")
		}
		log.Error().Err(err).Str("issuer_id", row.ID).Msg("issuer platform token proof could not be spent")
		return nil, issuerErr(http.StatusServiceUnavailable, "verification_unavailable",
			"the token could not be recorded as used; try again with a new token")
	}
	return &WorkloadTokenVerification{IssuerID: row.ID, Issuer: row.Issuer, Subject: wa.Subject}, nil
}

// platformTokenRefusal maps a VerifyWorkloadAssertion refusal to this route's
// codes. Its 4xx answers are the generic sign-in refusal, so the reason is
// read from the wrapped cause.
func platformTokenRefusal(err error) error {
	switch {
	case errors.Is(err, errAssertionTooOld):
		return issuerErr(http.StatusUnprocessableEntity, "token_too_old",
			fmt.Sprintf("the token is more than %s old; mint a new one and send it at once", platformTokenMaxAge))
	case errors.Is(err, errAssertionAudience):
		return issuerErr(http.StatusUnprocessableEntity, "audience_mismatch",
			"the token's aud must be exactly the row's accepted_audience")
	}
	return workloadTokenRefusal(err)
}

// workloadTokenRefusal is idTokenRefusal for a workload token: the same
// stable codes, with this route's wording.
func workloadTokenRefusal(err error) error {
	switch {
	case errors.Is(err, errAssertionAudience):
		return issuerErr(http.StatusUnprocessableEntity, "audience_mismatch",
			"the token's aud must be exactly the challenge")
	case errors.Is(err, errAssertionConstraints):
		return issuerErr(http.StatusUnprocessableEntity, "constraint_mismatch",
			"the token does not satisfy the issuer's claim constraints")
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) && oauthErr.HTTPStatus >= http.StatusInternalServerError {
		log.Warn().Str("reason", oauthErr.Description).Msg("issuer workload token verification could not load keys")
		return issuerErr(http.StatusUnprocessableEntity, "jwks_unreachable", "the issuer's JWKS could not be fetched")
	}
	return issuerErr(http.StatusUnprocessableEntity, "token_invalid",
		"the token is not a valid token from this issuer (malformed, signature, iss, sub, expiry or age)")
}
