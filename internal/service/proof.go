package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/signing"
)

// ErrNonceReplayed is returned when a WPT nonce has already been used.
var ErrNonceReplayed = errors.New("proof token nonce already used")

// proofStore persists proof tokens so a nonce can only be used once. It is an
// interface so the token GenerateProofToken returns can be asserted without a
// database; the postgres repository is the only production implementation.
type proofStore interface {
	Create(ctx context.Context, pt *domain.ProofToken) error
	MarkUsed(ctx context.Context, jti string) (int64, error)
}

// ProofService handles WIMSE Proof Token (WPT) generation and verification.
type ProofService struct {
	jwksSvc   *signing.JWKSService
	proofRepo proofStore
	issuer    string
	// audiences, when set, refuses a proof token for an exchange-only
	// resource: a proof token is signed with the same key as an access token
	// and carries project_id, so it must not mint such an audience either.
	audiences *CredentialService
}

// GuardAudiences makes GenerateProofToken refuse an audience that cred lists
// as an exchange-only resource (service_tokens.exchange_only_resources).
func (s *ProofService) GuardAudiences(cred *CredentialService) {
	s.audiences = cred
}

// NewProofService creates a new ProofService.
func NewProofService(jwksSvc *signing.JWKSService, proofRepo proofStore, issuer string) *ProofService {
	return &ProofService{jwksSvc: jwksSvc, proofRepo: proofRepo, issuer: issuer}
}

// GenerateProofToken generates a per-request WIMSE Proof Token for a given identity and target audience.
// WPTs are short-lived (5 minutes) and bound to a specific audience URI.
// The nonce must be unique; duplicate nonces are rejected. The uniqueness guarantee is enforced
// atomically by the database UNIQUE constraint on the nonce column — no pre-check is needed.
func (s *ProofService) GenerateProofToken(ctx context.Context, identity *domain.Identity, audience, nonce string) (string, error) {
	if identity == nil {
		return "", fmt.Errorf("identity is required")
	}
	if !identity.Status.IsUsable() {
		return "", fmt.Errorf("%w (status: %s)", domain.ErrIdentityNotUsable, identity.Status)
	}
	if identity.IsExpired() {
		return "", fmt.Errorf("%w: identity %s expired at %s", domain.ErrIdentityExpired, identity.ID, identity.ExpiresAt.Format(time.RFC3339))
	}

	if s.audiences != nil {
		if err := s.audiences.checkExchangeOnly("", []string{audience}); err != nil {
			return "", err
		}
	}

	now := time.Now()
	expiresAt := now.Add(5 * time.Minute)
	jti := uuid.New().String()

	token := jwt.New()
	_ = token.Set(jwt.IssuerKey, s.issuer)
	_ = token.Set(jwt.SubjectKey, identity.WIMSEURI)
	_ = token.Set(jwt.AudienceKey, []string{audience})
	_ = token.Set(jwt.IssuedAtKey, now)
	_ = token.Set(jwt.ExpirationKey, expiresAt)
	_ = token.Set(jwt.JwtIDKey, jti)
	_ = token.Set("nonce", nonce)
	_ = token.Set("account_id", identity.AccountID)
	_ = token.Set("project_id", identity.ProjectID)

	// kid lets verifiers pick the right key from the JWKS. typ is wpt+jwt: a
	// proof token is not an access token, and typing it separately is what lets
	// a verifier tell the two apart (see the WIMSE service-to-service draft).
	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, s.jwksSvc.KeyID())
	_ = hdrs.Set(jws.TypeKey, "wpt+jwt")
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), s.jwksSvc.PrivateKey(), jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("failed to sign proof token: %w", err)
	}

	// Persist proof token record for nonce dedup and audit.
	pt := &domain.ProofToken{
		ID:         uuid.New().String(),
		IdentityID: identity.ID,
		AccountID:  identity.AccountID,
		ProjectID:  identity.ProjectID,
		JTI:        jti,
		Nonce:      nonce,
		Audience:   audience,
		IssuedAt:   now,
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
	}
	if err := s.proofRepo.Create(ctx, pt); err != nil {
		// The DB UNIQUE constraint on nonce catches replay atomically.
		if isDuplicateKeyError(err) {
			return "", ErrNonceReplayed
		}
		return "", fmt.Errorf("failed to persist proof token: %w", err)
	}

	return string(signed), nil
}

// VerifyProofToken parses and validates a WIMSE Proof Token, then marks it as used to prevent replay.
func (s *ProofService) VerifyProofToken(ctx context.Context, tokenStr, expectedAudience string) (jwt.Token, error) {
	// Reject alg=none / HS* before any further work — JWT-SVID §3.
	if err := jwtalg.Validate(tokenStr); err != nil {
		return nil, fmt.Errorf("proof token validation failed: %w", err)
	}
	parsed, err := jwt.Parse([]byte(tokenStr),
		jwt.WithKey(jwa.ES256(), s.jwksSvc.PublicKey()),
		jwt.WithValidate(true),
		jwt.WithAudience(expectedAudience),
	)
	if err != nil {
		return nil, fmt.Errorf("proof token validation failed: %w", err)
	}

	// A WPT without a jti cannot participate in single-use enforcement —
	// reject it as malformed rather than letting the empty string fall
	// through to MarkUsed, where the inevitable zero-row claim would
	// surface as a misleading ErrNonceReplayed.
	jti, _ := parsed.JwtID()
	if jti == "" {
		return nil, fmt.Errorf("proof token validation failed: missing jti claim")
	}

	// Single-use enforcement: claim the token via the conditional UPDATE in
	// MarkUsed. Zero rows claimed means another verification got there first
	// (or the JTI was never issued) — both are replays from this caller's
	// perspective. A read-then-check here would race: two concurrent
	// verifications of the same WPT could both observe is_used = FALSE and
	// both succeed.
	affected, err := s.proofRepo.MarkUsed(ctx, jti)
	if err != nil {
		return nil, fmt.Errorf("failed to mark proof token as used: %w", err)
	}
	if affected == 0 {
		return nil, ErrNonceReplayed
	}

	return parsed, nil
}
