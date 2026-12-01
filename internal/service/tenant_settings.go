package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// ErrInvalidTokenProfile is returned when a caller names a token profile ZeroID
// does not support. Only rfc8693 is issuable: the legacy profile is retired.
var ErrInvalidTokenProfile = errors.New("token_profile must be rfc8693 (the legacy profile is retired)")

// TenantSettingsService resolves and updates per-tenant settings.
type TenantSettingsService struct {
	repo *postgres.TenantSettingsRepository
	// credentials revokes the long-lived user-subject roots a switch to the
	// rfc8693 profile must not leave behind. Wired once at construction.
	credentials *CredentialService
}

// SetCredentialService wires the credential service the profile switch uses.
func (s *TenantSettingsService) SetCredentialService(cs *CredentialService) {
	s.credentials = cs
}

// UserAccessTokenMaxTTLSeconds is the longest lifetime a user-subject access
// token keeps across a write of the rfc8693 profile: the short default every
// such token now gets (D14). Longer ones are revoked at that point.
const UserAccessTokenMaxTTLSeconds = defaultUserAccessTokenTTL

// NewTenantSettingsService creates a new TenantSettingsService.
func NewTenantSettingsService(repo *postgres.TenantSettingsRepository) *TenantSettingsService {
	return &TenantSettingsService{repo: repo}
}

// TokenProfile returns the token profile the tenant's tokens are issued in.
// A tenant with no settings row is on domain.DefaultTokenProfile.
//
// With the legacy profile retired there is only one shape, so issuance no
// longer reads this: it is kept for the GET /tenant-settings surface and for
// a future setting that does change the output.
//
// An error is returned rather than falling back to the default, so a database
// fault is reported rather than hidden.
func (s *TenantSettingsService) TokenProfile(ctx context.Context, accountID, projectID string) (domain.TokenProfile, error) {
	if s == nil || s.repo == nil {
		return domain.DefaultTokenProfile, nil
	}
	settings, err := s.repo.Get(ctx, accountID, projectID)
	if err != nil {
		return "", fmt.Errorf("resolve token profile: %w", err)
	}
	if settings == nil {
		return domain.DefaultTokenProfile, nil
	}
	return settings.TokenProfile, nil
}

// Get returns the tenant's settings with defaults filled in for a tenant that
// has no row, so callers always see the effective values.
func (s *TenantSettingsService) Get(ctx context.Context, accountID, projectID string) (*domain.TenantSettings, error) {
	settings, err := s.repo.Get(ctx, accountID, projectID)
	if err != nil {
		return nil, err
	}
	if settings == nil {
		return &domain.TenantSettings{
			AccountID:    accountID,
			ProjectID:    projectID,
			TokenProfile: domain.DefaultTokenProfile,
		}, nil
	}
	return settings, nil
}

// SetTokenProfile sets the tenant's token profile, which rfc8693 is now the
// only valid value of. Tokens already issued keep the shape they were minted
// in until they expire, with one exception: setting rfc8693 revokes the
// tenant's long-lived user-subject access tokens (D14), and returns how many
// credentials that revoked. The revocation runs every time rfc8693 is set,
// not only on a transition, so a request that stored the profile but failed
// part-way through revoking is completed by simply repeating it.
//
// This is the only path that both records the profile and revokes what the
// new shape must not keep. Migration 078 refuses to run while any row still
// says legacy for exactly that reason: a SQL UPDATE would skip the revocation
// and its downstream notifications.
func (s *TenantSettingsService) SetTokenProfile(ctx context.Context, accountID, projectID string, profile domain.TokenProfile) (*domain.TenantSettings, int, error) {
	if !profile.IsValid() {
		return nil, 0, fmt.Errorf("%w (got %q)", ErrInvalidTokenProfile, profile)
	}
	settings := &domain.TenantSettings{
		AccountID:    accountID,
		ProjectID:    projectID,
		TokenProfile: profile,
	}
	if err := s.repo.UpsertTokenProfile(ctx, settings); err != nil {
		return nil, 0, err
	}
	revoked := 0
	if profile == domain.TokenProfileRFC8693 && s.credentials != nil {
		n, err := s.credentials.RevokeLongLivedUserAccessTokens(ctx, accountID, projectID, UserAccessTokenMaxTTLSeconds, "token_profile_switch")
		revoked = n
		if err != nil {
			return settings, revoked, fmt.Errorf("token profile set to rfc8693, but revoking long-lived user access tokens failed (repeat the request to finish): %w", err)
		}
	}
	return settings, revoked, nil
}
