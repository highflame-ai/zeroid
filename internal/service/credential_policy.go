package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// ErrPolicyNotFound is returned when a credential policy does not exist.
var ErrPolicyNotFound = errors.New("credential policy not found")

// ErrPolicyViolation is returned when a credential issuance request violates the policy.
var ErrPolicyViolation = errors.New("credential policy violation")

// policyScopeViolation marks a policy refusal on its scope axis, so a scope
// refusal can be told from a refusal on the policy's other axes (TTL, grant
// type, trust level) without reading its text. Its text and errors.Is are the
// wrapped error's, so the refusal reads exactly as it did without the mark.
type policyScopeViolation struct{ err error }

func (e policyScopeViolation) Error() string { return e.err.Error() }
func (e policyScopeViolation) Unwrap() error { return e.err }

// isPolicyScopeViolation reports whether err is a policy refusal on its scope
// axis.
func isPolicyScopeViolation(err error) bool {
	var v policyScopeViolation
	return errors.As(err, &v)
}

// ErrPolicyNameConflict is returned when a policy with the same name already exists in the tenant.
var ErrPolicyNameConflict = errors.New("credential policy with this name already exists")

// ErrPolicyInUse is returned by DeletePolicy when the policy is still
// referenced by one or more active service keys (expired or not; a revoked
// key does not hold its policy), by the first-contact mapping of an issuer
// row, or by one or more identities. Maps to 409 Conflict at the HTTP
// boundary — the delete is refused, the policy is left intact.
var ErrPolicyInUse = errors.New("credential policy is still in use")

// ErrPolicyInUseByIdentity is returned by DeletePolicy, wrapped with
// ErrPolicyInUse, when the reference is an identity's credential_policy_id.
// Deleting the policy would move those identities onto the tenant default
// policy, so it is refused until they are assigned another one.
var ErrPolicyInUseByIdentity = errors.New("credential policy is the identity policy of an identity")

// ErrPolicyInUseByFirstContact is returned by DeletePolicy, wrapped with
// ErrPolicyInUse, when the reference is an adopt issuer row's
// first_contact_credential_policy_id in the policy's tenant: the policy the
// row assigns to every agent it adopts (docs/external-issuers.md).
var ErrPolicyInUseByFirstContact = errors.New("credential policy is the first-contact credential policy of a trusted issuer")

// ErrInvalidPolicyField marks caller-fixable input errors emitted by
// UpdatePolicy when the tri-state expires_at PATCH string fails to parse
// (malformed RFC3339) or is backdated. Maps to 400 at the HTTP boundary.
//
// CreatePolicy does NOT emit this sentinel: it takes *time.Time, so
// Huma's input binding already rejects malformed values at the request
// boundary, and a backdated expires_at on create is intentionally
// permitted (used by integration tests to mint an already-expired
// policy without a sleep).
var ErrInvalidPolicyField = errors.New("invalid credential policy field")

// ErrPolicySubsetViolation is returned when a would-be API-key policy is
// broader than the owning identity's policy along any axis (scopes, TTL,
// grant types, delegation depth, trust level, attestation). Returned as a
// client error (HTTP 400) so the caller can correct the request.
var ErrPolicySubsetViolation = errors.New("credential policy is broader than the identity policy")

// CredentialPolicyService handles credential policy lifecycle and enforcement.
type CredentialPolicyService struct {
	repo *postgres.CredentialPolicyRepository
}

// NewCredentialPolicyService creates a new CredentialPolicyService.
func NewCredentialPolicyService(repo *postgres.CredentialPolicyRepository) *CredentialPolicyService {
	return &CredentialPolicyService{repo: repo}
}

// EnsureDefaultPolicy returns the tenant's default credential policy, creating it if it doesn't exist.
// This is called during agent registration to guarantee every agent has a policy from day one.
func (s *CredentialPolicyService) EnsureDefaultPolicy(ctx context.Context, accountID, projectID string) (*domain.CredentialPolicy, error) {
	// Within a token request (see WithPolicyMemo) the default is read once,
	// and is then also a hit for GetPolicy by its ID.
	existing, err := memoPolicy(ctx, defaultPolicyKey(accountID, projectID), func() (*domain.CredentialPolicy, error) {
		p, err := s.repo.GetDefaultByTenant(ctx, accountID, projectID)
		if err != nil {
			return nil, fmt.Errorf("failed to check for default policy: %w", err)
		}
		if p == nil {
			return nil, errNoDefaultPolicy
		}
		return p, nil
	})
	if err == nil {
		memoPut(ctx, policyByIDKey(accountID, projectID, existing.ID), existing)
		return existing, nil
	}
	if !errors.Is(err, errNoDefaultPolicy) {
		return nil, err
	}

	// Create the tenant's default policy with sensible production defaults.
	// It is ZeroID's own work, not the caller's, so its audit row names no one
	// (migration 066).
	policy, err := s.CreatePolicy(middleware.SetCallerName(ctx, ""), CreatePolicyRequest{
		AccountID:          accountID,
		ProjectID:          projectID,
		Name:               domain.DefaultPolicyName,
		Description:        domain.DefaultPolicyDescription,
		MaxTTLSeconds:      domain.DefaultMaxTTLSeconds,
		AllowedGrantTypes:  domain.DefaultAllowedGrantTypes(),
		MaxDelegationDepth: domain.DefaultMaxDelegationDepth,
	})
	if err != nil {
		// Handle race condition — another request may have created it concurrently.
		if errors.Is(err, ErrPolicyNameConflict) {
			existing, err = s.repo.GetDefaultByTenant(ctx, accountID, projectID)
			if err != nil {
				return nil, fmt.Errorf("failed to retrieve concurrently-created default policy: %w", err)
			}
			if existing != nil {
				return existing, nil
			}
		}
		return nil, fmt.Errorf("failed to create default credential policy: %w", err)
	}

	log.Info().
		Str("policy_id", policy.ID).
		Str("account_id", accountID).
		Str("project_id", projectID).
		Msg("Default credential policy created for tenant")

	return policy, nil
}

// CreatePolicyRequest holds parameters for creating a credential policy.
type CreatePolicyRequest struct {
	AccountID           string
	ProjectID           string
	Name                string
	Description         string
	MaxTTLSeconds       int
	AllowedGrantTypes   []string
	AllowedScopes       []string
	RequiredTrustLevel  string
	RequiredAttestation string
	MaxDelegationDepth  int
	// Source + SourceKey mark an auto-derived policy (e.g. Source="discovery").
	// When SourceKey is set, CreatePolicy is idempotent: a conflicting create
	// returns the existing policy with that (source, source_key) instead of erroring.
	Source    string
	SourceKey string
	// ExpiresAt time-bounds the policy. Nil means "no expiry".
	ExpiresAt *time.Time
	// JWTTyp is the access token typ header: "at+jwt" (the default when
	// empty) or "JWT".
	JWTTyp string
	// RequiredPrincipalType: "" (any) or "user".
	RequiredPrincipalType string
	// UserGrantScopes caps what the identity may hold for a person.
	UserGrantScopes []string
	// AAuthPreapprovedScopes are the resource scopes the Person Server
	// issues an auth token for with no prompt.
	AAuthPreapprovedScopes []string
	// AllowedResources lists the resources a token may be bound to; empty
	// means no restriction.
	AllowedResources []string
	// AAuthPersonServer is the AAuth person server of the agents the policy
	// governs: an AAuth server identifier, or empty for none.
	AAuthPersonServer string
	// AAuthAllowedResources are the resources the Person Server may ask a
	// person about for the policy's agents; empty means any.
	AAuthAllowedResources []string
	// AAuthConsentTTL is how long the Person Server remembers a person's
	// approval for these agents, in seconds; zero for its default.
	AAuthConsentTTL int
}

// CreatePolicy creates a new credential policy.
func (s *CredentialPolicyService) CreatePolicy(ctx context.Context, req CreatePolicyRequest) (*domain.CredentialPolicy, error) {
	if req.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if req.MaxTTLSeconds <= 0 {
		req.MaxTTLSeconds = 3600
	}
	if len(req.AllowedGrantTypes) == 0 {
		req.AllowedGrantTypes = []string{"client_credentials"}
	}
	// Normalize URN grant types to canonical short forms before validation and storage.
	req.AllowedGrantTypes = normalizeGrantTypes(req.AllowedGrantTypes)
	for _, gt := range req.AllowedGrantTypes {
		if !isValidGrantType(gt) {
			return nil, fmt.Errorf("invalid grant type: %s", gt)
		}
	}
	if req.RequiredTrustLevel != "" && domain.TrustLevelRank(req.RequiredTrustLevel) < 0 {
		return nil, fmt.Errorf("invalid required_trust_level: %s", req.RequiredTrustLevel)
	}
	if req.RequiredAttestation != "" && !domain.AttestationLevel(req.RequiredAttestation).Valid() {
		return nil, fmt.Errorf("invalid required_attestation: %s", req.RequiredAttestation)
	}
	if !domain.ValidJWTTyp(req.JWTTyp) {
		return nil, fmt.Errorf("%w: invalid jwt_typ %q (must be %s or %s)", ErrInvalidPolicyField, req.JWTTyp, domain.JWTTypAccessToken, domain.JWTTypJWT)
	}
	if err := validateRequiredPrincipalType(req.RequiredPrincipalType); err != nil {
		return nil, err
	}
	if err := validateMaxDelegationDepth(req.MaxDelegationDepth); err != nil {
		return nil, err
	}
	if err := validateAAuthPersonServer(req.AAuthPersonServer); err != nil {
		return nil, err
	}
	if err := validateAAuthConsentTTL(req.AAuthConsentTTL); err != nil {
		return nil, err
	}
	if err := validateAAuthAllowedResources(req.AAuthAllowedResources); err != nil {
		return nil, err
	}
	if err := validateAAuthPreapprovedScopes(req.AAuthPreapprovedScopes); err != nil {
		return nil, err
	}
	allowedResources, err := validateAllowedResources(req.AllowedResources)
	if err != nil {
		return nil, err
	}

	policy := &domain.CredentialPolicy{
		ID:                     uuid.New().String(),
		AccountID:              req.AccountID,
		ProjectID:              req.ProjectID,
		Name:                   req.Name,
		Description:            req.Description,
		MaxTTLSeconds:          req.MaxTTLSeconds,
		AllowedGrantTypes:      req.AllowedGrantTypes,
		AllowedScopes:          req.AllowedScopes,
		RequiredTrustLevel:     req.RequiredTrustLevel,
		RequiredAttestation:    req.RequiredAttestation,
		MaxDelegationDepth:     req.MaxDelegationDepth,
		Source:                 req.Source,
		SourceKey:              req.SourceKey,
		IsActive:               true,
		ExpiresAt:              req.ExpiresAt,
		JWTTyp:                 req.JWTTyp,
		RequiredPrincipalType:  req.RequiredPrincipalType,
		UserGrantScopes:        req.UserGrantScopes,
		AllowedResources:       allowedResources,
		AAuthPreapprovedScopes: req.AAuthPreapprovedScopes,
		AAuthPersonServer:      req.AAuthPersonServer,
		AAuthConsentTTLSeconds: req.AAuthConsentTTL,
		AAuthAllowedResources:  req.AAuthAllowedResources,
		CreatedAt:              time.Now(),
		UpdatedAt:              time.Now(),
	}

	if req.SourceKey != "" {
		// Derived policies are idempotent by (source, source_key). ON CONFLICT DO
		// NOTHING means a concurrent/prior adoption of the same posture doesn't
		// error (which would poison an enclosing transaction); if we didn't insert,
		// return the existing row.
		var inserted bool
		err := s.repo.Audited(ctx, middleware.GetCallerName(ctx), func(ctx context.Context) error {
			var err error
			inserted, err = s.repo.CreateDerived(ctx, policy)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("failed to create credential policy: %w", err)
		}
		if !inserted {
			existing, gerr := s.repo.GetBySourceKey(ctx, req.AccountID, req.ProjectID, req.Source, req.SourceKey)
			if gerr != nil {
				return nil, fmt.Errorf("failed to fetch existing derived credential policy: %w", gerr)
			}
			if existing == nil {
				return nil, ErrPolicyNameConflict // no insert and no existing row — treat as a conflict
			}
			return existing, nil
		}
	} else if err := s.repo.Audited(ctx, middleware.GetCallerName(ctx), func(ctx context.Context) error {
		return s.repo.Create(ctx, policy)
	}); err != nil {
		if isDuplicateKeyError(err) {
			return nil, ErrPolicyNameConflict
		}
		return nil, fmt.Errorf("failed to create credential policy: %w", err)
	}

	log.Info().
		Str("policy_id", policy.ID).
		Str("name", policy.Name).
		Int("max_ttl", policy.MaxTTLSeconds).
		Msg("Credential policy created")

	return policy, nil
}

// GetPolicy retrieves a credential policy by ID.
// Within a token request (see WithPolicyMemo) each policy is read once.
func (s *CredentialPolicyService) GetPolicy(ctx context.Context, id, accountID, projectID string) (*domain.CredentialPolicy, error) {
	return memoPolicy(ctx, policyByIDKey(accountID, projectID, id), func() (*domain.CredentialPolicy, error) {
		policy, err := s.repo.GetByID(ctx, id, accountID, projectID)
		if err != nil {
			return nil, ErrPolicyNotFound
		}
		return policy, nil
	})
}

// ListPolicies returns all credential policies for a tenant.
func (s *CredentialPolicyService) ListPolicies(ctx context.Context, accountID, projectID string) ([]*domain.CredentialPolicy, error) {
	return s.repo.List(ctx, accountID, projectID)
}

// ListExpiringSoon returns active credential policies whose expires_at falls
// within now..now+within. Used by GET /expiring-soon.
func (s *CredentialPolicyService) ListExpiringSoon(ctx context.Context, accountID, projectID string, now time.Time, within time.Duration) ([]*domain.CredentialPolicy, error) {
	return s.repo.ListExpiringSoon(ctx, accountID, projectID, now, within)
}

// UpdatePolicyRequest holds parameters for updating a credential policy.
type UpdatePolicyRequest struct {
	Name                string
	Description         *string
	MaxTTLSeconds       *int
	AllowedGrantTypes   []string
	AllowedScopes       []string
	RequiredTrustLevel  *string
	RequiredAttestation *string
	MaxDelegationDepth  *int
	IsActive            *bool
	// ExpiresAt tri-state pointer to RFC3339 string:
	//   nil → leave unchanged
	//   ""  → clear to NULL (no expiry)
	//   rfc3339 → set
	ExpiresAt *string
	// JWTTyp: nil leaves it unchanged; "" resets to the profile default.
	JWTTyp *string
	// RequiredPrincipalType: nil leaves it unchanged; "" clears it (any).
	RequiredPrincipalType *string
	// UserGrantScopes: nil leaves it unchanged; an empty list clears it.
	UserGrantScopes []string
	// AAuthPreapprovedScopes: nil leaves it unchanged; an empty list clears it.
	AAuthPreapprovedScopes []string
	// AllowedResources: nil leaves it unchanged; an empty list clears it.
	AllowedResources []string
	// AAuthPersonServer: nil leaves it unchanged; "" clears it.
	AAuthPersonServer *string
	// AAuthConsentTTL: nil leaves it unchanged; 0 resets it to the default.
	AAuthConsentTTL *int
	// AAuthAllowedResources: nil leaves it unchanged; an empty list clears it.
	AAuthAllowedResources []string
}

// UpdatePolicy updates mutable fields of an existing credential policy. It
// reads and writes the policy under a row lock in one transaction, and refuses
// with ErrApprovalChannelWriteNotTrusted a change to a policy that a live
// approval channel depends on, unless ctx is marked with
// WithTrustedApprovalChannelWrite.
func (s *CredentialPolicyService) UpdatePolicy(ctx context.Context, id, accountID, projectID string, req UpdatePolicyRequest) (*domain.CredentialPolicy, error) {
	defer memoForget(ctx)
	var updated *domain.CredentialPolicy
	err := s.repo.Audited(ctx, middleware.GetCallerName(ctx), func(ctx context.Context) error {
		var err error
		updated, err = s.repo.UpdateGuarded(ctx, id, accountID, projectID, TrustedApprovalChannelWrite(ctx),
			func(policy *domain.CredentialPolicy) error {
				if err := applyPolicyUpdate(policy, req); err != nil {
					return err
				}
				policy.UpdatedAt = time.Now()
				return nil
			})
		return err
	})
	switch {
	case errors.Is(err, postgres.ErrCredentialPolicyNotFound):
		return nil, ErrPolicyNotFound
	case errors.Is(err, postgres.ErrCredentialPolicyApprovalChannel):
		return nil, ErrApprovalChannelWriteNotTrusted
	case err != nil:
		return nil, err
	}
	return updated, nil
}

// applyPolicyUpdate validates req and applies the fields it sets to policy.
func applyPolicyUpdate(policy *domain.CredentialPolicy, req UpdatePolicyRequest) error {
	if req.Name != "" {
		policy.Name = req.Name
	}
	if req.Description != nil {
		policy.Description = *req.Description
	}
	if req.MaxTTLSeconds != nil {
		if *req.MaxTTLSeconds <= 0 {
			return fmt.Errorf("max_ttl_seconds must be positive")
		}
		policy.MaxTTLSeconds = *req.MaxTTLSeconds
	}
	if req.AllowedGrantTypes != nil {
		normalized := normalizeGrantTypes(req.AllowedGrantTypes)
		for _, gt := range normalized {
			if !isValidGrantType(gt) {
				return fmt.Errorf("invalid grant type: %s", gt)
			}
		}
		policy.AllowedGrantTypes = normalized
	}
	if req.AllowedScopes != nil {
		policy.AllowedScopes = req.AllowedScopes
	}
	if req.RequiredTrustLevel != nil {
		if *req.RequiredTrustLevel != "" && domain.TrustLevelRank(*req.RequiredTrustLevel) < 0 {
			return fmt.Errorf("invalid required_trust_level: %s", *req.RequiredTrustLevel)
		}
		policy.RequiredTrustLevel = *req.RequiredTrustLevel
	}
	if req.RequiredAttestation != nil {
		if *req.RequiredAttestation != "" && !domain.AttestationLevel(*req.RequiredAttestation).Valid() {
			return fmt.Errorf("invalid required_attestation: %s", *req.RequiredAttestation)
		}
		policy.RequiredAttestation = *req.RequiredAttestation
	}
	// The stored value sent back unchanged is not validated: a policy written
	// before the range was enforced stays editable by a client that sends
	// every field of its form, and EnforcePolicy holds it to the limit anyway.
	if req.MaxDelegationDepth != nil && *req.MaxDelegationDepth != policy.MaxDelegationDepth {
		if err := validateMaxDelegationDepth(*req.MaxDelegationDepth); err != nil {
			return err
		}
		policy.MaxDelegationDepth = *req.MaxDelegationDepth
	}
	if req.JWTTyp != nil {
		if !domain.ValidJWTTyp(*req.JWTTyp) {
			return fmt.Errorf("%w: invalid jwt_typ %q (must be %s or %s)", ErrInvalidPolicyField, *req.JWTTyp, domain.JWTTypAccessToken, domain.JWTTypJWT)
		}
		policy.JWTTyp = *req.JWTTyp
	}
	if req.RequiredPrincipalType != nil {
		if err := validateRequiredPrincipalType(*req.RequiredPrincipalType); err != nil {
			return err
		}
		policy.RequiredPrincipalType = *req.RequiredPrincipalType
	}
	if req.AAuthPersonServer != nil {
		if err := validateAAuthPersonServer(*req.AAuthPersonServer); err != nil {
			return err
		}
		policy.AAuthPersonServer = *req.AAuthPersonServer
	}
	if req.AAuthConsentTTL != nil {
		if err := validateAAuthConsentTTL(*req.AAuthConsentTTL); err != nil {
			return err
		}
		policy.AAuthConsentTTLSeconds = *req.AAuthConsentTTL
	}
	if req.AAuthAllowedResources != nil {
		if err := validateAAuthAllowedResources(req.AAuthAllowedResources); err != nil {
			return err
		}
		policy.AAuthAllowedResources = req.AAuthAllowedResources
	}
	if req.UserGrantScopes != nil {
		policy.UserGrantScopes = req.UserGrantScopes
	}
	if req.AAuthPreapprovedScopes != nil {
		if err := validateAAuthPreapprovedScopes(req.AAuthPreapprovedScopes); err != nil {
			return err
		}
		policy.AAuthPreapprovedScopes = req.AAuthPreapprovedScopes
	}
	if req.AllowedResources != nil {
		allowed, err := validateAllowedResources(req.AllowedResources)
		if err != nil {
			return err
		}
		policy.AllowedResources = allowed
	}
	if req.IsActive != nil {
		policy.IsActive = *req.IsActive
	}
	if req.ExpiresAt != nil {
		t, cleared, err := parseExpiresAtPatch(*req.ExpiresAt)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidPolicyField, err)
		}
		if cleared {
			policy.ExpiresAt = nil
		} else {
			policy.ExpiresAt = &t
		}
	}

	return nil
}

// DeletePolicy deletes a credential policy if nothing references it: no
// active service key, no adopt issuer row's first-contact mapping, and no
// identity. A revoked key that names the policy keeps its row: the delete
// clears the key's policy, and the key's audit trail records the policy it
// had and the caller who deleted it. It translates the store-layer sentinels
// into the service-layer sentinels the handler maps to HTTP status codes:
//   - ErrPolicyInUse     → still referenced by at least one active service key, or
//     (also wrapping ErrPolicyInUseByFirstContact) by the first-contact
//     mapping of an issuer row, or (also wrapping ErrPolicyInUseByIdentity)
//     by at least one identity (409)
//   - ErrPolicyNotFound  → no policy with this id in the tenant (404)
func (s *CredentialPolicyService) DeletePolicy(ctx context.Context, id, accountID, projectID string) error {
	defer memoForget(ctx)
	err := s.repo.Audited(ctx, middleware.GetCallerName(ctx), func(ctx context.Context) error {
		return s.repo.Delete(ctx, id, accountID, projectID, TrustedApprovalChannelWrite(ctx))
	})
	return policyDeleteError(err)
}

// policyDeleteError maps the store's delete result onto the service sentinels.
func policyDeleteError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, postgres.ErrCredentialPolicyApprovalChannel):
		return ErrApprovalChannelWriteNotTrusted
	case errors.Is(err, postgres.ErrCredentialPolicyFirstContactReference):
		return fmt.Errorf("%w: %w: %w", ErrPolicyInUse, ErrPolicyInUseByFirstContact, err)
	case errors.Is(err, postgres.ErrCredentialPolicyIdentityReference):
		return fmt.Errorf("%w: %w: %w", ErrPolicyInUse, ErrPolicyInUseByIdentity, err)
	case errors.Is(err, postgres.ErrCredentialPolicyInUse):
		return fmt.Errorf("%w: %w", ErrPolicyInUse, err)
	case errors.Is(err, postgres.ErrCredentialPolicyNotFound):
		return ErrPolicyNotFound
	default:
		return err
	}
}

// EnforcePolicy checks every credential policy constraint against an issuance request.
// Returns nil if the request passes all checks or if no policy is assigned.
func (s *CredentialPolicyService) EnforcePolicy(ctx context.Context, policy *domain.CredentialPolicy, req EnforcePolicyRequest) error {
	if policy == nil {
		return nil
	}
	if !policy.IsActive {
		return fmt.Errorf("%w: policy %q is inactive", ErrPolicyViolation, policy.Name)
	}
	if policy.IsExpired() {
		return fmt.Errorf("%w: policy %q expired at %s", ErrPolicyViolation, policy.Name, policy.ExpiresAt.Format(time.RFC3339))
	}

	// 1. TTL <= policy.max_ttl_seconds
	if req.TTL > policy.MaxTTLSeconds {
		return fmt.Errorf("%w: requested TTL %ds exceeds policy maximum %ds", ErrPolicyViolation, req.TTL, policy.MaxTTLSeconds)
	}

	// 2. Grant type in policy.allowed_grant_types (normalize for comparison)
	normalizedGT := string(domain.NormalizeGrantType(string(req.GrantType)))
	if !slices.Contains(policy.AllowedGrantTypes, normalizedGT) {
		return fmt.Errorf("%w: grant type %q is not permitted by policy (allowed: %v)", ErrPolicyViolation, req.GrantType, policy.AllowedGrantTypes)
	}

	// 2b. Principal type meets policy.required_principal_type. Checked for
	// every grant, so an agent that requires a user subject can neither mint
	// its own workload token nor accept one in an exchange (P3). An unknown
	// principal — a child of a delegated legacy parent — never satisfies it.
	if policy.RequiredPrincipalType == domain.RequirePrincipalUser && req.PrincipalType != domain.PrincipalUser {
		return fmt.Errorf("%w: policy %q requires a user subject, and this token's chain is rooted in a %s principal", ErrPolicyViolation, policy.Name, principalTypeLabel(req.PrincipalType))
	}

	// 3. Scopes subset of the policy's ceiling (if it defines one): the
	// user-grant ceiling for a bounded user-subject chain, allowed_scopes
	// otherwise (D10).
	if ceiling := scopeCeiling(policy, req); len(ceiling) > 0 && len(req.Scopes) > 0 {
		policyScopes := make(map[string]bool, len(ceiling))
		for _, s := range ceiling {
			policyScopes[s] = true
		}
		field := "allowed_scopes"
		if req.UserGrantBounded && req.PrincipalType == domain.PrincipalUser {
			field = "user_grant_scopes"
		}
		for _, requested := range req.Scopes {
			if !policyScopes[requested] {
				return policyScopeViolation{fmt.Errorf("%w: scope %q is not permitted by the policy's %s", ErrPolicyViolation, requested, field)}
			}
		}
	}

	// 3b. Resource binding drawn from policy.allowed_resources (if it lists
	// any). A token with no binding is accepted by every resource server, so a
	// policy that lists resources requires one.
	if len(policy.AllowedResources) > 0 {
		if len(req.Resources) == 0 {
			return policyResourceRefusal(fmt.Sprintf("policy %q requires a resource: name one of its allowed_resources", policy.Name))
		}
		for _, r := range req.Resources {
			if !slices.Contains(policy.AllowedResources, r) {
				return policyResourceRefusal(fmt.Sprintf("resource %q is not permitted by the policy's allowed_resources", r))
			}
		}
	}

	// 4. Trust level >= policy.required_trust_level
	if policy.RequiredTrustLevel != "" {
		requiredRank := domain.TrustLevelRank(policy.RequiredTrustLevel)
		actualRank := domain.TrustLevelRank(string(req.TrustLevel))
		if actualRank < requiredRank {
			return fmt.Errorf("%w: identity trust level %q does not meet required level %q", ErrPolicyViolation, req.TrustLevel, policy.RequiredTrustLevel)
		}
	}

	// 5. Attestation level >= policy.required_attestation
	if policy.RequiredAttestation != "" {
		requiredRank := attestationLevelRank(policy.RequiredAttestation)
		actualRank := attestationLevelRank(req.AttestationLevel)
		if actualRank < requiredRank {
			return fmt.Errorf("%w: attestation level %q does not meet required level %q", ErrPolicyViolation, req.AttestationLevel, policy.RequiredAttestation)
		}
	}

	// 6. Delegation depth <= policy.max_delegation_depth, and never past
	// domain.MaxDelegationDepthLimit: a policy stored before that limit was
	// enforced on writes may hold a larger value, and a deeper token's act
	// claim could not name every actor in its chain.
	if req.DelegationDepth > policy.MaxDelegationDepth {
		return fmt.Errorf("%w: delegation depth %d exceeds policy maximum %d", ErrPolicyViolation, req.DelegationDepth, policy.MaxDelegationDepth)
	}
	if req.DelegationDepth > domain.MaxDelegationDepthLimit {
		return errDelegationDepthLimit(req.DelegationDepth)
	}

	return nil
}

// validateMaxDelegationDepth holds a policy's max_delegation_depth to 0 (no
// delegation) through domain.MaxDelegationDepthLimit.
func validateMaxDelegationDepth(depth int) error {
	if depth < 0 || depth > domain.MaxDelegationDepthLimit {
		return fmt.Errorf("%w: max_delegation_depth %d is out of range (must be 0 to %d)",
			ErrInvalidPolicyField, depth, domain.MaxDelegationDepthLimit)
	}
	return nil
}

// errDelegationDepthLimit refuses a token deeper than
// domain.MaxDelegationDepthLimit, whatever its policies allow.
func errDelegationDepthLimit(depth int) error {
	return fmt.Errorf("%w: delegation depth %d exceeds the maximum of %d, past which the act claim cannot name every actor in the chain",
		ErrPolicyViolation, depth, domain.MaxDelegationDepthLimit)
}

// principalTypeLabel names a principal type in a policy denial.
func principalTypeLabel(t domain.PrincipalType) string {
	if t == "" {
		return "unrecorded"
	}
	return string(t)
}

// EnforceSubset verifies that narrower is no broader than wider along every
// axis of the credential policy. Used at API-key creation time to reject
// keys whose policy would grant more than the owning identity's policy
// permits. Runtime enforcement in IssueCredential is still mandatory (see
// the policy-drift note there), but failing fast here gives callers a
// precise error instead of a later opaque invalid_scope at token issuance.
//
// Axis semantics:
//   - AllowedScopes: narrower ⊆ wider. Empty on wider means "no
//     restriction" (passes for any narrower set).
//   - AllowedGrantTypes: narrower ⊆ wider. Always required (both sides
//     must declare at least one grant type).
//   - MaxTTLSeconds: narrower ≤ wider. Longer-lived keys are rejected.
//   - MaxDelegationDepth: narrower ≤ wider. Deeper chains are rejected.
//   - RequiredTrustLevel: narrower rank ≥ wider rank. A key policy may
//     require equal or stricter trust, never weaker.
//   - RequiredAttestation: narrower rank ≥ wider rank. Same direction.
func (s *CredentialPolicyService) EnforceSubset(narrower, wider *domain.CredentialPolicy) error {
	if narrower == nil || wider == nil {
		return nil
	}

	// Principal requirement: a narrower policy must require at least as much,
	// in the order any < user < owner.
	if domain.PrincipalRequirementRank(narrower.RequiredPrincipalType) < domain.PrincipalRequirementRank(wider.RequiredPrincipalType) {
		return fmt.Errorf("%w: required_principal_type %q is weaker than identity policy's %q",
			ErrPolicySubsetViolation, narrower.RequiredPrincipalType, wider.RequiredPrincipalType)
	}

	// Scope ceiling: narrower.AllowedScopes must be ⊆ wider.AllowedScopes
	// when wider declares restrictions. Empty wider means no restriction
	// and any narrower set is legal.
	if len(wider.AllowedScopes) > 0 {
		widerSet := make(map[string]bool, len(wider.AllowedScopes))
		for _, s := range wider.AllowedScopes {
			widerSet[s] = true
		}
		for _, scope := range narrower.AllowedScopes {
			if !widerSet[scope] {
				return fmt.Errorf("%w: scope %q permitted by credential policy but not by identity policy", ErrPolicySubsetViolation, scope)
			}
		}
	}

	// Resource ceiling: same shape as scopes.
	if len(wider.AllowedResources) > 0 {
		for _, r := range narrower.AllowedResources {
			if !slices.Contains(wider.AllowedResources, r) {
				return fmt.Errorf("%w: resource %q permitted by credential policy but not by identity policy", ErrPolicySubsetViolation, r)
			}
		}
	}

	if err := aauthSubset(narrower, wider); err != nil {
		return err
	}

	// Grant-type ceiling. Note the inverted empty-list semantic vs. scopes:
	// at runtime EnforcePolicy rejects any grant type not in the policy's
	// allowed_grant_types list, so an empty list there means "no grants
	// permitted" (deny-by-default). That is the exact opposite of scopes,
	// where an empty allowed_scopes means "no scope restriction".
	// Therefore this subset check must NOT guard on `len(wider) > 0` —
	// doing so would pass a narrower policy permitting grants that the
	// identity policy forbids at runtime, producing a fail-fast miss at
	// creation time and a confusing runtime rejection later.
	// UpdatePolicy can legitimately store an empty allowed_grant_types
	// slice (its `!= nil` guard lets an empty slice through), so this
	// state is reachable, not theoretical.
	widerGT := make(map[string]bool, len(wider.AllowedGrantTypes))
	for _, gt := range wider.AllowedGrantTypes {
		widerGT[gt] = true
	}
	for _, gt := range narrower.AllowedGrantTypes {
		if !widerGT[gt] {
			return fmt.Errorf("%w: grant type %q permitted by credential policy but not by identity policy", ErrPolicySubsetViolation, gt)
		}
	}

	// TTL ceiling.
	if wider.MaxTTLSeconds > 0 && narrower.MaxTTLSeconds > wider.MaxTTLSeconds {
		return fmt.Errorf("%w: max_ttl_seconds %d exceeds identity policy maximum %d",
			ErrPolicySubsetViolation, narrower.MaxTTLSeconds, wider.MaxTTLSeconds)
	}

	// Delegation-depth ceiling.
	if narrower.MaxDelegationDepth > wider.MaxDelegationDepth {
		return fmt.Errorf("%w: max_delegation_depth %d exceeds identity policy maximum %d",
			ErrPolicySubsetViolation, narrower.MaxDelegationDepth, wider.MaxDelegationDepth)
	}

	// Trust level — narrower must be at least as strict as wider.
	if wider.RequiredTrustLevel != "" {
		if domain.TrustLevelRank(narrower.RequiredTrustLevel) < domain.TrustLevelRank(wider.RequiredTrustLevel) {
			return fmt.Errorf("%w: required_trust_level %q is weaker than identity policy's %q",
				ErrPolicySubsetViolation, narrower.RequiredTrustLevel, wider.RequiredTrustLevel)
		}
	}

	// Attestation — same direction as trust level.
	if wider.RequiredAttestation != "" {
		if attestationLevelRank(narrower.RequiredAttestation) < attestationLevelRank(wider.RequiredAttestation) {
			return fmt.Errorf("%w: required_attestation %q is weaker than identity policy's %q",
				ErrPolicySubsetViolation, narrower.RequiredAttestation, wider.RequiredAttestation)
		}
	}

	return nil
}

// aauthSubset is EnforceSubset's AAuth axes. The ZeroID Person Server reads
// the agent's own policy alone, with no wider one intersected at runtime,
// so a narrower policy may not name another person server, remember an
// approval longer, pre-approve a scope the wider does not, or (when the
// wider lists resources) list none or another resource.
func aauthSubset(narrower, wider *domain.CredentialPolicy) error {
	violation := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrPolicySubsetViolation}, args...)...)
	}
	if narrower.AAuthPersonServer != "" && narrower.AAuthPersonServer != wider.AAuthPersonServer {
		return violation("aauth_person_server %q is not identity policy's %q", narrower.AAuthPersonServer, wider.AAuthPersonServer)
	}
	if w := wider.AAuthConsentTTLSeconds; w > 0 && (narrower.AAuthConsentTTLSeconds == 0 || narrower.AAuthConsentTTLSeconds > w) {
		return violation("aauth_consent_ttl_seconds must be set, at most identity policy's %d", w)
	}
	for _, scope := range narrower.AAuthPreapprovedScopes {
		if !slices.Contains(wider.AAuthPreapprovedScopes, scope) {
			return violation("aauth_preapproved_scopes %q is not pre-approved by identity policy", scope)
		}
	}
	if len(wider.AAuthAllowedResources) > 0 {
		if len(narrower.AAuthAllowedResources) == 0 {
			return violation("aauth_allowed_resources must be set: identity policy lists %d", len(wider.AAuthAllowedResources))
		}
		for _, r := range narrower.AAuthAllowedResources {
			if !slices.Contains(wider.AAuthAllowedResources, r) {
				return violation("aauth_allowed_resources %q is not allowed by identity policy", r)
			}
		}
	}
	return nil
}

// EnforcePolicyRequest holds the parameters checked against a credential policy.
type EnforcePolicyRequest struct {
	TTL              int
	GrantType        domain.GrantType
	Scopes           []string
	TrustLevel       domain.TrustLevel
	AttestationLevel string
	DelegationDepth  int
	// PrincipalType is the type of the principal the token's chain acts for.
	PrincipalType domain.PrincipalType
	// Resources is the token's RFC 8707 resource binding: the `resource`
	// claim it will carry. Empty when it is unbound.
	Resources []string
	// UserGrantBounded selects the split ceiling (D10): when the principal is
	// a user and the person's grant is itself bounded, scopes are capped by
	// user_grant_scopes rather than allowed_scopes. See
	// IssueRequest.UserGrantBounded for where it is set.
	UserGrantBounded bool
}

// scopeCeiling returns the scope list that caps a request under policy: the
// user-grant ceiling for a bounded user-subject chain, the identity's own
// authority otherwise. Empty means no restriction from this layer.
func scopeCeiling(policy *domain.CredentialPolicy, req EnforcePolicyRequest) []string {
	if req.UserGrantBounded && req.PrincipalType == domain.PrincipalUser {
		return policy.UserGrantScopes
	}
	return policy.AllowedScopes
}

// validateAAuthConsentTTL accepts zero (the Person Server's default) or 60
// seconds to 90 days.
func validateAAuthConsentTTL(v int) error {
	if v != 0 && (v < 60 || v > 90*24*3600) {
		return fmt.Errorf("%w: aauth_consent_ttl_seconds must be 60 to 7776000 (90 days), or 0 for the default, got %d", ErrInvalidPolicyField, v)
	}
	return nil
}

// maxAAuthAllowedResources bounds a policy's aauth_allowed_resources.
const maxAAuthAllowedResources = 100

// validateAAuthAllowedResources accepts up to maxAAuthAllowedResources AAuth
// server identifiers, each once.
func validateAAuthAllowedResources(v []string) error {
	if len(v) > maxAAuthAllowedResources {
		return fmt.Errorf("%w: aauth_allowed_resources lists at most %d resources, got %d", ErrInvalidPolicyField, maxAAuthAllowedResources, len(v))
	}
	seen := make(map[string]bool, len(v))
	for _, r := range v {
		if _, err := domain.ValidateServerIdentifier(r); err != nil {
			return fmt.Errorf("%w: aauth_allowed_resources: %q is not an AAuth server identifier (https, host only, lower case): %v", ErrInvalidPolicyField, r, err)
		}
		if seen[r] {
			return fmt.Errorf("%w: aauth_allowed_resources lists %q twice", ErrInvalidPolicyField, r)
		}
		seen[r] = true
	}
	return nil
}

// maxAAuthPreapprovedScopes bounds a policy's aauth_preapproved_scopes.
const maxAAuthPreapprovedScopes = 100

// validateAAuthPreapprovedScopes accepts up to maxAAuthPreapprovedScopes
// scope values (RFC 6749 §3.3 scope-token: printable ASCII with no space,
// quote or backslash), each once. A value with a space would never match: a
// requested scope is compared one value at a time.
func validateAAuthPreapprovedScopes(v []string) error {
	if len(v) > maxAAuthPreapprovedScopes {
		return fmt.Errorf("%w: aauth_preapproved_scopes lists at most %d scopes, got %d", ErrInvalidPolicyField, maxAAuthPreapprovedScopes, len(v))
	}
	seen := make(map[string]bool, len(v))
	for _, sc := range v {
		if sc == "" || strings.ContainsFunc(sc, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == '\\' }) {
			return fmt.Errorf("%w: aauth_preapproved_scopes: %q is not one scope value (printable ASCII with no space, quote or backslash)", ErrInvalidPolicyField, sc)
		}
		if seen[sc] {
			return fmt.Errorf("%w: aauth_preapproved_scopes lists %q twice", ErrInvalidPolicyField, sc)
		}
		seen[sc] = true
	}
	return nil
}

// policyResourceRefusal is a policy refusal on its resource axis: RFC 8707
// §2's invalid_target, still errors.Is ErrPolicyViolation.
func policyResourceRefusal(reason string) error {
	return oauthBadRequestCause(oautherror.InvalidTarget, reason, fmt.Errorf("%w: %s", ErrPolicyViolation, reason))
}

// maxAllowedResources caps a policy's allowed_resources. A request binds at
// most maxResourceIndicators of them; the list itself names every server the
// identity may reach.
const maxAllowedResources = 100

// validateAllowedResources checks each of a policy's allowed_resources with
// the rules the token endpoint applies to a `resource` parameter, so every
// entry is a value a request could bind, and returns them de-duplicated.
func validateAllowedResources(resources []string) ([]string, error) {
	if resources == nil {
		return nil, nil
	}
	if len(resources) > maxAllowedResources {
		return nil, fmt.Errorf("%w: allowed_resources lists more than %d resources", ErrInvalidPolicyField, maxAllowedResources)
	}
	out := make([]string, 0, len(resources))
	for _, r := range resources {
		if _, err := validateResourceIndicators([]string{r}); err != nil {
			var oe *OAuthError
			errors.As(err, &oe) // validateResourceIndicators returns only *OAuthError
			return nil, fmt.Errorf("%w: allowed_resources: %s", ErrInvalidPolicyField, oe.Description)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// validateAAuthPersonServer accepts an AAuth server identifier or empty. The
// value becomes the ps claim and the host ZeroID sends revocations to.
func validateAAuthPersonServer(v string) error {
	if v == "" {
		return nil
	}
	if _, err := domain.ValidateServerIdentifier(v); err != nil {
		return fmt.Errorf("%w: aauth_person_server must be an AAuth server identifier (https, host only, lower case): %v", ErrInvalidPolicyField, err)
	}
	return nil
}

// validateRequiredPrincipalType accepts the principal requirements a policy
// may set: any ("") or user. "owner" was reserved for the personal-agent
// profile, which has been cancelled, so it is now just an unknown value.
func validateRequiredPrincipalType(v string) error {
	switch v {
	case domain.RequirePrincipalAny, domain.RequirePrincipalUser:
		return nil
	}
	return fmt.Errorf("%w: invalid required_principal_type %q (must be empty or %q)", ErrInvalidPolicyField, v, domain.RequirePrincipalUser)
}

// attestationLevelRank returns a numeric rank for attestation levels.
// Higher rank = stronger attestation.
func attestationLevelRank(level string) int {
	switch domain.AttestationLevel(level) {
	case domain.AttestationLevelSoftware:
		return 1
	case domain.AttestationLevelPlatform:
		return 2
	case domain.AttestationLevelHardware:
		return 3
	default:
		return 0 // no attestation
	}
}

func isValidGrantType(gt string) bool {
	return domain.IsValidGrantType(gt)
}

// normalizeGrantTypes converts all grant types to their canonical short forms
// so that both URN and short forms are stored consistently.
func normalizeGrantTypes(gts []string) []string {
	out := make([]string, len(gts))
	for i, gt := range gts {
		out[i] = string(domain.NormalizeGrantType(gt))
	}
	return out
}
