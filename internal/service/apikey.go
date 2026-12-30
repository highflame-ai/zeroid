package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// ErrIdentityLinkRequired is returned by CreateKey when the caller supplies
// neither IdentityID nor Product. Every API key links an identity: the caller
// names one directly, or names a product and EnsureServiceIdentity provisions
// a service identity for it. With neither there is nothing to link, and the
// unlinked key would skip credential-policy resolution at grant time. The
// omission is caller-fixable, so handlers map this to 400.
var ErrIdentityLinkRequired = errors.New("identity_id or product is required")

// ErrScopeHasWhitespace is returned by CreateKey for a scope containing
// whitespace. A scope is one token (RFC 6749 §3.3); "a highflame.x" would be
// checked as one string here but read as two wherever the space-delimited
// `scope` claim is split. Handlers map it to 400.
var ErrScopeHasWhitespace = errors.New("a scope must not contain whitespace")

// ErrKeyScopeOutsideIdentityCeiling is returned by CreateKey for a scope that
// the key's identity, registered by another identity, does not list in its
// allowed_scopes. Such an identity's empty list lists no scope, so a key for
// it can carry none. Handlers map it to 400.
var ErrKeyScopeOutsideIdentityCeiling = errors.New("the identity's allowed_scopes does not list the key's scope")

// APIKeyService handles CRUD operations for API keys (zid_sk_* keys).
type APIKeyService struct {
	reserved            *ReservedScopes
	repo                *postgres.APIKeyRepository
	credentialPolicySvc *CredentialPolicyService
	identitySvc         *IdentityService
	credentialSvc       *CredentialService
}

// NewAPIKeyService creates a new APIKeyService.
func NewAPIKeyService(repo *postgres.APIKeyRepository, credentialPolicySvc *CredentialPolicyService, identitySvc *IdentityService, credentialSvc *CredentialService) *APIKeyService {
	return &APIKeyService{
		repo:                repo,
		credentialPolicySvc: credentialPolicySvc,
		identitySvc:         identitySvc,
		credentialSvc:       credentialSvc,
	}
}

// CreateAPIKeyRequest holds the parameters for creating a new API key.
type CreateAPIKeyRequest struct {
	AccountID          string
	ProjectID          string
	CreatedBy          string
	Name               string
	Description        string
	IdentityID         string
	CredentialPolicyID string // Optional: a policy of the key's own, within its identity's (keyOwnPolicyID).
	Product            string
	Scopes             []string
	Environment        string
	// ExpiresInDays sets expires_at = now + N days. Mutually exclusive with
	// ExpiresAt — when both are set, ExpiresAt wins. ExpiresInDays kept for
	// backward compat with existing callers.
	ExpiresInDays *int
	// ExpiresAt sets the absolute expiry. Used by the time-bound authority
	// flow so agent + linked key expire at the same moment.
	ExpiresAt *time.Time
	Metadata  json.RawMessage
}

// CreateAPIKeyResponse is returned once on creation — contains the full key (shown once).
type CreateAPIKeyResponse struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	FullKey     string     `json:"key"`
	KeyPrefix   string     `json:"key_prefix"`
	Environment string     `json:"environment"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// CreateKey generates a new API key, hashes it, stores the hash, and returns the full key once.
// Every key is linked to an identity, and is governed by that identity's
// credential policy (the tenant default when the identity names none).
// If IdentityID is empty and Product is set, a service identity is auto-provisioned
// (or reused if one already exists for this account+project+product).
// If both are empty the request is rejected with ErrIdentityLinkRequired.
// A key stores a policy of its own only when CredentialPolicyID names one
// other than its identity's; see keyOwnPolicyID.
func (s *APIKeyService) CreateKey(ctx context.Context, req CreateAPIKeyRequest) (*CreateAPIKeyResponse, error) {
	for _, sc := range req.Scopes {
		if strings.ContainsFunc(sc, unicode.IsSpace) {
			return nil, fmt.Errorf("%w: %q", ErrScopeHasWhitespace, sc)
		}
	}
	// Reserved scopes (the deployer's own, see ReservedScopes) go onto a key
	// only from the deployer's trusted path. Keys have no scope-update path,
	// so this create is the only place a key's scopes are written.
	if len(s.reserved.in(req.Scopes)) > 0 && !ReservedScopeWrite(ctx) {
		return nil, ErrReservedScopeWriteNotTrusted
	}
	// Every key has an identity link, and the caller supplies one of the two
	// ways to establish it. Reject the empty case here rather than letting an
	// unlinked key reach the insert, where the empty IdentityID fails the
	// UUID cast and surfaces a caller mistake as a server fault.
	if req.IdentityID == "" && req.Product == "" {
		return nil, ErrIdentityLinkRequired
	}

	// The caller named a product rather than an identity — provision (or
	// reuse) the service identity that stands for that product.
	if req.IdentityID == "" {
		identity, err := s.identitySvc.EnsureServiceIdentity(ctx, req.AccountID, req.ProjectID, req.Product, req.CreatedBy)
		if err != nil {
			return nil, fmt.Errorf("failed to ensure service identity for product %s: %w", req.Product, err)
		}
		req.IdentityID = identity.ID
	}

	// The identity owns the authority ceiling this key is bound by, so it is
	// loaded before the policy is chosen — an unset CredentialPolicyID
	// inherits from it (#362).
	identity, err := s.identitySvc.GetIdentity(ctx, req.IdentityID, req.AccountID, req.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("failed to load identity %s: %w", req.IdentityID, err)
	}
	// A key for an approval channel needs a trusted caller
	// (approval_channel_write.go).
	if err := s.identitySvc.RequireTrustedCredentialWrite(ctx, identity); err != nil {
		return nil, err
	}
	// A key for an identity registered by another identity carries only
	// scopes that identity lists: its allowed_scopes always restricts, and
	// when empty lists none (domain.Identity.ScopeCeilingRestricts). Any
	// other identity's keys are checked at issuance only, as before.
	if identity.ParentIdentityID != "" {
		for _, sc := range req.Scopes {
			if !slices.Contains(identity.AllowedScopes, sc) {
				return nil, fmt.Errorf("%w: %q", ErrKeyScopeOutsideIdentityCeiling, sc)
			}
		}
	}

	// The identity's policy governs every key of the identity. A key stores
	// a policy only when it is given one of its own, narrower than its
	// identity's; a key that would store its identity's policy stores none,
	// so it follows the identity to whatever policy governs it later.
	// Issuance holds a key with a policy of its own to that policy and to its
	// identity's current one, so it never gets more than its identity.
	//
	// A named policy is loaded scoped to the caller's tenant, so a policy of
	// another tenant is not found (IDOR guard), and must be within the
	// identity's policy on every axis (scopes, TTL, grant types, delegation
	// depth, trust level, attestation), which gives a precise error here
	// rather than an opaque refusal at token issuance.
	identityPolicy, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve identity policy: %w", err)
	}
	policyID := keyOwnPolicyID(req.CredentialPolicyID, identityPolicy.ID)
	if policyID != "" {
		keyPolicy, err := s.credentialPolicySvc.GetPolicy(ctx, policyID, req.AccountID, req.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("credential policy %s: %w", policyID, err)
		}
		if err := s.credentialPolicySvc.EnforceSubset(keyPolicy, identityPolicy); err != nil {
			return nil, err
		}
	}

	rawKey, keyHash, displayPrefix, err := generateAPIKey(domain.APIKeyPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}

	env := "live"
	if req.Environment != "" {
		env = req.Environment
	}

	var expiresAt *time.Time
	if req.ExpiresInDays != nil && *req.ExpiresInDays > 0 {
		t := time.Now().AddDate(0, 0, *req.ExpiresInDays)
		expiresAt = &t
	}
	// ExpiresAt wins when both are supplied — callers using the absolute
	// form (time-bound authority flow) usually want the key to expire at
	// the same instant as its identity, not after a rounded N-day window.
	if req.ExpiresAt != nil {
		expiresAt = req.ExpiresAt
	}

	scopes := req.Scopes
	if scopes == nil {
		scopes = []string{}
	}

	metadata := req.Metadata
	if metadata == nil {
		metadata = json.RawMessage("{}")
	}

	sk := &domain.APIKey{
		ID:                 uuid.New().String(),
		Name:               req.Name,
		Description:        req.Description,
		KeyPrefix:          displayPrefix,
		KeyHash:            keyHash,
		KeyVersion:         1,
		AccountID:          req.AccountID,
		ProjectID:          req.ProjectID,
		IdentityID:         req.IdentityID,
		CreatedBy:          req.CreatedBy,
		CreatedActor:       middleware.GetCallerName(ctx),
		CredentialPolicyID: policyID,
		Product:            req.Product,
		Scopes:             scopes,
		Environment:        env,
		ExpiresAt:          expiresAt,
		State:              domain.APIKeyStateActive,
		Metadata:           metadata,
		ChannelTrusted:     TrustedApprovalChannelWrite(ctx),
	}

	if err := s.repo.Create(ctx, sk); err != nil {
		return nil, fmt.Errorf("failed to store API key: %w", err)
	}

	log.Info().
		Str("key_id", sk.ID).
		Str("account_id", sk.AccountID).
		Str("project_id", sk.ProjectID).
		Msg("API key created")

	return &CreateAPIKeyResponse{
		ID:          sk.ID,
		Name:        sk.Name,
		Description: sk.Description,
		FullKey:     rawKey,
		KeyPrefix:   displayPrefix,
		Environment: env,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
		CreatedAt:   sk.CreatedAt,
	}, nil
}

// ListExpiringSoon returns active API keys whose expires_at falls within
// now..now+within. Used by GET /expiring-soon.
func (s *APIKeyService) ListExpiringSoon(ctx context.Context, accountID, projectID string, now time.Time, within time.Duration) ([]*domain.APIKey, error) {
	return s.repo.ListExpiringSoon(ctx, accountID, projectID, now, within)
}

// KeyListPage is the page and limit ListKeys actually uses for a request's
// page and limit: page at least 1, limit 1-100 (20 when out of range).
func KeyListPage(page, limit int) (int, int) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	return page, limit
}

// ListKeys returns paginated API keys for an account/project, narrowed by f.
func (s *APIKeyService) ListKeys(ctx context.Context, accountID, projectID string, f domain.APIKeyListFilter, page, limit int) ([]*domain.APIKey, int, error) {
	page, limit = KeyListPage(page, limit)
	offset := (page - 1) * limit

	return s.repo.ListByAccountProject(ctx, accountID, projectID, f, limit, offset)
}

// GetKey returns an API key by ID, scoped to the given tenant. Cross-tenant
// IDs surface as not-found to prevent existence disclosure.
func (s *APIKeyService) GetKey(ctx context.Context, id, accountID, projectID string) (*domain.APIKey, error) {
	return s.repo.GetByID(ctx, id, accountID, projectID)
}

// RevokeKey revokes an API key by ID, scoped to the given tenant, and every
// live token issued from it (and delegated from those). Returns zero when
// there was nothing to revoke: the key is not in this tenant, or it and its
// tokens are already revoked. Callers that need to distinguish can probe
// GetKey first, but the common revoke-by-ID path treats both as a silent no-op
// to avoid leaking cross-tenant existence.
//
// If revoking the tokens fails, the key stays revoked; call again to retry
// them. A non-zero result means only that something was revoked.
func (s *APIKeyService) RevokeKey(ctx context.Context, id, accountID, projectID, revokedBy, reason string) (int64, error) {
	if revokedBy == "" {
		revokedBy = middleware.SystemCallerPrefix + "unattributed"
	}
	sk, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// A key created by a trusted approval-channel caller is revoked only by
	// one (approval_channel_write.go).
	if sk.ChannelTrusted && !TrustedApprovalChannelWrite(ctx) {
		return 0, ErrApprovalChannelWriteNotTrusted
	}
	// A caller that disconnects must not leave the key revoked and its tokens live.
	ctx = context.WithoutCancel(ctx)
	n, err := s.repo.Revoke(ctx, id, accountID, projectID, revokedBy, reason)
	if err != nil {
		return 0, err
	}
	tokens, err := s.credentialSvc.RevokeAllActiveForAPIKey(ctx, id, accountID, "api_key_revoked")
	if err != nil {
		return n, fmt.Errorf("the API key is revoked, but not the tokens issued from it: %w", err)
	}
	return max(n, tokens), nil
}

// revocationActor names who a bulk key revoke is recorded against: the
// request's caller (a human, or a system: worker that set itself), else the
// call site's system label.
func revocationActor(ctx context.Context, fallback string) string {
	if caller := middleware.GetCallerName(ctx); caller != "" {
		return caller
	}
	return middleware.SystemCallerPrefix + fallback
}

// keyOwnPolicyID is the credential policy a new key stores as its own, given
// the policy its creator named and the policy that governs its identity. A key
// that names no policy, or its identity's, stores none: it is governed by its
// identity's policy at each issuance, so it follows the identity when the
// identity moves to another policy. A copy would hold the key to the old
// policy after such a move.
func keyOwnPolicyID(requested, identityPolicyID string) string {
	if requested == "" || sameUUID(requested, identityPolicyID) {
		return ""
	}
	return requested
}

// generateAPIKey creates a cryptographically random API key with the given prefix.
// Format: <prefix>_<base64url(24 random bytes)>
func generateAPIKey(prefix string) (rawKey string, keyHash string, displayPrefix string, err error) {
	b := make([]byte, domain.APIKeyByteLength)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	rawKey = prefix + "_" + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(rawKey))
	keyHash = hex.EncodeToString(h[:])

	displayPrefix = rawKey
	if len(rawKey) > 16 {
		displayPrefix = rawKey[:16]
	}

	return rawKey, keyHash, displayPrefix, nil
}
