package service

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// ErrIdentityAlreadyExists is returned when (account_id, project_id, external_id) already exists.
var ErrIdentityAlreadyExists = errors.New("identity already exists")

// ErrExternalIDHeldByFirstContact refuses a discovered-identity ingest whose
// external_id an identity first contact registered holds. It is an
// ErrIdentityAlreadyExists.
var ErrExternalIDHeldByFirstContact = fmt.Errorf("%w: external_id belongs to an agent registered on first contact; "+
	"an inventory record names that agent only through metadata.issuer_binding", ErrIdentityAlreadyExists)

// ErrInvalidIdentityField marks caller-fixable input errors on identity writes
// (SPIFFE path segments, enums, public_key_pem). Maps to 400 at the HTTP boundary.
var ErrInvalidIdentityField = errors.New("invalid identity field")

// ErrIdentityNotFound is returned by lookup methods when no identity matches
// the supplied selector within the caller's tenant. Wraps sql.ErrNoRows from
// the store layer so handlers can errors.Is and map to 404 without coupling
// to the database driver.
var ErrIdentityNotFound = errors.New("identity not found")

// IdentityService handles identity lifecycle operations.
type IdentityService struct {
	repo          *postgres.IdentityRepository
	policySvc     *CredentialPolicyService
	apiKeyRepo    *postgres.APIKeyRepository
	credentialSvc *CredentialService
	signalSvc     *SignalService
	wimseDomain   string
	// treeLimits bound registration trees (SetTreeLimits).
	treeLimits postgres.TreeLimits
	// reserved are the deployer's reserved scopes, which never pass to a
	// child identity (SetReservedScopes). Nil-safe.
	reserved *ReservedScopes
	// keyCopies rewrites the copy of an identity's key held by the OAuth
	// clients that authenticate with that key, in the transaction that
	// changes it (SetIdentityKeyCopies). Nil leaves the copies as they are;
	// such a client is still verified against the identity's current key.
	keyCopies identityKeyCopies
	// profile decides which key algorithms are accepted (SetCryptoProfile).
	profile jwtalg.Profile
}

// identityKeyCopies rewrites the copy of an identity's public key held by the
// OAuth clients that authenticate with it (*postgres.OAuthClientRepository).
type identityKeyCopies interface {
	SyncIdentityKeyCopies(ctx context.Context, identityID string, jwks json.RawMessage) (int64, error)
}

// SetIdentityKeyCopies wires the store that rewrites, with every change of an
// identity's public key, the copy of the key held by the OAuth clients that
// authenticate with it.
func (s *IdentityService) SetIdentityKeyCopies(c identityKeyCopies) {
	s.keyCopies = c
}

// updateWithKey runs write, which stores identity's public key as the caller
// set it, and in the same transaction rewrites the copy of that key held by
// the OAuth clients that authenticate with it, so no client row is left
// holding a key the identity no longer has. A ctx that carries a transaction
// is joined.
func (s *IdentityService) updateWithKey(ctx context.Context, identity *domain.Identity, write func(ctx context.Context) error) error {
	if s.keyCopies == nil {
		return write(ctx)
	}
	jwks, err := identityJWKS(identity)
	if err != nil {
		// The key was validated before it was set, so this is not the caller's.
		return fmt.Errorf("render the identity's public key as a JWK Set: %w", err)
	}
	return s.repo.RunInTx(ctx, func(ctx context.Context) error {
		if err := write(ctx); err != nil {
			return err
		}
		if _, err := s.keyCopies.SyncIdentityKeyCopies(ctx, identity.ID, jwks); err != nil {
			return err
		}
		return nil
	})
}

// NewIdentityService creates a new IdentityService. policySvc must be non-nil —
// every identity is assigned the tenant's default credential policy at
// registration time if the caller does not choose a specific one, so the
// service cannot function without a policy resolver.
//
// apiKeyRepo, credentialSvc, and signalSvc are required because status
// transitions to "deactivated" (and identity deletion) must sweep linked API
// keys, cascade-revoke active credentials, and emit a retirement CAE signal.
// Centralizing that cleanup here ensures every path that deactivates or
// deletes an identity runs the sweep — not just the dedicated agent endpoint.
func NewIdentityService(
	repo *postgres.IdentityRepository,
	policySvc *CredentialPolicyService,
	apiKeyRepo *postgres.APIKeyRepository,
	credentialSvc *CredentialService,
	signalSvc *SignalService,
	wimseDomain string,
) *IdentityService {
	return &IdentityService{
		repo:          repo,
		policySvc:     policySvc,
		apiKeyRepo:    apiKeyRepo,
		credentialSvc: credentialSvc,
		signalSvc:     signalSvc,
		wimseDomain:   wimseDomain,
		treeLimits:    TreeLimits{}.resolved(),
	}
}

// invalidPublicKeyPEM is the caller-facing prefix for every public_key_pem
// rejection; the specific reason follows it.
const invalidPublicKeyPEM = "invalid public_key_pem: must be a PEM-encoded P-256, P-384, RSA (3072 bits or more), ML-DSA-65 or ML-DSA-87 public key"

// mldsaAlgs maps each ML-DSA parameter set (FIPS 204) an agent or client key
// may use to its JWS algorithm (RFC 9964).
var mldsaAlgs = map[mldsa.Parameters]jwa.SignatureAlgorithm{
	mldsa.MLDSA65(): jwa.MLDSA65(),
	mldsa.MLDSA87(): jwa.MLDSA87(),
}

func isMLDSA(alg jwa.SignatureAlgorithm) bool {
	return alg == jwa.MLDSA65() || alg == jwa.MLDSA87()
}

// parseAgentPublicKeyPEM parses the public key an identity signs its
// assertions and key proofs with, and returns the one algorithm that key
// verifies. The algorithm follows from the key, never from a token's header.
func parseAgentPublicKeyPEM(keyPEM string) (crypto.PublicKey, jwa.SignatureAlgorithm, error) {
	var none jwa.SignatureAlgorithm
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, none, errors.New("no PEM block found")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		// The asn1 detail is noise to a caller; the shape that failed is not.
		return nil, none, errors.New("PEM body is not a DER-encoded SPKI public key")
	}
	switch pub := parsed.(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return pub, jwa.ES256(), nil
		case elliptic.P384():
			return pub, jwa.ES384(), nil
		}
		return nil, none, fmt.Errorf("curve is %s, want P-256 or P-384", pub.Curve.Params().Name)
	case *rsa.PublicKey:
		if !domain.AgentRSAKeySizeOK(pub) {
			return nil, none, fmt.Errorf("RSA key is %d bits, want %d to %d", pub.N.BitLen(), domain.MinAgentRSAKeyBits, domain.MaxAgentRSAKeyBits)
		}
		return pub, jwa.RS256(), nil
	case *mldsa.PublicKey:
		alg, ok := mldsaAlgs[pub.Parameters()]
		if !ok {
			return nil, none, fmt.Errorf("key is %s, want ML-DSA-65 or ML-DSA-87", pub.Parameters())
		}
		return pub, alg, nil
	}
	return nil, none, fmt.Errorf("key type is %s, want ECDSA, RSA or ML-DSA", publicKeyKind(parsed))
}

// SetCryptoProfile makes the service refuse a public key outside p. Set from
// keys.crypto_profile.
func (s *IdentityService) SetCryptoProfile(p jwtalg.Profile) { s.profile = p }

// checkPublicKeyPEM is validateAgentPublicKeyPEM plus the server's own rule.
func (s *IdentityService) checkPublicKeyPEM(keyPEM string) error {
	if err := validateAgentPublicKeyPEM(keyPEM); err != nil || keyPEM == "" {
		return err
	}
	_, alg, err := parseAgentPublicKeyPEM(keyPEM)
	if err == nil {
		err = checkKeyAlg(s.profile, alg)
	}
	if err != nil {
		return fmt.Errorf("%w: public_key_pem: %w", ErrInvalidIdentityField, err)
	}
	return nil
}

// validateAgentPublicKeyPEM checks a public_key_pem a caller submits. Empty is
// valid (the field is optional). Every rejection wraps ErrInvalidIdentityField
// so handlers answer 400, not 500.
func validateAgentPublicKeyPEM(keyPEM string) error {
	if keyPEM == "" {
		return nil
	}
	if block, _ := pem.Decode([]byte(keyPEM)); block != nil && block.Type != "PUBLIC KEY" {
		return fmt.Errorf("%w: %s: PEM block type is %q, want \"PUBLIC KEY\"", ErrInvalidIdentityField, invalidPublicKeyPEM, block.Type)
	}
	if _, _, err := parseAgentPublicKeyPEM(keyPEM); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidIdentityField, invalidPublicKeyPEM, err)
	}
	return nil
}

// publicKeyKind names a parsed public key of an unsupported type for an error
// message.
func publicKeyKind(pub any) string {
	if _, ok := pub.(ed25519.PublicKey); ok {
		return "Ed25519"
	}
	return fmt.Sprintf("%T", pub)
}

// RegisterIdentityRequest holds parameters for identity registration.
type RegisterIdentityRequest struct {
	AccountID    string
	ProjectID    string
	ExternalID   string
	Name         string
	TrustLevel   domain.TrustLevel
	IdentityType domain.IdentityType
	SubType      domain.SubType
	// Origin is the provenance discriminator. Empty defaults to `native`. When
	// external (a discovery ecosystem like `okta`), the identity is created in
	// the `discovered` state and OwnerUserID is OPTIONAL — ownerless is the
	// posture signal discovery exists to surface, not a validation error
	// (identity-lifecycle.md "Ownership: relaxed for discovered only").
	Origin domain.Origin
	// SourceID identifies the discovery source instance (connector) for a
	// discovered identity, so a sync can prune only its own rows. Empty for
	// native identities.
	SourceID      string
	OwnerUserID   string
	AllowedScopes []string // The identity's absolute scope ceiling (docs/scope-ceilings.md).
	PublicKeyPEM  string
	Framework     string
	Version       string
	Publisher     string
	Description   string
	Capabilities  json.RawMessage
	Labels        json.RawMessage
	Metadata      json.RawMessage
	CreatedBy     string
	// CredentialPolicyID is the identity policy — the authority ceiling for
	// every credential this identity can hold. If empty, the tenant's default
	// policy is assigned. Must exist within the caller's tenant; cross-tenant
	// IDs are rejected with ErrPolicyNotFound.
	CredentialPolicyID string
	// Risk + assurance classification (CoSAI §3.2 / NIST SP 800-63).
	// Empty strings are valid and mean "unclassified."
	CapabilityTier string
	RiskTier       string
	IAL            string
	// ExpiresAt time-bounds the grant of authority. Nil means "no expiry"
	// (historical default). When set, the cleanup worker deactivates the
	// identity past this time and IssueCredential fail-closes on it.
	ExpiresAt *time.Time

	// firstContact admits the reserved first_contact origin. Set only by
	// first-contact registration, so no API caller can claim that origin.
	firstContact bool
	// adopted creates the external-origin identity active (adopted) rather
	// than discovered. First contact sets it under an issuer row whose
	// standing mapping is the adoption; it needs an owner.
	adopted bool
	// RegisteredBy is the identity the registration request was authenticated
	// as, acting as itself. Handlers set it from CallerIdentityFromContext and
	// from nowhere else; it is nil when the caller is not an identity, and on
	// internal paths (discovery ingest, service-identity provisioning). When
	// set, the new identity becomes its child (docs/identity-tree.md): it
	// records the caller as its parent, takes the caller's owner and, for any
	// of allowed_scopes and credential_policy_id the request leaves empty, what
	// the caller holds, and may hold no scope, policy, trust level or lifetime
	// beyond the caller's and its token's.
	RegisteredBy *CallerIdentity
}

// defaultTrustLevel is the trust level an identity is registered with when
// the request names none.
const defaultTrustLevel = domain.TrustLevelUnverified

// RegisterIdentity creates a new identity with a WIMSE URI.
//
// Origin drives two things: a `native` identity is created `active` and MUST
// have an owner; an external-origin (discovered) identity is created in the
// `discovered` state — credential-less, not usable, owner OPTIONAL — until it
// is adopted (identity-lifecycle.md). The discovery service reaches this path
// through UpsertDiscoveredIdentity (idempotent on external_id), not directly.
//
// With RegisteredBy set the identity is registered as the caller's child; see
// the field.
func (s *IdentityService) RegisterIdentity(ctx context.Context, req RegisterIdentityRequest) (*domain.Identity, error) {
	// A child takes its owner, and any ceiling the request leaves empty, from
	// its parent. Resolved first, so what is inherited passes the same checks
	// below as a value the request named.
	var parent *treeBound
	rowNamed := len(req.AllowedScopes) > 0
	policyNamed := req.CredentialPolicyID != ""
	if req.RegisteredBy != nil {
		p, err := s.resolveCaller(ctx, *req.RegisteredBy, req.AccountID, req.ProjectID)
		if err != nil {
			return nil, err
		}
		if p.identity.OwnerUserID == "" {
			return nil, fmt.Errorf("%w: the calling identity has no owner_user_id for its children to inherit", ErrParentIdentityRefused)
		}
		parent = p
		req.OwnerUserID = p.identity.OwnerUserID
		req.CreatedBy = childCreatedBy(p.identity)
		// A child is no more trusted than its parent.
		level, err := childTrustLevel(req.TrustLevel, defaultTrustLevel, p.identity.TrustLevel)
		if err != nil {
			return nil, err
		}
		req.TrustLevel = level
		if rowNamed {
			if err := s.refuseReserved("allowed_scopes", req.AllowedScopes); err != nil {
				return nil, err
			}
		} else {
			// What both the parent's ceiling and its token allow. Nothing
			// is a valid answer: a child's empty allowed_scopes means it
			// holds no scope (domain.Identity.ListsNoScope), so a caller
			// whose token holds none can still register children.
			req.AllowedScopes = s.inheritedScopes(p)
		}
		// A child that names no policy inherits the narrower of the
		// caller's own and its presented API key's; naming that one is the
		// same as inheriting it. Any other named policy must be within both
		// (checkBoundCeilings below).
		switch {
		case policyNamed && p.inherits(req.CredentialPolicyID):
			policyNamed = false
		case !policyNamed && p.inherit == nil:
			return nil, fmt.Errorf("%w: %w: neither the calling identity's credential policy %q nor its API key's %q is within the other; name a credential policy within both",
				ErrInvalidIdentityField, ErrExceedsParentPolicy, p.identityPolicy.Name, p.policy.Name)
		case !policyNamed:
			req.CredentialPolicyID = p.inherit.ID
		}
		// A child outlives neither its parent, nor any identity above it,
		// nor the API key its parent presented. Naming no expiry takes the
		// earliest of those.
		if req.ExpiresAt == nil && p.expiryCap != nil {
			capped := *p.expiryCap
			req.ExpiresAt = &capped
		}
		if err := checkExpiry(p, req.ExpiresAt); err != nil {
			return nil, err
		}
	}

	// Approval-channel grants need a trusted caller (approval_channel_write.go).
	if err := requireTrustedApprovalChannelWrite(ctx, req.SubType); err != nil {
		return nil, err
	}
	if req.Origin == "" {
		req.Origin = domain.OriginNative
	}
	if !domain.ValidOrigin(string(req.Origin)) {
		return nil, fmt.Errorf("%w: invalid origin: %q (allowed: a lowercase identifier, e.g. native, okta, entra)", ErrInvalidIdentityField, req.Origin)
	}
	if req.Origin == domain.OriginFirstContact && !req.firstContact {
		return nil, errFirstContactOriginReserved
	}
	if reservedFirstContactExternalID(req.ExternalID) && !req.firstContact {
		return nil, errFirstContactExternalIDReserved
	}
	discovered := req.Origin.IsExternal()

	// Ownership is mandatory for native identities and relaxed for discovered
	// (ownerless is the posture signal). It becomes mandatory again at adoption
	// (discovered → pending/active), enforced in UpdateIdentity.
	// A missing owner is the caller's to fix: wrapped as ErrInvalidIdentityField
	// so the handlers answer 400, not 500. A child whose parent has no owner
	// is refused earlier, as ErrParentIdentityRefused (403).
	if (!discovered || req.adopted) && req.OwnerUserID == "" {
		return nil, fmt.Errorf("%w: owner_user_id is required", ErrInvalidIdentityField)
	}

	// A discovered identity is pre-authoritative; a native one is active on
	// registration (the historical default).
	initialStatus := domain.IdentityStatusActive
	if discovered && !req.adopted {
		initialStatus = domain.IdentityStatusDiscovered
	}
	var adoptedAt *time.Time
	if discovered && req.adopted {
		now := time.Now()
		adoptedAt = &now
	}

	if req.TrustLevel == "" {
		req.TrustLevel = defaultTrustLevel
	}
	if req.IdentityType == "" {
		req.IdentityType = domain.IdentityTypeAgent
	}
	if !req.IdentityType.Valid() {
		return nil, fmt.Errorf("invalid identity_type: %s", req.IdentityType)
	}
	// Anything that lands in the WIMSE URI path needs to be SPIFFE-clean —
	// otherwise we mint URIs strict verifiers reject, and a "/" in any of
	// these fields silently shifts the path layout when parsed back out.
	for _, f := range []struct{ name, value string }{
		{"account_id", req.AccountID},
		{"project_id", req.ProjectID},
		{"external_id", req.ExternalID},
		{"identity_type", string(req.IdentityType)},
	} {
		if err := domain.ValidateSPIFFEPathSegment(f.name, f.value); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidIdentityField, err)
		}
	}
	if req.SubType == "" && req.IdentityType == domain.IdentityTypeAgent {
		req.SubType = domain.SubTypeToolAgent
	}
	if !req.SubType.ValidForIdentityType(req.IdentityType) {
		return nil, fmt.Errorf("%w: invalid sub_type %q for identity_type %q", ErrInvalidIdentityField, req.SubType, req.IdentityType)
	}
	if req.AllowedScopes == nil {
		req.AllowedScopes = []string{}
	}
	if req.Capabilities == nil {
		req.Capabilities = json.RawMessage("[]")
	}
	if req.Labels == nil {
		req.Labels = json.RawMessage("{}")
	}
	if req.Metadata == nil {
		req.Metadata = json.RawMessage("{}")
	}
	if err := s.checkPublicKeyPEM(req.PublicKeyPEM); err != nil {
		return nil, err
	}
	if !domain.ValidCapabilityTier(req.CapabilityTier) {
		return nil, fmt.Errorf("%w: invalid capability_tier: %q (allowed: low, high, or empty)", ErrInvalidIdentityField, req.CapabilityTier)
	}
	if !domain.ValidRiskTier(req.RiskTier) {
		return nil, fmt.Errorf("%w: invalid risk_tier: %q (allowed: low, high, or empty)", ErrInvalidIdentityField, req.RiskTier)
	}
	if !domain.ValidIAL(req.IAL) {
		return nil, fmt.Errorf("%w: invalid ial: %q (allowed: ial1, ial2, ial3, or empty)", ErrInvalidIdentityField, req.IAL)
	}

	// Resolve the identity policy: a caller-supplied policy ID must be
	// tenant-scoped (IDOR guard via GetPolicy). When absent, assign the
	// tenant's default policy so every identity has a non-null authority
	// ceiling from the moment it is created.
	policyID, err := s.resolveIdentityPolicyID(ctx, req.AccountID, req.ProjectID, req.CredentialPolicyID)
	if err != nil {
		return nil, err
	}

	// A child may hold no scope, and no policy, its parent or the parent's
	// token cannot (docs/identity-tree.md).
	parentID := ""
	if parent != nil {
		childPolicy, err := s.policySvc.GetPolicy(ctx, policyID, req.AccountID, req.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("credential policy %s: %w", policyID, err)
		}
		if policyNamed {
			if err := s.refuseReserved(fmt.Sprintf("credential policy %q", childPolicy.Name), append(slices.Clone(childPolicy.AllowedScopes), childPolicy.UserGrantScopes...)); err != nil {
				return nil, err
			}
		}
		if err := s.checkBoundCeilings(parent, childLayers(req.AllowedScopes, childPolicy), rowNamed, policyNamed); err != nil {
			return nil, err
		}
		parentID = parent.identity.ID
	}

	wimseURI, err := domain.BuildWIMSEURI(s.wimseDomain, req.AccountID, req.ProjectID, req.IdentityType, req.ExternalID)
	if err != nil {
		return nil, err
	}

	identity := &domain.Identity{
		ID:                 uuid.New().String(),
		AccountID:          req.AccountID,
		ProjectID:          req.ProjectID,
		ExternalID:         req.ExternalID,
		Name:               req.Name,
		WIMSEURI:           wimseURI,
		IdentityType:       req.IdentityType,
		SubType:            req.SubType,
		TrustLevel:         req.TrustLevel,
		Status:             initialStatus,
		Origin:             req.Origin,
		SourceID:           req.SourceID,
		ParentIdentityID:   parentID,
		OwnerUserID:        req.OwnerUserID,
		CredentialPolicyID: policyID,
		AllowedScopes:      req.AllowedScopes,
		PublicKeyPEM:       req.PublicKeyPEM,
		// The register gate above already refused an untrusted approval
		// channel, so only the mark itself is recorded here.
		PublicKeyChannelTrusted: req.PublicKeyPEM != "" && TrustedApprovalChannelWrite(ctx),
		Framework:               req.Framework,
		Version:                 req.Version,
		Publisher:               req.Publisher,
		Description:             req.Description,
		Capabilities:            req.Capabilities,
		Labels:                  req.Labels,
		Metadata:                req.Metadata,
		CapabilityTier:          req.CapabilityTier,
		RiskTier:                req.RiskTier,
		IAL:                     req.IAL,
		ExpiresAt:               req.ExpiresAt,
		AdoptedAt:               adoptedAt,
		CreatedBy:               req.CreatedBy,
		CreatedAt:               time.Now(),
		UpdatedAt:               time.Now(),
	}

	create := s.repo.Create
	if parentID != "" {
		// Inserted under locks on the parent and every identity above it, so
		// a concurrent deactivation of any of them either refuses this insert
		// or reaches the new child when it walks its descendants. The tree
		// limits are checked under the same locks.
		create = func(ctx context.Context, identity *domain.Identity) error {
			return s.repo.CreateUnderParent(ctx, identity, s.treeLimits)
		}
	}
	if err := create(ctx, identity); err != nil {
		if errors.Is(err, postgres.ErrParentNotActive) || errors.Is(err, postgres.ErrTreeTooDeep) || errors.Is(err, postgres.ErrTooManyChildren) {
			return nil, treeStoreError(err)
		}
		if isDuplicateKeyError(err) {
			// Distinguish a collision with a DEACTIVATED (soft-deleted) identity
			// — which is actionable via reactivation — from a live duplicate.
			// Best-effort: if the lookup fails, fall back to the generic error.
			if existing, gerr := s.repo.GetByExternalID(ctx, req.ExternalID, req.AccountID, req.ProjectID); gerr == nil &&
				existing != nil && existing.Status == domain.IdentityStatusDeactivated {
				return nil, &IdentityDeactivatedConflictError{ExternalID: req.ExternalID, ExistingID: existing.ID}
			}

			return nil, ErrIdentityAlreadyExists
		}
		return nil, fmt.Errorf("failed to register identity: %w", err)
	}

	log.Info().
		Str("identity_id", identity.ID).
		Str("external_id", req.ExternalID).
		Str("identity_type", string(req.IdentityType)).
		Str("sub_type", string(req.SubType)).
		Str("wimse_uri", identity.WIMSEURI).
		Str("parent_identity_id", identity.ParentIdentityID).
		Msg("Identity registered")

	return identity, nil
}

// DiscoveredIdentityRequest is the ingestion payload from a discovery connector
// — the descriptive fields enumerated from an external IdP. Owner is OPTIONAL
// (ownerless is the discovery posture signal). Origin MUST be external.
type DiscoveredIdentityRequest struct {
	AccountID    string
	ProjectID    string
	ExternalID   string // the IdP object id — the reconciliation key
	Origin       domain.Origin
	SourceID     string // the discovery source instance (connector) — enables source-scoped pruning
	Name         string
	IdentityType domain.IdentityType
	SubType      domain.SubType
	TrustLevel   domain.TrustLevel
	OwnerUserID  string // optional
	// OwnerResolved attests that the connector DEFINITIVELY computed owner
	// attribution this sync: it verified the IdP-asserted owner
	// against the tenant human directory and OwnerUserID/TrustLevel carry the
	// result — including an empty owner (verification failed or the agent is
	// ownerless). Only with this attestation does a reconcile apply owner and
	// trust to a still-discovered row, declaratively; without it (default, and
	// whenever the directory was unreachable) the prior attribution is
	// preserved, so a resolve outage never flaps verification state.
	OwnerResolved bool
	// OwnerOverridesAdoption lets a resolved, non-empty OwnerUserID replace
	// the owner of a pending or active row this SourceID holds (owner only,
	// never cleared). It needs the trusted owner path (WithTrustedOwnerWrite).
	OwnerOverridesAdoption bool
	Framework              string
	Version                string
	Publisher              string
	Description            string
	Capabilities           json.RawMessage
	Labels                 json.RawMessage
	Metadata               json.RawMessage
	CreatedBy              string
}

// UpsertDiscoveredIdentity idempotently ingests an identity observed in an
// external IdP. It is the discovery service's write path into the one identity
// registry (see docs/identity-lifecycle.md, "Reconciliation is structural"):
// keyed on (account_id, origin, external_id) across every project of the
// account (ADR 0009 Amendment 2 (a)), a re-sync reconciles to the SAME rows
// rather than creating a duplicate or 409ing.
//
//   - adopted anywhere in the account (any row not `discovered`) → every such
//     row is refreshed, and the discovered one too if there is one; nothing
//     is created. The latest adopted row is returned.
//   - discovered somewhere in the account → that row is refreshed where it is.
//   - otherwise today's per-project lookup by external_id, then an agent first
//     contact registered for the same subject anywhere in the account.
//   - new agent                    → create in the `discovered` state, in the
//     request's project.
//   - existing (still discovered)  → refresh the connector-sourced descriptive
//     fields; lifecycle untouched.
//   - existing (already adopted or dismissed) → refresh only non-authoritative
//     descriptive fields and NEVER regress status / owner / policy. The agent
//     EMA/ID-JAG reconnects onto this same row; a deliberately dismissed row is
//     not silently resurrected.
//
// Returns the resulting identity and whether it was newly created.
func (s *IdentityService) UpsertDiscoveredIdentity(ctx context.Context, req DiscoveredIdentityRequest) (*domain.Identity, bool, error) {
	// Approval-channel grants need a trusted caller (approval_channel_write.go).
	if err := requireTrustedApprovalChannelWrite(ctx, req.SubType); err != nil {
		return nil, false, err
	}
	// Refused before any row is read, so no row of the agent is half written.
	if req.OwnerOverridesAdoption {
		if _, byIdentity := CallerIdentityFromContext(ctx); byIdentity || !TrustedOwnerWrite(ctx) {
			return nil, false, ErrOwnerWriteNotTrusted
		}
	}
	if !req.Origin.IsExternal() {
		return nil, false, fmt.Errorf("%w: a discovered identity requires an external origin (got %q)", ErrInvalidIdentityField, req.Origin)
	}
	// Validate shape here too (not only in RegisterIdentity), so a malformed
	// origin is rejected on the reconcile path and in a bulk batch, not just on
	// first create.
	if !domain.ValidOrigin(string(req.Origin)) {
		return nil, false, fmt.Errorf("%w: invalid origin: %q", ErrInvalidIdentityField, req.Origin)
	}
	if req.Origin == domain.OriginFirstContact {
		return nil, false, errFirstContactOriginReserved
	}
	// Before the external_id lookup: an inventory record never names a
	// first-contact identity by its external_id, only by issuer_binding.
	if reservedFirstContactExternalID(req.ExternalID) {
		return nil, false, errFirstContactExternalIDReserved
	}
	// The discovery path can only carry trust it can EARN: unverified or
	// verified_third_party (directory verification). first_party
	// is reserved for natively-registered identities, and anything else is a
	// caller bug that must not be written — this guard is the single entry
	// point for both the create and reconcile paths, so the attested
	// declarative apply downstream never sees an unvalidated value.
	switch req.TrustLevel {
	case "", domain.TrustLevelUnverified, domain.TrustLevelVerifiedThirdParty:
	case domain.TrustLevelFirstParty:
		return nil, false, fmt.Errorf("%w: a discovered identity cannot be first_party", ErrInvalidIdentityField)
	default:
		return nil, false, fmt.Errorf("%w: invalid trust_level for a discovered identity: %q", ErrInvalidIdentityField, req.TrustLevel)
	}

	for attempt := 1; ; attempt++ {
		identity, created, err := s.upsertDiscoveredOnce(ctx, req)
		if errors.Is(err, errDiscoveredRetry) {
			if attempt < maxDiscoveredAttempts {
				continue
			}
			return nil, false, fmt.Errorf("%w: concurrent writes to external_id %q", ErrIdentityChanged, req.ExternalID)
		}
		return identity, created, err
	}
}

// upsertDiscoveredOnce is one lookup-then-write of UpsertDiscoveredIdentity.
// It returns errDiscoveredRetry when a concurrent write moved or created a
// row of the agent between its lookup and its write.
func (s *IdentityService) upsertDiscoveredOnce(ctx context.Context, req DiscoveredIdentityRequest) (*domain.Identity, bool, error) {
	// (a) steps 1-2: the agent anywhere in the account, by (origin,
	// external_id). A native row never matches: its origin differs.
	if identity, found, err := s.reconcileAcrossAccount(ctx, req); err != nil || found {
		return identity, false, err
	}
	// (a) step 3: today's lookup by external_id in the request's project (any
	// origin, so a native collision is still refused and an inventory record
	// of another origin still merges), then an agent first contact already
	// registered for the same runtime subject, anywhere in the account.
	if existing, err := s.inventoryByExternalID(ctx, req); err != nil {
		return nil, false, err
	} else if existing != nil {
		return s.reconcileOne(ctx, existing, req)
	}
	if existing, err := s.firstContactMatch(ctx, req); err != nil {
		return nil, false, err
	} else if existing != nil {
		return s.reconcileOne(ctx, existing, req)
	}

	// (a) step 4: create in the request's project. An ingest never claims a
	// standing adoption that did not happen.
	ingested := &domain.Identity{Labels: req.Labels, Metadata: req.Metadata}
	keepStandingAdoptionMarkers(ingested, nil, nil)
	identity, err := s.RegisterIdentity(ctx, RegisterIdentityRequest{
		AccountID:    req.AccountID,
		ProjectID:    req.ProjectID,
		ExternalID:   req.ExternalID,
		Name:         req.Name,
		TrustLevel:   req.TrustLevel,
		IdentityType: req.IdentityType,
		SubType:      req.SubType,
		Origin:       req.Origin,
		SourceID:     req.SourceID,
		OwnerUserID:  req.OwnerUserID,
		Framework:    req.Framework,
		Version:      req.Version,
		Publisher:    req.Publisher,
		Description:  req.Description,
		Capabilities: req.Capabilities,
		Labels:       ingested.Labels,
		Metadata:     ingested.Metadata,
		CreatedBy:    req.CreatedBy,
	})
	if err != nil {
		// A concurrent sync may have created the row (in this project, or a
		// discovered row of the agent in another: the one-discovered-row
		// index) between the lookup and Create. Fold any "already exists"
		// signal back into the lookup so the upsert stays idempotent under
		// races. Only a genuine "no row" result lets the original conflict
		// error through; an operational DB failure surfaces as-is.
		var deactErr *IdentityDeactivatedConflictError
		if errors.Is(err, ErrIdentityAlreadyExists) || errors.As(err, &deactErr) {
			rows, gerr := s.repo.ListByOriginExternalIDInAccount(ctx, req.AccountID, req.Origin, req.ExternalID)
			if gerr != nil {
				return nil, false, gerr
			}
			existing, gerr := s.inventoryByExternalID(ctx, req)
			if gerr != nil {
				return nil, false, gerr
			}
			if len(rows) > 0 || existing != nil {
				return nil, false, errDiscoveredRetry
			}
		}
		return nil, false, err
	}
	return identity, true, nil
}

// reconcileOne reconciles one row found by the fallback lookups, asking for
// another lookup when a concurrent write changed it first.
func (s *IdentityService) reconcileOne(ctx context.Context, identity *domain.Identity, req DiscoveredIdentityRequest) (*domain.Identity, bool, error) {
	reconciled, created, err := s.reconcileDiscovered(ctx, identity, req)
	if errors.Is(err, ErrIdentityChanged) {
		return nil, false, errDiscoveredRetry
	}
	return reconciled, created, err
}

// inventoryByExternalID returns the identity a discovered-identity ingest
// reconciles into by its external_id, or nil when none has it. An identity
// first contact registered is never one, whatever its external_id: an
// inventory record whose id equals an agent's subject key (an IdP app the
// agent uses as its OAuth client, say) is another record, and reaches a
// first-contact identity only through its issuer_binding metadata. First
// contact keeps its external_ids in a reserved namespace for that, but an
// identity registered before the namespace existed holds the bare subject
// key; the ingest is then refused as a conflict, as for any external_id
// another identity holds, instead of being merged into the agent.
func (s *IdentityService) inventoryByExternalID(ctx context.Context, req DiscoveredIdentityRequest) (*domain.Identity, error) {
	existing, err := s.repo.GetByExternalID(ctx, req.ExternalID, req.AccountID, req.ProjectID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if existing.Origin == domain.OriginFirstContact {
		return nil, ErrExternalIDHeldByFirstContact
	}
	return existing, nil
}

// applyDiscoveredOwnerAttribution applies a connector's verified owner
// attribution to a still-discovered row. Declarative on
// purpose: with the OwnerResolved attestation, OwnerUserID and TrustLevel are
// the definitive result of directory verification — including an empty owner
// (verification failed, or the agent is ownerless) — and an empty trust level
// normalizes to unverified so a cleared verification can never leave a stale
// verified_third_party behind. Rows past `discovered` (adoption assigned the
// accountable human) and requests without the attestation (resolve outage)
// are untouched (applyAdoptedOwnerOverride is the one exception).
func applyDiscoveredOwnerAttribution(identity *domain.Identity, req DiscoveredIdentityRequest) {
	if !req.OwnerResolved || identity.Status != domain.IdentityStatusDiscovered {
		return
	}

	identity.OwnerUserID = req.OwnerUserID

	identity.TrustLevel = req.TrustLevel
	if identity.TrustLevel == "" {
		identity.TrustLevel = domain.TrustLevelUnverified
	}
}

// applyAdoptedOwnerOverride sets a verified, non-empty owner on a pending or
// active row when the request asks (OwnerOverridesAdoption), only for the
// connector that holds the row's source_id. Owner only, never cleared.
func applyAdoptedOwnerOverride(identity *domain.Identity, req DiscoveredIdentityRequest) {
	adopted := identity.Status == domain.IdentityStatusPending || identity.Status == domain.IdentityStatusActive
	if !req.OwnerOverridesAdoption || !req.OwnerResolved || !adopted || req.OwnerUserID == "" ||
		req.SourceID == "" || identity.SourceID != req.SourceID || req.OwnerUserID == identity.OwnerUserID {
		return
	}
	log.Info().Str("identity_id", identity.ID).Str("origin", string(req.Origin)).
		Msg("discovery set the owner of an adopted identity from its verified creator")
	identity.OwnerUserID = req.OwnerUserID
}

// reconcileDiscovered refreshes the connector-sourced descriptive fields on an
// existing row without touching lifecycle, ownership, policy, or origin. Only
// non-empty inputs overwrite, so a connector that omits a field leaves the
// curated value intact. Returns (identity, created=false).
//
// One deliberate exception: when the request carries the
// OwnerResolved attestation AND the row is still in the `discovered` state,
// owner_user_id and trust_level are applied DECLARATIVELY — including clearing
// them — because pre-adoption those fields are connector-owned (the verified
// link to the tenant directory). The instant a row leaves `discovered`
// (adoption assigns the accountable human), connector syncs stop touching
// ownership and trust entirely.
//
// A native-origin row that happens to share this external_id is a genuine
// collision, not the same agent: discovery must never mutate a natively-managed
// identity, so we reject rather than clobber. A row that began as discovered
// keeps its external origin even after adoption/activation (origin is immutable
// provenance), so the EMA/ID-JAG reconnect still lands here.
func (s *IdentityService) reconcileDiscovered(ctx context.Context, identity *domain.Identity, req DiscoveredIdentityRequest) (*domain.Identity, bool, error) {
	if !identity.Origin.IsExternal() {
		return nil, false, fmt.Errorf("%w: external_id %q already belongs to a native identity", ErrIdentityAlreadyExists, identity.ExternalID)
	}
	// Discovery never modifies an approval channel: its configuration
	// (metadata included) is managed only through trusted writes. The row is
	// returned unchanged.
	if IsApprovalChannel(identity) {
		log.Info().
			Str("identity_id", identity.ID).
			Str("external_id", identity.ExternalID).
			Str("origin", string(req.Origin)).
			Msg("discovery reconcile skipped an approval-channel identity")
		return identity, false, nil
	}
	// The write below goes through only if the row is still not an approval
	// channel (the sub_type read here): a concurrent trusted write that made
	// it one wins, and the ingest retries and then skips it.
	priorSubType := identity.SubType
	// The write sends only the columns this sync changes, so an operator's
	// concurrent edit of any other field, or a release of the row's source,
	// is kept (IdentityUpdate.Prior).
	prior := postgres.SnapshotIdentity(identity)
	applyDiscoveredOwnerAttribution(identity, req)
	// Adopt a source_id only when the row doesn't already have one (e.g. it was
	// ingested manually first, then a connector picked it up). Never overwrite a
	// non-empty source_id, so one connector can't claim another's row.
	// Before the source_id fill: only the connector already holding the row
	// may set its owner.
	applyAdoptedOwnerOverride(identity, req)
	if identity.SourceID == "" && req.SourceID != "" {
		identity.SourceID = req.SourceID
	}
	if req.Name != "" {
		identity.Name = req.Name
	}
	if req.Description != "" {
		identity.Description = req.Description
	}
	if req.Framework != "" {
		identity.Framework = req.Framework
	}
	if req.Publisher != "" {
		identity.Publisher = req.Publisher
	}
	if req.Version != "" {
		identity.Version = req.Version
	}
	prevLabels, prevMetadata := identity.Labels, identity.Metadata
	if len(req.Labels) > 0 {
		identity.Labels = req.Labels
	}
	if len(req.Capabilities) > 0 {
		identity.Capabilities = req.Capabilities
	}
	if len(req.Metadata) > 0 {
		identity.Metadata = req.Metadata
	}
	// A first-contact identity keeps its marker and the claims it arrived
	// with, whatever the inventory sends, and an identity a standing
	// adoption activated keeps that record.
	keepFirstContactProvenance(identity, prevLabels, prevMetadata)
	keepStandingAdoptionMarkers(identity, prevLabels, prevMetadata)
	// Re-type a still-discovered row from the connector's current classification
	// (e.g. application → mcp_server once it's recognised as an MCP server).
	// domain.CanRetypeDiscovered leaves adopted rows untouched and
	// validates the incoming (identity_type, sub_type) pair. Adopt both from the
	// connector so the pair stays consistent — e.g. a row that was ingested as
	// agent (defaulted to a tool_agent sub_type, invalid for mcp_server) has its
	// sub_type cleared as it flips, rather than being pinned to agent. The WIMSE
	// URI embeds identity_type as a path segment, so it is rebuilt in lockstep or
	// by-URI resolution (GetIdentityByWIMSEURI) breaks.
	if domain.CanRetypeDiscovered(identity.Status, identity.IdentityType, req.IdentityType, req.SubType) {
		newURI, err := domain.BuildWIMSEURI(s.wimseDomain, identity.AccountID, identity.ProjectID, req.IdentityType, identity.ExternalID)
		if err != nil {
			return nil, false, err
		}
		identity.IdentityType = req.IdentityType
		identity.SubType = req.SubType
		identity.WIMSEURI = newURI
	}
	identity.UpdatedAt = time.Now()
	if err := s.repo.Update(ctx, identity, postgres.IdentityUpdate{PriorStatus: identity.Status, PriorSubType: priorSubType, Prior: prior}); err != nil {
		return nil, false, treeStoreError(discoveredRowConflict(err))
	}
	return identity, false, nil
}

// BulkDiscoveredFailure records one agent that failed to ingest, by external_id.
type BulkDiscoveredFailure struct {
	ExternalID string `json:"external_id"`
	Error      string `json:"error"`
}

// BulkDiscoveredResult summarizes a bulk discovery ingest.
type BulkDiscoveredResult struct {
	Created    int                     `json:"created"`
	Reconciled int                     `json:"reconciled"`
	Failed     []BulkDiscoveredFailure `json:"failed"`
}

// MaxDiscoveredBatchSize caps a single bulk ingest so one request can't be
// unbounded. A connector with more agents pages across multiple batches.
const MaxDiscoveredBatchSize = 1000

// BulkUpsertDiscoveredIdentities ingests many discovered identities in one call
// — the connector-sync write path. Each agent goes through the same idempotent
// UpsertDiscoveredIdentity, so the no-clobber-native guard and create-vs-
// reconcile logic apply per row. It is best-effort: a per-agent failure is
// recorded in the result and does not abort the batch, so a connector ingests
// everything it can and reports the rest.
func (s *IdentityService) BulkUpsertDiscoveredIdentities(ctx context.Context, reqs []DiscoveredIdentityRequest) (*BulkDiscoveredResult, error) {
	if len(reqs) > MaxDiscoveredBatchSize {
		return nil, fmt.Errorf("%w: batch of %d exceeds the maximum of %d", ErrInvalidIdentityField, len(reqs), MaxDiscoveredBatchSize)
	}
	result := &BulkDiscoveredResult{Failed: []BulkDiscoveredFailure{}}
	for _, req := range reqs {
		_, created, err := s.UpsertDiscoveredIdentity(ctx, req)
		if err != nil {
			result.Failed = append(result.Failed, BulkDiscoveredFailure{ExternalID: req.ExternalID, Error: err.Error()})
			continue
		}
		if created {
			result.Created++
		} else {
			result.Reconciled++
		}
	}
	return result, nil
}

// PruneStaleDiscovered deactivates discovered identities a connector sync no
// longer observed — the offboarding half of a reconcile (OWASP NHI1). It targets
// ONLY rows that are:
//   - still in the `discovered` state — an adopted/active agent that vanished
//     from its source is a governance decision for its owner, never an automatic
//     deactivation;
//   - tagged with this (origin, source_id) — so one connector's sweep never
//     touches another connector's agents of the same origin;
//   - last touched before notSeenSince — i.e. not refreshed by this sync's
//     upserts (the connector records notSeenSince at sync start, then upserts,
//     then calls prune).
//
// origin and sourceID are required, so a prune is always scoped to one source
// and can never sweep the whole tenant. It reaches the account's rows in every
// project (ADR 0009 Amendment 2 (f)): after the inbox migration every
// discovered row is in the inbox, and an older Discovery that still names its
// old target project must not miss the rows already moved. source_id is the
// connector's own id, so the widening reaches no other connector's rows. Discovered rows hold no credential, so
// this is a plain bulk status flip (no cascade revoke). Returns the count
// deactivated.
//
// agentSubtypes, when non-empty, prunes only rows whose metadata.agent_subtype
// is one of them (docs/identity-lifecycle.md).
func (s *IdentityService) PruneStaleDiscovered(ctx context.Context, accountID string, origin domain.Origin, sourceID string, notSeenSince time.Time, agentSubtypes []string) (int, error) {
	if !origin.IsExternal() {
		return 0, fmt.Errorf("%w: prune requires an external origin (got %q)", ErrInvalidIdentityField, origin)
	}
	if sourceID == "" {
		return 0, fmt.Errorf("%w: prune requires a source_id (a prune is always scoped to one discovery source)", ErrInvalidIdentityField)
	}
	if notSeenSince.IsZero() {
		return 0, fmt.Errorf("%w: prune requires not_seen_since", ErrInvalidIdentityField)
	}
	// not_seen_since is the sync-start time and must be in the past — a connector
	// bug sending a future timestamp would otherwise deactivate every still-
	// discovered row of the source (everything is "older" than the future). Guard
	// it like the expires_at-in-the-future foot-gun (security-review hardening).
	if notSeenSince.After(time.Now()) {
		return 0, fmt.Errorf("%w: not_seen_since must not be in the future (got %s)", ErrInvalidIdentityField, notSeenSince.UTC().Format(time.RFC3339))
	}
	for _, st := range agentSubtypes {
		if err := domain.ValidateMetadataMatch(domain.MetadataMatch{Key: "agent_subtype", Value: st}); err != nil {
			return 0, fmt.Errorf("%w: agent_subtypes: %w", ErrInvalidIdentityField, err)
		}
	}
	ctx = middleware.SetCallerName(ctx, middleware.SystemCallerPrefix+"discovery_prune")
	n, err := s.repo.DeactivateStaleDiscovered(ctx, accountID, string(origin), sourceID, notSeenSince, agentSubtypes)
	if err != nil {
		return 0, fmt.Errorf("prune stale discovered: %w", err)
	}
	if n > 0 {
		log.Info().Int("count", n).Str("origin", string(origin)).Str("source_id", sourceID).
			Strs("agent_subtypes", agentSubtypes).
			Msg("discovery prune: deactivated stale discovered identities")
	}
	return n, nil
}

// ReleaseDiscoveredSource unclaims every still-`discovered` identity belonging
// to one discovery source, so a future connector can adopt them. Returns the
// number released.
//
// Called when a connector is DELETED. Reconcile only ever adopts a source_id
// onto a row that has none (so a live connector can't claim another live
// connector's rows), which means a deleted connector's rows stay bound to it
// forever — it never syncs again, and prune is scoped to a single source_id, so
// no sweep can reach them. They would sit as `discovered` indefinitely, reading
// as live inventory. Releasing the claim restores them to the adoptable state
// they had before that connector first saw them.
//
// Deliberately NOT a deactivation: these rows are a human's pending
// adopt/dismiss queue, and a connector being replaced is not a decision about
// the agents it found. Rows whose agent is genuinely gone from the source stay
// `discovered` with no owner until dismissed by hand — the same as any other
// discovered row nobody acts on.
//
// Scoped like prune: origin and sourceID are both required, so a release can
// never unclaim a whole tenant's inventory.
func (s *IdentityService) ReleaseDiscoveredSource(ctx context.Context, accountID string, origin domain.Origin, sourceID string) (int, error) {
	if !origin.IsExternal() {
		return 0, fmt.Errorf("%w: release requires an external origin (got %q)", ErrInvalidIdentityField, origin)
	}
	// Shape-check too: IsExternal only rejects "" and "native", so a malformed
	// value like "Okta" would reach the WHERE clause, match nothing, and return
	// released=0 — indistinguishable from "there was nothing to release". Reject
	// it instead, so a caller with a typo'd origin learns that rather than
	// believing the release succeeded.
	if !domain.ValidOrigin(string(origin)) {
		return 0, fmt.Errorf("%w: invalid origin %q: must be a lowercase ecosystem identifier (e.g. okta, entra)", ErrInvalidIdentityField, origin)
	}
	if sourceID == "" {
		return 0, fmt.Errorf("%w: release requires a source_id (a release is always scoped to one discovery source)", ErrInvalidIdentityField)
	}
	ctx = middleware.SetCallerName(ctx, middleware.SystemCallerPrefix+"discovery_release_source")
	n, err := s.repo.ReleaseDiscoveredSource(ctx, accountID, string(origin), sourceID)
	if err != nil {
		return 0, fmt.Errorf("release discovered source: %w", err)
	}
	if n > 0 {
		log.Info().Int("count", n).Str("origin", string(origin)).Str("source_id", sourceID).
			Msg("discovery release: unclaimed discovered identities from a deleted source")
	}
	return n, nil
}

// PurgeDiscoveredSource removes every still-`discovered` identity found by one
// discovery source. Returns the number removed.
//
// Called when a connector is DELETED: the agents it found are inventory
// belonging to that connection, so removing the connection removes them
// — no stale agents left visible, and nothing left for
// a user to act on.
//
// Only `discovered` rows. Anything a human has acted on — `pending` (an owner
// was assigned), `active`, `suspended` — has graduated past inventory and is
// deliberately left alone: retiring a real identity is an identity-lifecycle
// decision, not a side effect of removing a connector.
//
// A delete rather than a deactivation, because `deactivated` is terminal
// (CanTransitionTo permits only →active) and reconcile never touches lifecycle.
// Deactivating would make the agents invisible forever, including after the
// same connector is re-added — the rediscovery would reconcile onto the dead
// row and leave it dead. Deleting lets a re-added connector rebuild the
// inventory. The audit trigger records the deletion, so the history survives
// the row.
//
// Scoped like prune and release: origin and sourceID are both required, so a
// purge can never sweep a whole tenant's inventory.
func (s *IdentityService) PurgeDiscoveredSource(ctx context.Context, accountID string, origin domain.Origin, sourceID string) (int, error) {
	if !origin.IsExternal() {
		return 0, fmt.Errorf("%w: purge requires an external origin (got %q)", ErrInvalidIdentityField, origin)
	}
	if !domain.ValidOrigin(string(origin)) {
		return 0, fmt.Errorf("%w: invalid origin %q: must be a lowercase ecosystem identifier (e.g. okta, entra)", ErrInvalidIdentityField, origin)
	}
	if sourceID == "" {
		return 0, fmt.Errorf("%w: purge requires a source_id (a purge is always scoped to one discovery source)", ErrInvalidIdentityField)
	}
	// This caller name is what attributes the removal in the audit log. The audit
	// trigger reads OLD.modified_by on DELETE, so the store stamps it onto the
	// matched rows immediately before deleting them; without it the audit entry
	// would credit whoever last touched each identity rather than the purge.
	ctx = middleware.SetCallerName(ctx, middleware.SystemCallerPrefix+"discovery_purge_source")
	n, err := s.repo.PurgeDiscoveredSource(ctx, accountID, string(origin), sourceID)
	if err != nil {
		return 0, fmt.Errorf("purge discovered source: %w", err)
	}
	if n > 0 {
		log.Info().Int("count", n).Str("origin", string(origin)).Str("source_id", sourceID).
			Msg("discovery purge: removed discovered identities of a deleted source")
	}
	return n, nil
}

// GetIdentity retrieves an identity by ID.
func (s *IdentityService) GetIdentity(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	return s.repo.GetByID(ctx, id, accountID, projectID)
}

// GetIdentitiesByIDs returns the identities among ids that live in the given
// tenant. Ids that are missing or belong to another tenant are dropped, so a
// caller can use the result as a tenant-membership check for a batch of ids.
func (s *IdentityService) GetIdentitiesByIDs(ctx context.Context, ids []string, accountID, projectID string) ([]*domain.Identity, error) {
	return s.repo.GetByIDs(ctx, ids, accountID, projectID)
}

// SetPublicKey replaces the EC actor-assertion public key (the key that
// verifies the identity's self-signed assertion on the jwt_bearer and
// token_exchange grants) of identity, as the caller read it, with
// publicKeyPEM, validated by validateAgentPublicKeyPEM. The write is the store's
// ReplacePublicKey against the key identity holds, so a key written since the
// caller's read makes it ErrIdentityChanged. The AFTER UPDATE audit trigger
// records the caller as modified_by. Authorization, such as proof of
// possession of the current key, is the caller's; this method validates and
// persists. Returns the updated identity; identity itself is not changed.
func (s *IdentityService) SetPublicKey(ctx context.Context, identity *domain.Identity, publicKeyPEM string) (*domain.Identity, error) {
	if err := s.checkPublicKeyPEM(publicKeyPEM); err != nil {
		return nil, err
	}
	if err := s.RequireTrustedCredentialWrite(ctx, identity); err != nil {
		return nil, err
	}
	updated := *identity
	updated.PublicKeyPEM = publicKeyPEM
	updated.PublicKeyChannelTrusted = TrustedApprovalChannelWrite(ctx)
	if err := s.updateWithKey(ctx, &updated, func(ctx context.Context) error {
		return s.repo.ReplacePublicKey(ctx, &updated, identity.PublicKeyPEM)
	}); err != nil {
		return nil, treeStoreError(err)
	}
	return &updated, nil
}

// GetIdentityByExternalID retrieves an identity by its external_id within a tenant.
func (s *IdentityService) GetIdentityByExternalID(ctx context.Context, externalID, accountID, projectID string) (*domain.Identity, error) {
	return s.repo.GetByExternalID(ctx, externalID, accountID, projectID)
}

// GetIdentityByWIMSEURI resolves an identity by its WIMSE/SPIFFE URI within a
// tenant. Used by the /identities/by-wimse lookup endpoint that downstream
// gateways hit to confirm a JWT's sub claim still resolves to an
// active identity row before forwarding the request.
//
// Tenant isolation is enforced at the store layer: the same URI in a
// different tenant returns ErrIdentityNotFound, not the other tenant's row.
// A sql.ErrNoRows from the store is normalised to ErrIdentityNotFound so the
// handler stays decoupled from the database driver.
func (s *IdentityService) GetIdentityByWIMSEURI(ctx context.Context, wimseURI, accountID, projectID string) (*domain.Identity, error) {
	identity, err := s.repo.GetByWIMSEURI(ctx, wimseURI, accountID, projectID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrIdentityNotFound
		}
		return nil, err
	}
	return identity, nil
}

// ListIdentities returns identities for a tenant, optionally filtered by
// identity_type(s), label, metadata (key presence or key:value), origin
// (provenance, e.g. okta — or the sentinel "external" for any non-native), and
// status (e.g. discovered). origin + status are the discovery-inventory filters:
// status=discovered surfaces the adoption inbox, origin=<idp> drills into one
// ecosystem. parentIdentityID keeps the identities that identity registered.
// metadataTerms holds the any-of / none-of metadata filters (see
// postgres.IdentityRepository.List).
func (s *IdentityService) ListIdentities(ctx context.Context, accountID, projectID string, identityTypes []string, label string, trustLevels []string, isActive, search, metadata string, metadataTerms domain.MetadataTermFilter, identityClass, origin string, statuses []string, ownerUserID, ownerless, parentIdentityID string, limit, offset int) ([]*domain.Identity, int, error) {
	return s.repo.List(ctx, accountID, projectID, identityTypes, label, trustLevels, isActive, search, metadata, metadataTerms, identityClass, origin, statuses, ownerUserID, ownerless, parentIdentityID, limit, offset)
}

// ListByExternalIDs fetches identities by external_id within a tenant, used to
// hydrate the parent agents of sub-agents so a paginated caller can nest them
// regardless of pagination/filtering.
func (s *IdentityService) ListByExternalIDs(ctx context.Context, accountID, projectID string, externalIDs []string) ([]*domain.Identity, error) {
	return s.repo.ListByExternalIDs(ctx, accountID, projectID, externalIDs)
}

// GetFacets returns grouped counts for each filterable identity dimension.
func (s *IdentityService) GetFacets(ctx context.Context, accountID, projectID string) (*postgres.IdentityFacets, error) {
	return s.repo.GetFacets(ctx, accountID, projectID)
}

// ListExpiringSoon returns active identities whose expires_at falls within
// now..now+within. Used by GET /expiring-soon.
func (s *IdentityService) ListExpiringSoon(ctx context.Context, accountID, projectID string, now time.Time, within time.Duration) ([]*domain.Identity, error) {
	return s.repo.ListExpiringSoon(ctx, accountID, projectID, now, within)
}

// UpdateIdentityRequest holds parameters for identity updates.
// Zero-value fields are left unchanged. Pointer fields distinguish "not set" from "clear."
type UpdateIdentityRequest struct {
	Name          string
	TrustLevel    domain.TrustLevel
	IdentityType  domain.IdentityType
	SubType       domain.SubType
	OwnerUserID   string
	AllowedScopes []string
	PublicKeyPEM  string
	Framework     *string
	Version       *string
	Publisher     *string
	Description   *string
	Capabilities  json.RawMessage
	Labels        json.RawMessage
	Metadata      json.RawMessage
	Status        *domain.IdentityStatus
	// CredentialPolicyID changes the identity policy — the authority ceiling
	// for this identity. Pointer so callers can distinguish "not set" from
	// "clear to tenant default". A non-empty value must exist in the caller's
	// tenant; an empty string reassigns the default: the tenant default, or
	// for an identity registered by another identity, its parent's policy.
	CredentialPolicyID *string
	// Risk + assurance classification (CoSAI §3.2 / NIST SP 800-63). Pointer
	// so callers can distinguish "not set" from "clear to unclassified" via
	// an explicit empty-string assignment.
	CapabilityTier *string
	RiskTier       *string
	IAL            *string
	// ExpiresAt uses RFC3339 string + tri-state pointer to carry the three
	// update intents that a single *time.Time can't express:
	//   nil pointer            → leave unchanged
	//   pointer to ""          → clear to NULL (remove expiry, extend forever)
	//   pointer to RFC3339 str → set new expiry
	ExpiresAt *string
	// AAuthPersonServer sets the agent's own AAuth person server, which wins
	// over its credential policy's: nil leaves it unchanged, "" clears it.
	// Only the deployer may set it: it names who governs the agent and where
	// ZeroID sends its revocations, so a calling identity is refused.
	AAuthPersonServer *string
	// trustEarnedByProof marks TrustLevel as earned by a verified
	// attestation rather than chosen by the caller, so a request
	// authenticated as an identity is not held to that identity's level. A
	// child is still held to its parent's: AttestationService caps the level
	// first (capTrustAtParent). Unexported, so only this package can set it.
	trustEarnedByProof bool
}

// UpdateIdentity updates mutable fields of an existing identity.
func (s *IdentityService) UpdateIdentity(ctx context.Context, id, accountID, projectID string, req UpdateIdentityRequest) (*domain.Identity, error) {
	// Approval-channel grants need a trusted caller (approval_channel_write.go).
	if err := requireTrustedApprovalChannelWrite(ctx, req.SubType); err != nil {
		return nil, err
	}
	// Input-only check, so it runs before the row is read. Empty means "leave
	// the key unchanged" — this path cannot clear an enrolled key.
	if err := s.checkPublicKeyPEM(req.PublicKeyPEM); err != nil {
		return nil, err
	}
	identity, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		return nil, err
	}
	// A request authenticated as an identity changes only the identities
	// that identity registered, never itself, never an identity_type, and
	// never raises a status (docs/identity-tree.md).
	caller, err := s.authorizeCallerWrite(ctx, identity, accountID, projectID)
	if err != nil {
		return nil, err
	}
	if caller != nil {
		if req.IdentityType != "" && req.IdentityType != identity.IdentityType {
			return nil, fmt.Errorf("%w: a calling identity cannot change an identity's identity_type", ErrParentIdentityRefused)
		}
		if req.Status != nil {
			if err := callerStatusChange(identity.Status, *req.Status); err != nil {
				return nil, err
			}
		}
	}
	// stored keeps the row as read, for the checks that compare a write with
	// what it replaces, and for the write itself, which sends only the
	// columns this update changes (IdentityUpdate.Prior).
	stored := *postgres.SnapshotIdentity(identity)
	// An approval channel stops being one only through a trusted write, as
	// it becomes one: its sub_type is the only thing that makes it one, and
	// every guard that protects it (the inbox moves and merges, the
	// discovery sweeps, reconcile) reads it.
	if IsApprovalChannel(&stored) && req.SubType != "" && req.SubType != stored.SubType && !TrustedApprovalChannelWrite(ctx) {
		return nil, ErrApprovalChannelWriteNotTrusted
	}
	if req.Name != "" {
		identity.Name = req.Name
	}
	priorTrust := identity.TrustLevel
	if req.TrustLevel != "" {
		identity.TrustLevel = req.TrustLevel
	}
	if req.IdentityType != "" {
		if !req.IdentityType.Valid() {
			return nil, fmt.Errorf("%w: invalid identity_type: %s", ErrInvalidIdentityField, req.IdentityType)
		}
		identity.IdentityType = req.IdentityType
	}
	if req.SubType != "" {
		identity.SubType = req.SubType
	}
	// Whenever the identity_type OR the sub_type changed, the FINAL combination
	// must be valid — otherwise retyping alone (sub_type unchanged) could strand a
	// sub_type that isn't valid for the new identity_type. Only enforced when one
	// of the two was actually touched, so an unrelated update (e.g. Name) never
	// fails on pre-existing data.
	if (req.IdentityType != "" || req.SubType != "") &&
		!identity.SubType.ValidForIdentityType(identity.IdentityType) {
		return nil, fmt.Errorf("%w: invalid sub_type %q for identity_type %q", ErrInvalidIdentityField, identity.SubType, identity.IdentityType)
	}
	if req.OwnerUserID != "" && req.OwnerUserID != identity.OwnerUserID {
		// The owner is who rotations are attributed to and whom four-eyes
		// approvals exclude. An identity never changes it (it could hand
		// itself, or its children, to a person of its choosing), and a
		// child's changes only through the deployer's trusted path.
		if _, byIdentity := CallerIdentityFromContext(ctx); byIdentity {
			return nil, ErrOwnerWriteNotTrusted
		}
		if identity.ParentIdentityID != "" && !TrustedOwnerWrite(ctx) {
			return nil, ErrOwnerWriteNotTrusted
		}
		identity.OwnerUserID = req.OwnerUserID
	}
	if req.AllowedScopes != nil {
		identity.AllowedScopes = req.AllowedScopes
	}
	if req.PublicKeyPEM != "" {
		if err := s.RequireTrustedCredentialWrite(ctx, identity); err != nil {
			return nil, err
		}
		identity.PublicKeyPEM = req.PublicKeyPEM
		identity.PublicKeyChannelTrusted = TrustedApprovalChannelWrite(ctx)
	}
	if req.Framework != nil {
		identity.Framework = *req.Framework
	}
	if req.Version != nil {
		identity.Version = *req.Version
	}
	if req.Publisher != nil {
		identity.Publisher = *req.Publisher
	}
	if req.Description != nil {
		identity.Description = *req.Description
	}
	if req.Capabilities != nil {
		identity.Capabilities = req.Capabilities
	}
	if req.Labels != nil {
		identity.Labels = req.Labels
	}
	if req.Metadata != nil {
		identity.Metadata = req.Metadata
	}
	// Capture prior status so we can tell whether the update is a fresh
	// transition into deactivated (in which case cleanup must run).
	priorStatus := identity.Status
	// A status PATCH that names the current status is a no-op, not a transition:
	// CanTransitionTo is pure topology and rejects self-transitions, so without
	// this guard an idempotent retry (e.g. re-adopting an already-pending
	// identity) would fail with "invalid status transition". Skip the transition
	// and owner-at-adopt checks when the target equals the current status.
	if req.Status != nil && *req.Status != identity.Status {
		if !identity.Status.CanTransitionTo(*req.Status) {
			return nil, fmt.Errorf("invalid status transition: %s → %s", identity.Status, *req.Status)
		}
		// Reverting an adoption is dismiss's: it checks an approval channel's
		// trusted write and merges the agent's other discovered row, which a
		// bare status write would collide with.
		if *req.Status == domain.IdentityStatusDiscovered {
			return nil, fmt.Errorf("%w: status discovered is set only by reverting the adoption; use dismiss", ErrInvalidIdentityField)
		}
		// Adopting (discovered → pending) or directly activating
		// (discovered → active) makes a human accountable for the identity —
		// the platform NHI ownership invariant, relaxed only while discovered,
		// becomes mandatory at this transition (identity-lifecycle.md). The
		// owner may be supplied in this same request (applied above), so we
		// check the resolved value, not the request field.
		if priorStatus == domain.IdentityStatusDiscovered &&
			(*req.Status == domain.IdentityStatusPending || *req.Status == domain.IdentityStatusActive) &&
			identity.OwnerUserID == "" {
			return nil, fmt.Errorf("%w: adopting a discovered identity requires an owner_user_id", ErrInvalidIdentityField)
		}
		if priorStatus == domain.IdentityStatusDiscovered &&
			(*req.Status == domain.IdentityStatusPending || *req.Status == domain.IdentityStatusActive) {
			now := time.Now()
			identity.AdoptedAt = &now
		}
		identity.Status = *req.Status
	}
	// A child's scope ceilings, credential policy, trust level and expiry
	// stay within its parent's, and a request authenticated as an identity
	// cannot give any identity more than that identity holds
	// (docs/identity-tree.md). A write to any of them loads the bounds.
	capTrust := req.TrustLevel != ""
	boundedWrite := req.AllowedScopes != nil || req.CredentialPolicyID != nil || capTrust || req.ExpiresAt != nil
	var parent *treeBound
	if identity.ParentIdentityID != "" && boundedWrite {
		if parent, err = s.loadParent(ctx, identity); err != nil {
			return nil, err
		}
	}
	if capTrust && parent != nil {
		if err := checkChildTrustRaise(priorTrust, req.TrustLevel, parent.identity.TrustLevel); err != nil {
			return nil, err
		}
	}
	if capTrust && caller != nil && !req.trustEarnedByProof {
		if err := checkChildTrustRaise(priorTrust, req.TrustLevel, caller.identity.TrustLevel); err != nil {
			return nil, err
		}
	}
	if req.CredentialPolicyID != nil {
		supplied := *req.CredentialPolicyID
		if parent != nil && supplied == "" {
			// A child's default is its parent's policy, not the tenant
			// default, which may place no ceiling at all.
			supplied = parent.policy.ID
		}
		policyID, err := s.resolveIdentityPolicyID(ctx, identity.AccountID, identity.ProjectID, supplied)
		if err != nil {
			return nil, err
		}
		identity.CredentialPolicyID = policyID
	}
	if req.AllowedScopes != nil && (parent != nil || caller != nil) {
		if err := s.refuseReserved("allowed_scopes", req.AllowedScopes); err != nil {
			return nil, err
		}
	}
	if (req.AllowedScopes != nil || req.CredentialPolicyID != nil) && (parent != nil || caller != nil) {
		if err := s.checkCeilingWrite(ctx, &stored, identity, req.AllowedScopes != nil, req.CredentialPolicyID != nil, parent, caller); err != nil {
			return nil, err
		}
	}
	if req.CapabilityTier != nil {
		if !domain.ValidCapabilityTier(*req.CapabilityTier) {
			return nil, fmt.Errorf("%w: invalid capability_tier: %q (allowed: low, high, or empty)", ErrInvalidIdentityField, *req.CapabilityTier)
		}
		identity.CapabilityTier = *req.CapabilityTier
	}
	if req.RiskTier != nil {
		if !domain.ValidRiskTier(*req.RiskTier) {
			return nil, fmt.Errorf("%w: invalid risk_tier: %q (allowed: low, high, or empty)", ErrInvalidIdentityField, *req.RiskTier)
		}
		identity.RiskTier = *req.RiskTier
	}
	if req.IAL != nil {
		if !domain.ValidIAL(*req.IAL) {
			return nil, fmt.Errorf("%w: invalid ial: %q (allowed: ial1, ial2, ial3, or empty)", ErrInvalidIdentityField, *req.IAL)
		}
		identity.IAL = *req.IAL
	}
	if req.AAuthPersonServer != nil {
		if _, ok := CallerIdentityFromContext(ctx); ok {
			return nil, fmt.Errorf("%w: aauth_person_server is set by the deployer, not by a calling identity", ErrParentIdentityRefused)
		}
		if v := *req.AAuthPersonServer; v != "" {
			if _, err := domain.ValidateServerIdentifier(v); err != nil {
				return nil, fmt.Errorf("%w: aauth_person_server must be an AAuth server identifier (https, host only, lower case): %v", ErrInvalidIdentityField, err)
			}
		}
		identity.AAuthPersonServer = *req.AAuthPersonServer
	}
	if req.ExpiresAt != nil {
		t, cleared, err := parseExpiresAtPatch(*req.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidIdentityField, err)
		}
		if cleared {
			identity.ExpiresAt = nil
		} else {
			identity.ExpiresAt = &t
		}
		// A calling identity can only bring a stored expiry forward: it
		// cannot move it later, which would revive a child whose expiry has
		// passed before the sweep ran or undo a shortening the deployer made,
		// and it cannot clear it.
		if caller != nil {
			if err := callerExpiryChange(stored.ExpiresAt, identity.ExpiresAt); err != nil {
				return nil, err
			}
		}
		// Bringing an expiry forward is always allowed; anything else must
		// stay within the parent's and the caller's.
		earlier := stored.ExpiresAt != nil && identity.ExpiresAt != nil && !identity.ExpiresAt.After(*stored.ExpiresAt)
		if !earlier {
			if err := checkExpiry(parent, identity.ExpiresAt); err != nil {
				return nil, err
			}
			if err := checkExpiry(caller, identity.ExpiresAt); err != nil {
				return nil, err
			}
		}
	}

	// Written only if the sub_type is still the one the checks above read.
	upd := postgres.IdentityUpdate{PriorStatus: priorStatus, PriorSubType: stored.SubType, Prior: &stored}
	if identity.Status != priorStatus {
		if identity.Status == domain.IdentityStatusActive {
			// Not while the identities below it are still being retired, and,
			// for a child, only while every identity above it is active: the
			// ancestors are locked for the write, so a concurrent
			// deactivation of one either waits for it and then reaches this
			// identity, or commits first and refuses it.
			if stored.CascadePendingAt != nil {
				return nil, ErrCascadeStillPending
			}
			upd.RequireActiveAncestors = identity.ParentIdentityID != ""
			// A deactivated child does not count towards its parent's
			// max_children, so bringing one back is held to the limit, under
			// the same parent lock a registration takes.
			if upd.RequireActiveAncestors && priorStatus == domain.IdentityStatusDeactivated {
				upd.MaxChildren = s.treeLimits.MaxChildren
			}
		}
		// Retiring marks the identity in the same UPDATE, so a walk below it
		// that does not finish is resumed from the mark.
		upd.MarkCascadePending = retiredStatus(identity.Status) && !retiredStatus(priorStatus)
	}
	identity.UpdatedAt = time.Now()
	// The key columns are written only when this request sets the key; any
	// other update leaves the key as stored, whatever this call read.
	upd.WriteKey = req.PublicKeyPEM != ""
	write := func(ctx context.Context) error { return s.repo.Update(ctx, identity, upd) }
	if upd.WriteKey {
		err = s.updateWithKey(ctx, identity, write)
	} else {
		err = write(ctx)
	}
	if err != nil {
		return nil, treeStoreError(discoveredRowConflict(err))
	}

	// Fresh transition into deactivated or expired: sweep linked API keys,
	// cascade-revoke active credentials, and emit a retirement/expiry signal.
	// Centralized here so every update path (PUT /identities/{id},
	// AgentService.DeactivateAgent, or any programmatic caller) runs the same
	// cleanup.
	var cleanupErr error
	if priorStatus != domain.IdentityStatusDeactivated &&
		identity.Status == domain.IdentityStatusDeactivated {
		cleanupErr = s.deactivationCleanup(ctx, identity, "identity_deactivated")
	}
	if priorStatus != domain.IdentityStatusExpired &&
		identity.Status == domain.IdentityStatusExpired {
		cleanupErr = s.deactivationCleanup(ctx, identity, "expired")
	}
	// Fresh transition into suspended: the identity can already mint nothing
	// (IsUsable), so cut off what it still holds. See runSuspensionCleanup.
	if priorStatus != domain.IdentityStatusSuspended &&
		identity.Status == domain.IdentityStatusSuspended {
		s.runSuspensionCleanup(ctx, identity)
	}
	// Retiring an identity deactivates every identity below it in the
	// registration tree (docs/identity-tree.md); re-sending the retired status
	// finishes a walk an earlier attempt left marked. The walk is detached
	// from the request's cancellation: a client that goes away does not stop
	// it. Reactivation does not reach below the identity.
	switch {
	case upd.MarkCascadePending:
		now := time.Now()
		identity.CascadePendingAt = &now
		if err := s.finishCascade(context.WithoutCancel(ctx), identity, cleanupErr != nil); err != nil {
			return nil, err
		}
	case req.Status != nil && retiredStatus(identity.Status) && stored.CascadePendingAt != nil:
		identity.CascadePendingAt = stored.CascadePendingAt
		if err := s.resumeCascade(context.WithoutCancel(ctx), identity); err != nil {
			return nil, err
		}
	}
	return identity, nil
}

// checkCeilingWrite holds a write to an identity's allowed_scopes or
// credential policy within the bounds that apply: its parent's (parent, nil
// for an identity with none) and the calling identity's (caller, nil when
// the request is not authenticated as one). A write that leaves the identity
// no wider than it was (scopes within the stored ones, and a policy that is
// the stored one or a subset of it) is always allowed: re-sending an
// unchanged value after a parent was narrowed is not an escalation.
//
// Only an identity registered by another identity reaches it in practice: a
// calling identity writes only to its own children. On such an identity,
// clearing allowed_scopes narrows it to no scope.
func (s *IdentityService) checkCeilingWrite(ctx context.Context, stored, next *domain.Identity, rowNamed, policyWritten bool, parent, caller *treeBound) error {
	storedPolicy, err := s.ResolveCredentialPolicy(ctx, stored)
	if err != nil {
		return err
	}
	nextPolicy, err := s.ResolveCredentialPolicy(ctx, next)
	if err != nil {
		return err
	}
	priorLayers, nextLayers := childLayers(stored.AllowedScopes, storedPolicy), childLayers(next.AllowedScopes, nextPolicy)
	if stored.ParentIdentityID == "" {
		// Not reached today (see above); should it be, an empty list on an
		// identity with no parent places no restriction.
		priorLayers.rowNone, nextLayers.rowNone = false, false
	}
	samePolicy := sameUUID(storedPolicy.ID, nextPolicy.ID)
	if priorLayers.within(nextLayers) {
		if samePolicy {
			return nil
		}
		if s.policySvc.EnforceSubset(nextPolicy, storedPolicy) == nil &&
			(storedPolicy.ExpiresAt == nil || (nextPolicy.ExpiresAt != nil && !nextPolicy.ExpiresAt.After(*storedPolicy.ExpiresAt))) {
			return nil
		}
	}
	for _, b := range []*treeBound{parent, caller} {
		if b == nil {
			continue
		}
		// Naming the policy a child of the bound inherits is the same as
		// inheriting it; any other must be within every policy of the bound.
		policyNamed := policyWritten && !b.inherits(nextPolicy.ID)
		if policyNamed {
			if err := s.refuseReserved(fmt.Sprintf("credential policy %q", nextPolicy.Name), append(slices.Clone(nextPolicy.AllowedScopes), nextPolicy.UserGrantScopes...)); err != nil {
				return err
			}
		}
		if err := s.checkBoundCeilings(b, nextLayers, rowNamed, policyNamed); err != nil {
			return err
		}
	}
	return nil
}

// EnsureServiceIdentity returns the service identity for a given external ID within a tenant,
// creating it if it doesn't exist. Used to guarantee every API key has an identity.
func (s *IdentityService) EnsureServiceIdentity(ctx context.Context, accountID, projectID, externalID, createdBy string) (*domain.Identity, error) {
	existing, err := s.repo.GetByExternalID(ctx, externalID, accountID, projectID)
	if err == nil && existing != nil {
		return existing, nil
	}

	identity, err := s.RegisterIdentity(ctx, RegisterIdentityRequest{
		AccountID:    accountID,
		ProjectID:    projectID,
		ExternalID:   externalID,
		Name:         externalID,
		IdentityType: domain.IdentityTypeService,
		OwnerUserID:  createdBy,
	})
	if err != nil {
		// Race condition — another request created it concurrently.
		if errors.Is(err, ErrIdentityAlreadyExists) {
			existing, err = s.repo.GetByExternalID(ctx, externalID, accountID, projectID)
			if err == nil && existing != nil {
				return existing, nil
			}
		}
		return nil, fmt.Errorf("failed to ensure service identity for %s: %w", externalID, err)
	}

	log.Info().
		Str("identity_id", identity.ID).
		Str("external_id", externalID).
		Str("account_id", accountID).
		Str("project_id", projectID).
		Msg("Service identity auto-created")

	return identity, nil
}

// parseExpiresAtPatch decodes a tri-state expires_at PATCH value:
//   - "" → cleared = true, caller should NULL the column
//   - RFC3339 timestamp strictly after now → returns the parsed time
//   - RFC3339 at or before now → rejected: an admin who fat-fingers a
//     backdated value would otherwise trigger an immediate sweep-cascade
//     revocation of every credential issued to the affected identity /
//     policy. Hard foot-gun; we require expires_at > now (strict) at
//     the PATCH boundary.
//
// Returns: (time, cleared, err). When cleared is true the time value is
// zero and the caller assigns nil.
func parseExpiresAtPatch(raw string) (time.Time, bool, error) {
	if raw == "" {
		return time.Time{}, true, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("invalid expires_at %q (must be RFC3339)", raw)
	}
	now := time.Now().UTC()
	if !t.After(now) {
		return time.Time{}, false, fmt.Errorf("expires_at must be in the future (got %s, now %s)", t.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	return t, false, nil
}

// SweepExpiredIdentities is called by the cleanup worker. The atomic
// DeactivateIfActive UPDATE is the per-row claim that prevents concurrent
// replicas from running the cascade twice for the same identity. The
// caller_name stamp gives the audit trigger a non-empty modified_by so
// auto-expiries are distinguishable from admin actions on the audit_log.
func (s *IdentityService) SweepExpiredIdentities(ctx context.Context) (int, error) {
	expired, err := s.repo.ListExpiredActive(ctx, time.Now())
	if err != nil {
		return 0, fmt.Errorf("list expired identities: %w", err)
	}
	ctx = middleware.SetCallerName(ctx, middleware.SystemCallerPrefix+"expired_sweep")
	count := 0
	for _, row := range expired {
		claimed, identity, err := s.repo.DeactivateIfActive(ctx, row.ID, row.AccountID, row.ProjectID)
		if err != nil {
			log.Warn().Err(err).
				Str("identity_id", row.ID).
				Str("account_id", row.AccountID).
				Str("project_id", row.ProjectID).
				Msg("sweep: failed to deactivate expired identity")
			continue
		}
		if !claimed {
			continue
		}
		cleanupErr := s.deactivationCleanup(ctx, identity, "expired")
		// The identities below an expired one go with it. DeactivateIfActive
		// marked the identity in the same UPDATE, so a walk this pass does not
		// finish (a canceled pass, a failed step) is resumed below, on the
		// next pass, or by deactivating the identity again.
		if err := s.finishCascade(ctx, identity, cleanupErr != nil); err != nil {
			log.Error().Err(err).
				Str("identity_id", identity.ID).
				Str("account_id", identity.AccountID).
				Str("project_id", identity.ProjectID).
				Msg("sweep: failed to deactivate every identity below an expired identity")
		}
		count++
	}
	if count > 0 {
		log.Info().Int("count", count).Msg("sweep: deactivated expired identities")
	}
	// Finish deactivation cascades that an earlier request or pass left
	// marked, after marking the retirements an older release wrote without
	// a mark (docs/identity-tree.md).
	if _, err := s.MarkUnfinishedRetirements(ctx); err != nil {
		log.Error().Err(err).Msg("sweep: failed to mark retired identities with live children")
	}
	if _, err := s.ResumePendingCascades(ctx); err != nil {
		log.Error().Err(err).Msg("sweep: failed to list pending deactivation cascades")
	}
	return count, nil
}

// PurgeIdentity permanently removes an identity row (hard delete) and cascades
// to related records. It is reserved for the compensating rollback of a
// half-created identity (see AgentService.RegisterAgent).
//
// User-facing deletes must NOT call this: DELETE /identities/{id} and
// DELETE /agents/registry/{id} are SOFT deletes (DeactivateIdentity /
// DeactivateAgent) per the platform "never hard DELETE" convention, which also
// preserves the audit trail. A hard delete additionally trips the
// non-cascading service_keys FK on existing deployments; that is
// safe in the rollback path only because it runs before any service key is
// persisted (CreateKey writes its row last).
//
// Cleanup runs before the DB delete: API keys are revoked, active credentials
// are cascade-revoked, and a retirement CAE signal is emitted. This ensures
// tokens issued to the identity stop working at the same moment the identity
// is removed, not just whenever they happen to TTL-expire (which can be up to
// 90 days for api_key tokens).
//
// Any identity registered below this one is deactivated first, as on every
// other path that retires an identity. A freshly created identity has none;
// the walk is there so this path cannot leave a live subtree under a removed
// row. If it fails, the row is kept so the purge can be repeated.
func (s *IdentityService) PurgeIdentity(ctx context.Context, id, accountID, projectID string) error {
	identity, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		// A request marked with CallerIdentity cannot be authorized against a
		// target that could not be read, so it is refused. Only a genuine
		// not-found falls through to Delete, so unmarked callers get the same
		// not-found semantics.
		if _, marked := CallerIdentityFromContext(ctx); marked {
			return fmt.Errorf("%w: the identity could not be read to authorize the write: %w", ErrParentIdentityRefused, err)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			log.Warn().Err(err).Str("identity_id", id).Msg("purge: could not read the identity; deleting by id")
		}
		return s.repo.Delete(ctx, id, accountID, projectID)
	}
	if _, err := s.authorizeCallerWrite(ctx, identity, accountID, projectID); err != nil {
		return err
	}
	s.runDeactivationCleanup(ctx, identity, "identity_deleted")
	if err := s.walkBelow(context.WithoutCancel(ctx), identity); err != nil {
		return err
	}
	return s.repo.Delete(ctx, id, accountID, projectID)
}

// DeactivateIdentity is the soft delete: it flips the identity to the
// deactivated status via the shared UpdateIdentity path, which sweeps linked
// API keys, cascade-revokes active credentials, and emits the retirement CAE
// signal on a fresh transition. This is what DELETE /identities/{id} and
// DELETE /agents/registry/{id} resolve to — the identity row is RETAINED
// (preserving the audit trail) and no hard DELETE is issued, so the
// non-cascading service_keys FK is never touched.
//
// Idempotent: an already-deactivated identity is a no-op success. Without this
// short-circuit a repeated DELETE would hit UpdateIdentity's status-transition
// guard (deactivated → deactivated is rejected) and surface a spurious 400,
// breaking the idempotency callers expect of DELETE. A missing identity
// returns the repo's not-found error so the handler can map it to 404.
// Returns the resulting identity so callers that need to render a response
// (e.g. AgentService.DeleteAgent) can reuse it instead of issuing a second
// load.
//
// Every identity registered below this one is deactivated too
// (docs/identity-tree.md). On an identity that is already deactivated, the
// call still walks its descendants, so repeating a DELETE finishes a cascade
// an earlier attempt left incomplete.
func (s *IdentityService) DeactivateIdentity(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	identity, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		return nil, err
	}

	if _, err := s.authorizeCallerWrite(ctx, identity, accountID, projectID); err != nil {
		return nil, err
	}
	if identity.Status == domain.IdentityStatusDeactivated {
		if err := s.resumeCascade(context.WithoutCancel(ctx), identity); err != nil {
			return nil, err
		}
		return identity, nil
	}

	status := domain.IdentityStatusDeactivated

	updated, err := s.UpdateIdentity(ctx, id, accountID, projectID, UpdateIdentityRequest{Status: &status})
	if err != nil {
		return nil, err
	}

	return updated, nil
}

// OffboardResult reports what an owner offboarding actually did, so the caller
// (admin's SCIM outbox worker) can log evidence and decide whether to retry.
type OffboardResult struct {
	// IdentitiesDeactivated counts identities the loop successfully drove to
	// deactivated. The list excludes already-deactivated rows, so this is the
	// fresh count in practice; a row deactivated concurrently between list and
	// loop is still counted (DeactivateIdentity no-ops idempotently). This is
	// the field the SCIM worker should key evidence and zero-alerts on.
	IdentitiesDeactivated int
	// FailedIdentityIDs lists identities whose deactivation errored. Non-empty
	// means the offboarding is INCOMPLETE and the caller must retry (the whole
	// operation is idempotent).
	FailedIdentityIDs []string
	// CredentialsRevoked is the count from the FINAL owner-scoped cascade
	// (revoke_credentials_by_owner) only. Expect it to be ~0 on a healthy run:
	// each identity's deactivation cleanup already cascade-revokes that
	// identity's credentials AND their delegated descendants
	// (revoke_credentials_cascade, migration 031), so the final sweep usually
	// finds nothing left. A non-zero value here means the sweep caught
	// stragglers — descendants of identities that failed to deactivate, or
	// credentials issued mid-loop. Do NOT alert on this being zero.
	CredentialsRevoked int64
	// ChainsRevokedActingFor counts credentials revoked because their
	// PRINCIPAL was this person — chains acting FOR them, as opposed to agents
	// they own. Unlike CredentialsRevoked, a non-zero value here is the normal,
	// healthy case whenever the person had live sessions: nothing else in the
	// offboarding path reaches these rows. This is the field to report as
	// "sessions revoked" in an offboarding summary.
	ChainsRevokedActingFor int64
	// PrincipalIssuers lists the issuers the per-principal cascade covered, in
	// the order it revoked them. One person can hold chains under several
	// issuers (their IdP's for federated sessions, ZeroID's own for locally
	// resolved ones), so this records what was actually reached. Empty means
	// the person held no live chains, not that the cascade was skipped.
	PrincipalIssuers []string
}

// OffboardOwner is the human-offboarding composition: when the org IdP
// deactivates a person, every agent identity they own in the account — across
// all projects — is deactivated, and the owner-scoped credential cascade sweeps
// anything delegation reached beyond them.
//
// Order matters and both halves are required:
//
//  1. Deactivate each owned identity via the shared DeactivateIdentity path
//     (sweeps linked API keys, cascade-revokes that identity's credentials,
//     emits the retirement CAE signal). Credential revocation alone would be
//     cosmetic — a surviving zid_sk_* service key just re-exchanges for a
//     fresh token via the api_key grant.
//  2. RevokeAllActiveForOwner — the single-statement atomic sweep that also
//     catches delegated descendants owned by other humans (parent_jti chain)
//     and any credential issued while step 1 was looping.
//
// Failure semantics are retry-oriented, not fail-fast: a per-identity
// deactivation error is recorded and the loop continues, and the credential
// cascade runs regardless, so one bad row cannot shield the rest of the fleet.
// A non-nil error alongside a non-nil result means "partially applied, retry
// me" — every step is idempotent (already-deactivated identities no-op,
// already-revoked credentials emit no duplicate revocation events).
//
// Re-activation is deliberately NOT offered here: a SCIM active:true after an
// offboarding restores org membership only; agents are never
// silently resurrected.
func (s *IdentityService) OffboardOwner(ctx context.Context, ownerUserID, accountID, reason string) (*OffboardResult, error) {
	// Offboarding is the deployer's, keyed by a person: a request
	// authenticated as an identity never makes it (docs/identity-tree.md).
	if _, byIdentity := CallerIdentityFromContext(ctx); byIdentity {
		return nil, fmt.Errorf("%w: a calling identity cannot offboard an owner", ErrParentIdentityRefused)
	}
	// Trim-aware, not just non-empty: " " passes a == "" check, matches NO row
	// (ownerless identities store "", and Postgres VARCHAR equality is exact),
	// and would turn the offboarding into a silent 200 no-op — the SCIM worker
	// records success while the departing human's fleet keeps running. A
	// padded owner (e.g. "alice ") likewise matches nothing stored as "alice".
	// Both are malformed events that must fail loudly (ErrInvalidOwnerArgument
	// → 400), not read as healthy.
	if strings.TrimSpace(ownerUserID) == "" || strings.TrimSpace(ownerUserID) != ownerUserID ||
		strings.TrimSpace(accountID) == "" || strings.TrimSpace(accountID) != accountID {
		return nil, fmt.Errorf(
			"%w: OffboardOwner requires trimmed, non-empty owner_user_id and account_id (got owner=%q account=%q): "+
				"an empty owner matches every ownerless identity in the account, and a padded one silently matches nothing",
			ErrInvalidOwnerArgument, ownerUserID, accountID)
	}

	if reason == "" {
		reason = "owner_deactivated"
	}

	identities, err := s.repo.ListByOwnerForOffboard(ctx, ownerUserID, accountID)
	if err != nil {
		return nil, err
	}
	// One run for the whole loop: an owner's identities often registered
	// each other (a child inherits its parent's owner), and each subtree is
	// walked once, not once per listed identity.
	ctx = withCascadeRun(ctx)

	result := &OffboardResult{}
	for _, identity := range identities {
		// A canceled caller must not burn one error log + one failure append
		// per remaining identity on a large fleet; stop and report partial so
		// the worker retries.
		if ctxErr := ctx.Err(); ctxErr != nil {
			result.FailedIdentityIDs = append(result.FailedIdentityIDs, identity.ID)

			return result, fmt.Errorf("offboard interrupted after %d deactivations: %w", result.IdentitiesDeactivated, ctxErr)
		}

		if _, err := s.DeactivateIdentity(ctx, identity.ID, identity.AccountID, identity.ProjectID); err != nil {
			log.Error().Err(err).
				Str("identity_id", identity.ID).
				Str("owner_user_id", ownerUserID).
				Str("account_id", accountID).
				Msg("offboard: failed to deactivate owned identity")
			result.FailedIdentityIDs = append(result.FailedIdentityIDs, identity.ID)
			continue
		}
		result.IdentitiesDeactivated++
	}

	// The owner-scoped cascade runs even when some deactivations failed — it
	// does not depend on identity status and every credential it can reach
	// must die on this call, not on the retry.
	revoked, err := s.credentialSvc.RevokeAllActiveForOwner(ctx, ownerUserID, accountID, reason)
	if err != nil {
		return result, fmt.Errorf("offboard: owner-scoped credential cascade failed (deactivated %d identities first): %w",
			result.IdentitiesDeactivated, err)
	}
	result.CredentialsRevoked = revoked

	// The owner cascade above covers agents this person OWNS. It does not
	// cover chains that were ACTING FOR this person: those are rooted in the
	// person's own session and have no owning identity, so nothing above
	// reaches them. Before this, offboarding Alice left every chain acting as
	// Alice running until its natural TTL. That is the bug this second cascade
	// closes, and it is the one that matters when somebody leaves.
	//
	// ownerUserID is used as the principal SUBJECT here. That is correct when
	// the deployer's user ids and its token subjects are the same identifier
	// space, which is the normal case: the six person-minting grants set
	// `sub` from the deployer's own user id. A deployment whose subjects are
	// external ids that differ from its owner ids will not match here, and must
	// revoke those chains through CredentialService.RevokeAllActiveForPrincipal
	// with the issuer named.
	//
	// MIND THE ARGUMENT ORDER. RevokeAllActiveForOwner above takes
	// (owner, account); this one takes (account, subject). The two read the
	// same at the call site and both parameters are plain strings, so copying
	// the line above compiles and then matches nothing: every offboarding
	// reports chains_revoked_acting_for = 0 and leaves the person's own
	// sessions running. That is exactly what happened, and what
	// TestOffboardByOwner_RevokesChainsActingForThePerson now catches.
	actingFor, issuers, err := s.credentialSvc.RevokeAllActiveForPrincipalSubject(ctx, accountID, ownerUserID, reason)
	result.ChainsRevokedActingFor = actingFor
	result.PrincipalIssuers = issuers

	if err != nil {
		return result, fmt.Errorf(
			"offboard: per-principal cascade failed after deactivating %d identities and revoking %d owned credentials: %w",
			result.IdentitiesDeactivated, result.CredentialsRevoked, err)
	}

	if len(result.FailedIdentityIDs) > 0 {
		return result, fmt.Errorf("offboard incomplete: %d of %d identities failed to deactivate — retry (idempotent)",
			len(result.FailedIdentityIDs), len(identities))
	}

	log.Info().
		Str("owner_user_id", ownerUserID).
		Str("account_id", accountID).
		Str("reason", reason).
		Int("identities_deactivated", result.IdentitiesDeactivated).
		Int64("credentials_revoked", result.CredentialsRevoked).
		Msg("offboard: owner offboarding complete")

	return result, nil
}

// ExpireIdentity transitions an active identity to expired. It runs the same
// cleanup cascade as deactivation (revoke keys, credentials, emit CAE signal),
// and deactivates every identity registered below it. Repeating the call on an
// expired identity finishes that walk if an earlier attempt left it incomplete.
func (s *IdentityService) ExpireIdentity(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	identity, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		return nil, err
	}

	if _, err := s.authorizeCallerWrite(ctx, identity, accountID, projectID); err != nil {
		return nil, err
	}
	if identity.Status == domain.IdentityStatusExpired {
		if err := s.resumeCascade(context.WithoutCancel(ctx), identity); err != nil {
			return nil, err
		}
		return identity, nil
	}

	status := domain.IdentityStatusExpired

	updated, err := s.UpdateIdentity(ctx, id, accountID, projectID, UpdateIdentityRequest{Status: &status})
	if err != nil {
		return nil, err
	}

	return updated, nil
}

// AdoptIdentity adopts a discovered identity (discovered → pending): it assigns
// the accountable human owner (CSA "Ownership Assignment" / ISO "Enrolment")
// and, optionally, a credential policy, moving the identity out of the
// pre-authoritative `discovered` state into the governed-but-not-yet-granted
// `pending` state. Owner is mandatory — adoption IS the act of making an
// external agent accountable (identity-lifecycle.md). The identity stays
// non-usable (IsUsable is false for pending) until a subsequent activation.
// Reuses UpdateIdentity so the transition guard, the owner-at-adopt check, and
// the audit trail all apply.
func (s *IdentityService) AdoptIdentity(ctx context.Context, id, accountID, projectID, ownerUserID, credentialPolicyID string) (*domain.Identity, error) {
	if ownerUserID == "" {
		return nil, fmt.Errorf("%w: adopting a discovered identity requires an owner_user_id", ErrInvalidIdentityField)
	}
	status := domain.IdentityStatusPending
	req := UpdateIdentityRequest{OwnerUserID: ownerUserID, Status: &status}
	if credentialPolicyID != "" {
		req.CredentialPolicyID = &credentialPolicyID
	}
	return s.UpdateIdentity(ctx, id, accountID, projectID, req)
}

// DismissIdentity handles two dismiss paths:
//
//   - discovered → deactivated: an operator marks an externally-observed agent
//     out of scope. The row is archived (audit-retained, never hard-deleted).
//     returnToProjectID is ignored.
//
//   - pending → discovered: an operator reverts an adoption. The owner and
//     adopted_at are cleared, the credential policy becomes the project's
//     default, and the identity returns to the adoption inbox so it can be
//     re-adopted or dismissed later. With returnToProjectID set and different
//     from its project, the identity also moves there in the same transaction
//     (ADR 0009 Amendment 2 (d)): its WIMSE URI is rebuilt and its policy is
//     that project's default, and it is refused (IdentityMoveError) when it
//     holds a credential, has relatives, or that project holds another
//     identity with its external_id. Either way, another discovered row of
//     the same agent anywhere in the account is merged into the returning
//     one, which wins, so at most one discovered row per agent remains.
//
// Idempotent: an already-dismissed (deactivated) identity is a no-op success.
// Active, suspended, or expired identities cannot be dismissed — use
// DeactivateIdentity for those.
func (s *IdentityService) DismissIdentity(ctx context.Context, id, accountID, projectID, returnToProjectID string) (*domain.Identity, error) {
	identity, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		return nil, err
	}
	if _, err := s.authorizeCallerWrite(ctx, identity, accountID, projectID); err != nil {
		return nil, err
	}
	if identity.Status == domain.IdentityStatusDeactivated {
		return identity, nil
	}
	if identity.Status == domain.IdentityStatusDiscovered {
		status := domain.IdentityStatusDeactivated
		return s.UpdateIdentity(ctx, id, accountID, projectID, UpdateIdentityRequest{Status: &status})
	}
	if identity.Status.CanTransitionTo(domain.IdentityStatusDiscovered) {
		dest := identity.ProjectID
		if returnToProjectID != "" {
			dest = returnToProjectID
		}
		return s.revertAdoption(ctx, identity, dest)
	}
	return nil, fmt.Errorf("%w: dismiss is only valid for discovered or pending identities (status=%s); use delete to deactivate a live identity", ErrInvalidIdentityField, identity.Status)
}

// runDeactivationCleanup sweeps everything a deactivated or deleted identity
// should no longer be able to use. Each step is best-effort — failures are
// logged but do not block the surrounding operation, because the
// authoritative outcome (status flip or row delete) has already happened and
// the IssueCredential gate ensures no new tokens will be minted regardless.
//
// The reason string is carried through the revocation audit trail and the
// CAE signal payload so subscribers can distinguish "deactivated" from
// "deleted" cleanups.
func (s *IdentityService) runDeactivationCleanup(ctx context.Context, identity *domain.Identity, reason string) {
	_ = s.deactivationCleanup(ctx, identity, reason)
}

// deactivationCleanup is runDeactivationCleanup returning what failed, for
// the callers that keep an identity marked cascade_pending until its cleanup
// succeeds. Every step still runs, and is logged, when an earlier one fails.
func (s *IdentityService) deactivationCleanup(ctx context.Context, identity *domain.Identity, reason string) error {
	var errs []error
	if err := s.apiKeyRepo.RevokeByIdentityID(ctx, identity.ID, revocationActor(ctx, "identity_revocation"), reason); err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Str("reason", reason).
			Msg("identity cleanup: failed to revoke linked API keys")
		errs = append(errs, fmt.Errorf("revoke API keys: %w", err))
	}

	if err := s.revokeActiveCredentials(ctx, identity, reason); err != nil {
		errs = append(errs, err)
	}

	// Auto-expiry gets its own signal type so CAE subscribers can filter
	// the indexed signal_type column directly (e.g. for offboarding-driven
	// audit reports). Admin-initiated deactivation / deletion stays on
	// SignalTypeRetirement so existing subscribers don't need to know
	// about the split.
	signalType := domain.SignalTypeRetirement
	if reason == "expired" {
		signalType = domain.SignalTypeIdentityExpired
	}
	if err := s.emitLifecycleSignal(ctx, identity, signalType, reason); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// runSuspensionCleanup cuts off the credentials a suspended identity already
// holds. Without it a suspension only stopped issuance, and every live token
// (and every token delegated from one) kept working until it expired.
//
// The revocation cascades over the parent_jti subtree, as deactivation does:
// a sub-agent's delegated token carries the suspended identity's authority.
// The sub-agent's own identity is not suspended and can still mint its own.
//
// Unlike deactivation, linked API keys are left alone, so a suspension stays
// reversible: the IsUsable gate refuses issuance while suspended, and a
// reactivated identity mints fresh credentials with the same keys.
func (s *IdentityService) runSuspensionCleanup(ctx context.Context, identity *domain.Identity) {
	const reason = "identity_suspended"
	_ = s.revokeActiveCredentials(ctx, identity, reason)
	_ = s.emitLifecycleSignal(ctx, identity, domain.SignalTypeIdentitySuspended, reason)
}

// revokeActiveCredentials cascade-revokes an identity's active credentials.
// Best-effort, like the rest of the lifecycle cleanup: the status change has
// already been written.
func (s *IdentityService) revokeActiveCredentials(ctx context.Context, identity *domain.Identity, reason string) error {
	n, err := s.credentialSvc.RevokeAllActiveForIdentity(ctx, identity.ID, reason)
	if err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Str("reason", reason).
			Msg("identity cleanup: failed to revoke active credentials")
		return fmt.Errorf("revoke active credentials: %w", err)
	}
	if n > 0 {
		log.Info().Str("identity_id", identity.ID).Str("reason", reason).Int64("count", n).
			Msg("identity cleanup: revoked active credentials (cascade)")
	}
	return nil
}

// emitLifecycleSignal emits the high-severity CAE signal for a lifecycle
// change. A failure is logged, and returned for the callers that track it.
func (s *IdentityService) emitLifecycleSignal(ctx context.Context, identity *domain.Identity, signalType domain.SignalType, reason string) error {
	if _, err := s.signalSvc.IngestSignal(
		ctx,
		identity.AccountID,
		identity.ProjectID,
		identity.ID,
		signalType,
		domain.SignalSeverityHigh,
		"identity_lifecycle",
		map[string]any{"reason": reason},
	); err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Str("reason", reason).
			Str("signal_type", string(signalType)).
			Msg("identity cleanup: failed to emit lifecycle CAE signal")
		return fmt.Errorf("emit lifecycle signal: %w", err)
	}
	return nil
}

// resolveIdentityPolicyID picks the policy to attach to an identity. When the
// caller supplies an explicit ID, it is validated against the tenant (IDOR
// guard via GetPolicy). When empty, the tenant's default policy is ensured
// and its ID is returned. Never returns an empty string on success.
func (s *IdentityService) resolveIdentityPolicyID(ctx context.Context, accountID, projectID, suppliedID string) (string, error) {
	if s.policySvc == nil {
		return "", fmt.Errorf("identity service is missing credential policy dependency")
	}
	if suppliedID == "" {
		p, err := s.policySvc.EnsureDefaultPolicy(ctx, accountID, projectID)
		if err != nil {
			return "", fmt.Errorf("failed to ensure default credential policy: %w", err)
		}
		return p.ID, nil
	}
	if _, err := s.policySvc.GetPolicy(ctx, suppliedID, accountID, projectID); err != nil {
		return "", fmt.Errorf("credential policy %s: %w", suppliedID, err)
	}
	return suppliedID, nil
}

// ResolveCredentialPolicy returns the credential policy that governs this
// identity. Callers use it as the authority ceiling for scope, TTL, grant
// type, delegation depth, trust level, and attestation checks.
//
// Dual-read: if the identity has a CredentialPolicyID the policy is
// returned directly. Legacy identities written before migration 008 may
// still have a NULL column; we lazily fall back to the tenant default in
// that case so the OAuth flows never observe a policy-less identity.
func (s *IdentityService) ResolveCredentialPolicy(ctx context.Context, identity *domain.Identity) (*domain.CredentialPolicy, error) {
	if s.policySvc == nil {
		return nil, fmt.Errorf("identity service is missing credential policy dependency")
	}
	if identity == nil {
		return nil, fmt.Errorf("nil identity")
	}
	if identity.CredentialPolicyID != "" {
		return s.policySvc.GetPolicy(ctx, identity.CredentialPolicyID, identity.AccountID, identity.ProjectID)
	}
	return s.policySvc.EnsureDefaultPolicy(ctx, identity.AccountID, identity.ProjectID)
}
