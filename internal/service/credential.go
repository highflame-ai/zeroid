package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/internal/signing"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
	"github.com/highflame-ai/zeroid/internal/telemetry"
)

// CredentialService handles JWT issuance, rotation, and revocation.
type CredentialService struct {
	reserved *ReservedScopes
	// exchangeOnly lists each exchange-only resource (or namespace) and the
	// one service client that may obtain it on the on-behalf exchange; nil
	// lists none (see exchange_only.go).
	exchangeOnly atomic.Pointer[[]exchangeOnlyEntry]
	repo         *postgres.CredentialRepository
	// principalRefreshRevoker revokes a principal's refresh families during
	// per-principal revocation. Optional; see SetPrincipalRefreshRevoker.
	principalRefreshRevoker PrincipalRefreshRevoker
	// principalRevocationNotifier receives one event per person whose chains
	// were revoked. Optional; see SetPrincipalRevocationNotifier.
	principalRevocationNotifier PrincipalRevocationNotifierFunc
	jwksSvc                     *signing.JWKSService
	policySvc                   *CredentialPolicyService
	attestationRepo             *postgres.AttestationRepository
	issuer                      string
	defaultTTL                  int
	maxTTL                      int
	// auditRetention is how long past expiry an issued_credentials row
	// stays queryable (the evidence clock the cleanup worker prunes on),
	// so the delegation graph survives token expiry. From
	// token.audit_retention_days.
	auditRetention time.Duration
	// statusListIdx allocates a credential's bit position in the deployment's
	// OAuth Token Status List, and statusListURI is the URL that list is
	// published at. Both unset when the deployment publishes no list, and then
	// no token carries the claim. See SetStatusList.
	statusListIdx StatusListIndexer
	statusListURI string
	// revocationDispatcher fans out a RevocationEvent per revoked JTI to the
	// deployer-supplied RevocationNotifier after each revocation commits.
	// Shared with RefreshTokenService so one Server.SetRevocationNotifier call
	// wires every revocation path. Nil-safe: when no dispatcher is attached, or
	// no notifier is set on it, revocation behaviour is unchanged.
	revocationDispatcher *RevocationDispatcher
	// personGrant is the deployer's person-grant ceiling,
	// consulted for every person root. Nil-safe: unset, nothing changes.
	personGrant personGrantState
	// sweeps are the revocation sweeps not yet run (sweepLater), stopped by
	// StopSweeps.
	sweeps sweepSet
	// tree reads registration-tree ancestors and credential lineages for
	// the issuance and introspection guards (SetIdentityTree). Unset, every
	// check that needs it refuses: the guards fail closed.
	tree identityTreeReader
	// scopeRules is the stricter scope rules' mode. Off by default; shadow
	// only counts what they would change.
	scopeRules scopeRulesState
}

// identityTreeReader is what the tree guards read: an identity's ancestor
// chain (the identity first), and the identities a credential and the
// credentials it was delegated from were issued to.
// postgres.IdentityRepository implements it.
type identityTreeReader interface {
	AncestorChain(ctx context.Context, fromID, accountID, projectID string) ([]postgres.Ancestor, error)
	CredentialLineage(ctx context.Context, jti string) ([]postgres.LineageIdentity, error)
}

// SetIdentityTree wires the reads the issuance and introspection guards use
// to refuse a token that speaks for, or acts as, an identity at or below one
// that is not active. Wired once at server construction.
func (s *CredentialService) SetIdentityTree(t identityTreeReader) {
	s.tree = t
}

// checkAncestorsUsable refuses issuance to an identity any of whose ancestors
// in the registration tree is not active, is suspended, or has expired, so a
// stopped tree stops minting at once, before (and whether or not) the
// deactivation walk reaches the identities below. One statement of at most
// postgres.MaxTreeDepth primary-key lookups, run only for an identity that
// has a parent; any failure to read the chain refuses.
// ErrIdentityTreeUnavailable marks an issuance refused because the
// identities above the subject, or the delegation chain, could not be read:
// a server-side failure, not a stopped identity. It accompanies
// domain.ErrIdentityNotUsable, so callers that refuse on that keep doing so;
// one that must not treat a passing failure as final checks for this first.
var ErrIdentityTreeUnavailable = errors.New("the identity tree could not be read")

func (s *CredentialService) checkAncestorsUsable(ctx context.Context, identity *domain.Identity) error {
	if identity.ParentIdentityID == "" {
		return nil
	}
	if s.tree == nil {
		return fmt.Errorf("%w: the registration tree above it cannot be checked", domain.ErrIdentityNotUsable)
	}
	chain, err := s.tree.AncestorChain(ctx, identity.ParentIdentityID, identity.AccountID, identity.ProjectID)
	if err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Msg("issuance: could not read the registration tree above the identity; refusing")
		return fmt.Errorf("%w: the registration tree above it could not be read: %w", domain.ErrIdentityNotUsable, ErrIdentityTreeUnavailable)
	}
	if err := usableChain(chain); err != nil {
		return fmt.Errorf("%w: %w, above it in the registration tree", domain.ErrIdentityNotUsable, err)
	}
	return nil
}

// identityChainRefusal reports why a token may not speak for, or act as, the
// identity id in its tenant: the identity, or an identity above it in the
// registration tree, is not active and unexpired, or the identity no longer
// exists. "" means it may. err is a failure to read, never a refusal.
func (s *CredentialService) identityChainRefusal(ctx context.Context, id, accountID, projectID string) (string, error) {
	chain, err := s.tree.AncestorChain(ctx, id, accountID, projectID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Sprintf("identity %s no longer exists", id), nil
	case errors.Is(err, postgres.ErrBrokenAncestorChain):
		return fmt.Sprintf("the registration tree above identity %s is broken", id), nil
	case err != nil:
		return "", err
	}
	if err := usableChain(chain); err != nil {
		return fmt.Sprintf("%s, at or above identity %s in the registration tree", err, id), nil
	}
	return "", nil
}

// lineageRefusal reports why a token delegated from the credential jti may
// not be issued or honoured: an identity that credential, or any credential
// it was delegated from, was issued to (the chain's principal and every
// actor) is not usable, or sits below an identity that is not. "" means
// every one is usable. err is a failure to read, never a refusal.
func (s *CredentialService) lineageRefusal(ctx context.Context, jti string) (string, error) {
	ids, err := s.tree.CredentialLineage(ctx, jti)
	if errors.Is(err, postgres.ErrBrokenLineage) || errors.Is(err, postgres.ErrLineageTooLong) {
		return err.Error(), nil
	}
	if err != nil {
		return "", err
	}
	return s.lineageIdentitiesRefusal(ctx, ids)
}

// lineageIdentitiesRefusal is lineageRefusal for a chain already read.
func (s *CredentialService) lineageIdentitiesRefusal(ctx context.Context, ids []postgres.LineageIdentity) (string, error) {
	for _, li := range ids {
		if reason, err := s.identityChainRefusal(ctx, li.IdentityID, li.AccountID, li.ProjectID); reason != "" || err != nil {
			return reason, err
		}
	}
	return "", nil
}

// checkLineageUsable refuses a delegated issuance whose parent credential
// (parentJTI) speaks for or acts as an identity that is stopped: not active,
// expired, or below one that is. The actor the new token is issued to is
// checked separately (checkAncestorsUsable and the status checks). A parent
// delegated from more than postgres.MaxLineageDepth credentials is
// ErrDelegationChainTooLong. Any failure to read refuses.
func (s *CredentialService) checkLineageUsable(ctx context.Context, parentJTI string) error {
	if s.tree == nil {
		return fmt.Errorf("%w: the delegation chain cannot be checked", domain.ErrIdentityNotUsable)
	}
	ids, err := s.tree.CredentialLineage(ctx, parentJTI)
	var reason string
	switch {
	case errors.Is(err, postgres.ErrLineageTooLong):
		return fmt.Errorf("%w: %w", ErrDelegationChainTooLong, err)
	case errors.Is(err, postgres.ErrBrokenLineage):
		reason, err = err.Error(), nil
	case err == nil:
		reason, err = s.lineageIdentitiesRefusal(ctx, ids)
	}
	if err != nil {
		log.Warn().Err(err).Str("parent_jti", parentJTI).Msg("issuance: could not read the identities the delegation chain speaks for; refusing")
		return fmt.Errorf("%w: the delegation chain could not be checked: %w", domain.ErrIdentityNotUsable, ErrIdentityTreeUnavailable)
	}
	if reason != "" {
		return fmt.Errorf("%w: the token it is delegated from speaks for or acts as a stopped identity: %s", domain.ErrIdentityNotUsable, reason)
	}
	return nil
}

// credentialTreeRefusal reports why an issued, unrevoked, unexpired
// credential is no longer active: the identity it was issued to, an identity
// a credential it was delegated from was issued to, or an identity above any
// of them in the registration tree, is not active and unexpired.
func (s *CredentialService) credentialTreeRefusal(ctx context.Context, cred *domain.IssuedCredential) (string, error) {
	if s.tree == nil {
		return "the registration tree cannot be checked", nil
	}
	if cred.IdentityID != nil && *cred.IdentityID != "" {
		if reason, err := s.identityChainRefusal(ctx, *cred.IdentityID, cred.AccountID, cred.ProjectID); reason != "" || err != nil {
			return reason, err
		}
	}
	if cred.ParentJTI != "" {
		return s.lineageRefusal(ctx, cred.ParentJTI)
	}
	return "", nil
}

// NewCredentialService creates a new CredentialService.
func NewCredentialService(
	repo *postgres.CredentialRepository,
	jwksSvc *signing.JWKSService,
	policySvc *CredentialPolicyService,
	attestationRepo *postgres.AttestationRepository,
	issuer string,
	defaultTTL, maxTTL, auditRetentionDays int,
) *CredentialService {
	// Clamp defensively: this constructor is also reached from tests and
	// external tools that bypass Config.Validate. A non-positive value would
	// stamp AuditRetentionUntil at or before expiry (degrading the graph back
	// to delete-at-expiry); an enormous value would overflow the
	// days→Duration multiplication into a negative duration (same effect,
	// worse). Both collapse to safe bounds — misconfiguration must never
	// erase evidence. Bounds shared with Config.Validate via domain.
	if auditRetentionDays <= 0 {
		auditRetentionDays = domain.DefaultAuditRetentionDays
	} else if auditRetentionDays > domain.MaxAuditRetentionDays {
		auditRetentionDays = domain.MaxAuditRetentionDays
	}
	return &CredentialService{
		repo:            repo,
		jwksSvc:         jwksSvc,
		policySvc:       policySvc,
		attestationRepo: attestationRepo,
		issuer:          issuer,
		defaultTTL:      defaultTTL,
		maxTTL:          maxTTL,
		auditRetention:  time.Duration(auditRetentionDays) * 24 * time.Hour,
	}
}

// IssueRequest holds parameters for credential issuance.
// TTL defaults to the service default and is capped at MaxTTL.
//
// Authority is enforced through one or two policy layers. IdentityPolicyID
// is the authority ceiling assigned to the identity at registration time
// and is checked for every grant type. CredentialPolicyID is the API
// key's own (optional) restriction and is checked in addition whenever a
// request is api_key-backed. Both must permit the request for issuance
// to succeed (intersection semantics, AWS/GCP/Azure pattern).
type IssueRequest struct {
	Identity           *domain.Identity
	IdentityPolicyID   string // Identity policy — authority ceiling.
	CredentialPolicyID string // API key policy — per-credential restriction (optional).
	Scopes             []string
	TTL                int
	GrantType          domain.GrantType
	Audience           []string
	// DelegatedBy is the WIMSE URI of the orchestrator delegating authority.
	// Set only for token_exchange (RFC 8693) grants.
	DelegatedBy string
	// ParentJTI is the JTI of the orchestrator's credential being exchanged.
	// Used for cascade revocation of delegated credentials.
	ParentJTI string
	// DelegationDepth tracks how deep this credential is in the delegation chain.
	// 0 = direct credential, 1 = first delegation, etc.
	DelegationDepth int
	// ApplicationID is the optional application scope (set when API key is linked to an application).
	ApplicationID string
	// ClientID is the OAuth client that requested this token, emitted as the
	// RFC 9068 §2.2 `client_id` claim.
	//
	// Deliberately separate from ApplicationID even though the
	// authorization_code path passes the same value to both today. They mean
	// different things: ApplicationID is a Highflame application scope an API
	// key may be linked to, and widening it to also mean "OAuth client" would
	// stamp `client_id` onto api_key tokens that have no OAuth client at all.
	// Set only on grants where an OAuth client authenticated or was resolved.
	//
	// This is the claim a resource server looks for to attribute a call to a
	// client — including a partner's, in the MCP interop work. For a CIMD
	// client it is the metadata-document URL, which is the whole of that
	// client's identity, since there is no registration row (issue #325).
	ClientID string
	// SubjectOverride, when non-empty, replaces the default WIMSE URI as the JWT "sub" claim.
	// Used for external principal exchange (sub = external user ID) and authorization_code
	// (sub = authenticated user ID). For NHI grants, leave empty to use the WIMSE URI.
	SubjectOverride string
	// OwnerUserIDOverride sources the owner_user_id claim from the credential's
	// own provenance instead of Identity.OwnerUserID. Set by the api_key grant
	// for auto-provisioned service placeholders: those rows are shared by every
	// key for a product, so their owner is only whoever created the first key.
	OwnerUserIDOverride string
	// ActingUserID is the human an api-key credential was created by. It is
	// identity metadata, not an actor: it never reaches a token's `act` (D6),
	// and since the legacy profile was retired no
	// claim is written from it at all. The accountable human reaches the
	// token as owner_user_id and introspection instead. Kept because the
	// api_key grant still carries the key's creator through issuance.
	ActingUserID string
	// UserEmail and UserName are set for human user tokens.
	UserEmail string
	UserName  string
	// Groups are the person's groups, read from the IdP token through the
	// issuer's claim_mapping.groups (or, on token exchange and a CIBA chain
	// continuation, from the verified parent), and emitted as the RFC 9068
	// §2.2.3.1 `groups` claim. Only on a token whose sub is the person; never
	// from caller input.
	Groups []string
	// ActClaim, when non-nil, is an existing chain's act as issued (a CIBA
	// step-up approved into a requesting chain). Actors takes precedence over
	// it, and it is emitted only when it is already in the rfc8693 shape (see
	// rfc8693Act), since the chain may have been minted under the retired
	// legacy profile and such an act names a delegator, not the current actor.
	ActClaim map[string]any
	// APIKeyID is the API key the api_key grant resolved, emitted as the
	// reserved api_key_id claim. Empty on every other grant.
	APIKeyID string

	// ReservedScopesAuthorized is set only by the api_key grant after it has
	// applied the reserved-scope rules (see ReservedScopes). Without it,
	// IssueCredential refuses any reserved scope.
	ReservedScopesAuthorized bool

	// onBehalfClientID is the service client of an on-behalf exchange, set
	// only by onBehalfExchange. Only it may put a resource listed under that
	// client in service_tokens.exchange_only_resources into aud. Unexported,
	// so no caller outside this package can claim it.
	onBehalfClientID string

	// MaxTTL caps the token's lifetime in seconds after every other clamp.
	// 0 = no extra cap. Set by the api_key grant for reserved scopes.
	MaxTTL int

	// FederatedClientAuth marks a token whose client authenticated with a
	// federated client assertion; see ClientAuthClaim.
	FederatedClientAuth bool
	// AAuthTokenSigner, set only by the AAuth roles (internal/aauth/...),
	// signs the issued token instead of the OAuth access token below: an
	// aa-agent+jwt from the Agent Provider, or an aa-person+jwt from the
	// Person Server, carrying jti, iat and exp as issued here. Everything
	// else is the same as for any grant: identity checks, policy
	// enforcement, the issued_credentials row and revocation. Required with,
	// and only with, GrantTypeAAuthAgent, GrantTypeAAuthSubagent and
	// GrantTypeAAuthPerson.
	AAuthTokenSigner func(jti string, issuedAt, expiresAt time.Time) (string, error)
	// CustomClaims allows callers to add arbitrary key-value pairs to the JWT.
	// This is the extensibility hook for deployment-specific claims.
	CustomClaims map[string]any
	// CredentialExpiresAt is the upper bound on the issued token's exp claim
	// derived from the credential material itself — typically the API key's
	// expires_at for api_key grants. The chokepoint clamps TTL by
	// min(CredentialExpiresAt, Identity.ExpiresAt) so the JWT exp never
	// outlives the authority. Nil means "no per-credential bound."
	CredentialExpiresAt *time.Time
	// MissionID is the delegation-tree-scoped opaque identifier (issue #81).
	// Empty on first issuance — IssueCredential will default it to the new
	// credential's own JTI (this credential becomes the root of a new
	// mission). Non-empty on token_exchange — the caller has resolved the
	// subject_token's mission and is propagating it down the chain.
	MissionID string
	// RefreshFamilyID records the refresh-token family this access token is
	// issued under (authorization_code with a refresh token, refresh_token,
	// and the external-principal exchange with a refresh token), so revoking
	// the family also revokes the access tokens minted from it. Empty for
	// every other issuance.
	RefreshFamilyID string
	// DPoPKeyThumbprint is the base64url JWK thumbprint (RFC 7638 SHA-256) of
	// the client's DPoP public key. When non-empty, the issued JWT carries a
	// cnf.jkt claim binding the token to that key, and token_type is returned
	// as "DPoP" instead of "Bearer" (RFC 9449 §6.1).
	DPoPKeyThumbprint string
	// ResolveIdentityPolicy asks IssueCredential to resolve and enforce the
	// identity's policy when IdentityPolicyID is empty. The OAuth grant paths
	// resolve the policy themselves (and only for grants gated at the identity
	// layer — authorization_code/refresh_token/CIBA tokens minted for a client
	// with no linked identity are deliberately governed by the client, not an
	// identity policy). The three issuance paths that historically bypassed the
	// ceiling — RotateCredential, the admin issue handler, and post-attestation
	// verification — set this so the chokepoint resolves the identity's policy
	// (own CredentialPolicyID, else tenant default) and enforces it. Leaving it
	// false preserves the prior behavior for every other caller.
	ResolveIdentityPolicy bool

	// EnforcedIdentityPolicy is the identity's governing policy when the
	// caller has already enforced it and leaves IdentityPolicyID empty so the
	// chokepoint does not enforce it again (a CIBA step-up into a requesting
	// chain, which enforces it against the chain's grant type, not CIBA's).
	// IssueCredential never enforces it; it uses it only for the choices a
	// governing policy makes beyond enforcement: the typ header and the
	// ceiling-rule count. Ignored when IdentityPolicyID resolves a policy.
	EnforcedIdentityPolicy *domain.CredentialPolicy

	// PrincipalType, PrincipalSub and PrincipalIss name the principal whose
	// authority the chain uses (RFC 8693 §4.1). Token exchange sets all three
	// from the parent, because a child inherits its chain's principal and
	// never re-derives it. Every other path leaves PrincipalType and
	// PrincipalSub empty and IssueCredential derives them: a user when
	// SubjectOverride is set (exactly the six grants that mint for a person),
	// a workload otherwise. PrincipalIss may be set on its own, by the refresh
	// grant, to carry a federated user's issuer across rotation.
	PrincipalType domain.PrincipalType
	PrincipalSub  string
	PrincipalIss  string

	// Actors is the RFC 8693 §4.1 actor chain for a delegated token: the
	// current actor first, prior actors after it, most recent first. Capped
	// at domain.MaxActorChainDepth.
	Actors []domain.Actor

	// UserGrantBounded marks a grant whose user principal's grant is itself
	// bounded — a delegated user chain (by its parent), ID-JAG (by the IdP),
	// authorization_code and refresh (by consent), a CIBA step-up into a
	// requesting chain (by that chain) — so a user-subject token
	// is capped by the policy's user_grant_scopes instead of allowed_scopes
	// (D10). Left false on the trusted-broker, ID-token and CIBA roots, which
	// are bounded only by the caller's request and so keep allowed_scopes
	// until the ceiling rule enforces on them. No effect on a workload
	// principal.
	UserGrantBounded bool

	// ScopeCeilingUnbounded is set by the api_key and NHI jwt_bearer grants
	// when every scope ceiling they applied was empty (the key, the key's
	// policy, the identity's policy, the deprecated identity list), so a
	// workload subject got whatever scope it named. RequestBoundedRoot is set
	// by the user-subject roots the design calls bounded only by the
	// caller's request: the trusted broker (without a server-defined audience
	// profile), ID-token exchange and CIBA. Both feed the ceiling rule (P1),
	// which counts in phase 1 and refuses in phase 2.
	ScopeCeilingUnbounded bool
	RequestBoundedRoot    bool

	// TrustedRole is the role a trusted service asserted on the external
	// principal exchange, handed to the person-grant resolver so it can skip a
	// role lookup. Set by no other grant.
	TrustedRole string

	// PersonGrantType names the grant to the person-grant resolver when the
	// grant type alone does not: PersonGrantExternalPrincipal or
	// PersonGrantExternalIDToken. Empty elsewhere.
	PersonGrantType string

	// IdPIssuer and IdPSubject are the IdP's pair for a person the deployer's
	// resolver mapped to its own user (sub), written as user_idp_iss and user_idp_sub
	// after CustomClaims. sub's issuer (user_id_iss) is then ZeroID's.
	IdPIssuer  string
	IdPSubject string

	// ServiceAct is the `act` of an internal service token: the service the
	// grant authenticated as a client, outermost, carrying act.client_id, with
	// the subject token's own act (if any) nested beneath it unchanged. Only
	// the on-behalf exchange and the asserted-tenant grant set it. It is
	// emitted as built, and takes precedence over Actors and ActClaim, because
	// receivers must find the calling service in the same place on every
	// internal service token.
	ServiceAct map[string]any

	// TenantSource, SubjectKind, ResolvedUserID and ResolvedUserSource are the
	// reserved claims of the same name, written only from these fields, after
	// CustomClaims. Only the internal service grants set them.
	TenantSource       string
	SubjectKind        string
	ResolvedUserID     string
	ResolvedUserSource string

	// personGrant is the person-grant decision already made for these scopes
	// by a grant that had to decide before burning a single-use credential.
	personGrant *personGrantDecision
}

// actorChainClaim renders an actor chain as the nested RFC 8693 §4.1 `act`
// claim. The current actor (actors[0]) carries its own attributes; prior
// actors carry only `sub`, since they are informational and access control
// uses only the top-level claims and the current actor. Past
// domain.MaxActorChainDepth the deepest prior actors are dropped, which §4.1
// allows for the same reason.
func actorChainClaim(actors []domain.Actor) map[string]any {
	if len(actors) > domain.MaxActorChainDepth {
		actors = actors[:domain.MaxActorChainDepth]
	}
	var nested map[string]any
	for i := len(actors) - 1; i >= 0; i-- {
		a := map[string]any{"sub": actors[i].Sub}
		if i == 0 {
			if actors[i].IdentityType != "" {
				a["identity_type"] = actors[i].IdentityType
			}
			if actors[i].TrustLevel != "" {
				a["trust_level"] = actors[i].TrustLevel
			}
			if actors[i].ExternalID != "" {
				a["external_id"] = actors[i].ExternalID
			}
			if actors[i].ClientID != "" {
				a["client_id"] = actors[i].ClientID
			}
		}
		if nested != nil {
			a["act"] = nested
		}
		nested = a
	}
	return nested
}

// rfc8693Act returns the `act` claim of a token issued under the rfc8693
// profile, or nil when the token has no actor. An actor chain wins: it is
// built from identity records, so it is in the rfc8693 shape whatever profile
// the chain's earlier tokens were minted under. Without one, a verbatim
// actClaim is used only when it is already in that shape, its outermost level
// carrying the current actor's attributes. A single-level legacy `act` names a
// delegating agent or an end user rather than the current actor, so emitting
// it here would leave the actor's attributes in no claim; the token is then
// issued without `act` and keeps those attributes at the top level.
func rfc8693Act(actors []domain.Actor, actClaim map[string]any) map[string]any {
	if len(actors) > 0 {
		return actorChainClaim(actors)
	}
	if carriesActorAttributes(actClaim) {
		return withoutActorClientID(actClaim)
	}
	return nil
}

// withoutActorClientID returns act without its outermost `client_id`. An `act`
// copied verbatim from an earlier token (a CIBA step-up into a requesting
// chain) keeps its actor, but `act.client_id` records the client the actor
// authenticated as in the grant that minted that earlier token, and nothing
// authenticated it as a client in this one. Copying it would let a token
// carry an actor client authentication its own grant never performed. Nested
// levels never carry it (prior actors carry only `sub`). act itself is not
// modified, since the caller's map may be shared.
func withoutActorClientID(act map[string]any) map[string]any {
	if _, ok := act["client_id"]; !ok {
		return act
	}
	out := make(map[string]any, len(act))
	for k, v := range act {
		if k != "client_id" {
			out[k] = v
		}
	}
	return out
}

// carriesActorAttributes reports whether an `act` claim's outermost level
// carries the current actor's attributes, which only the rfc8693 shape does.
func carriesActorAttributes(act map[string]any) bool {
	for _, k := range []string{"identity_type", "trust_level", "external_id"} {
		if v, _ := act[k].(string); v != "" {
			return true
		}
	}
	return false
}

// recordUnboundedScope implements the ceiling rule's first phase (P1): it
// counts, without refusing, a token issued for a named scope that nothing
// other than the requester bounded. Somewhere in the chain, something other
// than the requester must bound the scopes; these are the issuances where
// nothing did.
//
//   - A workload subject whose every scope ceiling was empty: it got whatever
//     it asked for (api_key, NHI jwt_bearer).
//   - A user-subject root bounded only by the caller's request (trusted
//     broker, ID-token exchange, CIBA) whose governing policy sets neither
//     allowed_scopes nor user_grant_scopes, no person-grant ceiling was
//     enforced, and no Cedar decision exists yet.
//
// Phase 2 refuses these with invalid_scope behind
// workload_subject_requires_ceiling. Counting first, per identity, lets
// owners see in advance which agents enforcement will break.
func (s *CredentialService) recordUnboundedScope(ctx context.Context, req IssueRequest, principal resolvedPrincipal, identityPolicy *domain.CredentialPolicy) {
	if len(req.Scopes) == 0 {
		return
	}
	var root string
	switch {
	case req.ScopeCeilingUnbounded && principal.Type == domain.PrincipalWorkload:
		root = "workload"
	case req.RequestBoundedRoot && principal.Type == domain.PrincipalUser:
		// An enforced person-grant ceiling bounds the root.
		bounded := req.Identity.ScopeCeilingRestricts() || (req.personGrant != nil && req.personGrant.enforced)
		if identityPolicy != nil {
			bounded = bounded || len(identityPolicy.AllowedScopes) > 0 || len(identityPolicy.UserGrantScopes) > 0
		}
		if bounded {
			return
		}
		root = "user"
	default:
		return
	}
	telemetry.WorkloadUnboundedScope.Add(ctx, 1, metric.WithAttributes(
		attribute.String("account_id", req.Identity.AccountID),
		attribute.String("project_id", req.Identity.ProjectID),
		attribute.String("identity_id", req.Identity.ID),
		attribute.String("grant_type", string(req.GrantType)),
		attribute.String("principal_type", root),
	))
	log.Warn().
		Str("identity_id", req.Identity.ID).
		Str("grant_type", string(req.GrantType)).
		Str("principal_type", root).
		Strs("scopes", req.Scopes).
		Msg("ceiling rule: issued named scopes with no configured ceiling; this will be refused once the rule is enforced — configure allowed_scopes, or user_grant_scopes for a user grant")
}

// accessTokenTyp chooses the access token's JOSE typ header (D9).
//
// Two specs ZeroID follows disagree, and a token can satisfy only one:
// RFC 9068 §2.1 types a JWT access token "at+jwt", so a resource server can
// tell it apart from an ID token; JWT-SVID §2.3 allows only "JWT" or "JOSE".
// Every access token is "at+jwt" by default, whatever the tenant's token
// profile, or "JWT" when the identity's governing policy chooses it, for
// agents whose tokens must stay valid JWT-SVIDs. A grant with no identity
// policy gets the default.
//
// Only the governing (identity) policy decides. A header has no
// narrowest-wins meaning, so an API key's own policy does not override it.
func accessTokenTyp(identityPolicy *domain.CredentialPolicy) string {
	if identityPolicy != nil && identityPolicy.JWTTyp == domain.JWTTypJWT {
		return domain.JWTTypJWT
	}
	return domain.JWTTypAccessToken
}

// resolvedPrincipal is the principal a credential's chain acts for.
type resolvedPrincipal struct {
	Type domain.PrincipalType
	Sub  string
	Iss  string
}

// resolvePrincipal decides the principal for a credential. The subject is
// decided once, here, for every issuance path, so no grant can disagree with
// another about who a chain acts for.
//
//   - An exchange passes its parent's principal through unchanged.
//   - SubjectOverride is set by exactly the six grants that mint for a person
//     (authorization_code, refresh_token, CIBA, ID-JAG, ID-token exchange, the
//     trusted-broker principal exchange), so its presence means a user subject.
//   - Every other grant mints for the identity itself: a workload subject.
//
// The issuer of a user subject is the upstream IdP's when the grant is
// federated (the reserved user_id_iss claim the federated grants set), so the
// pair is an RFC 9493 iss_sub identifier and two IdPs' `alice` never collide.
// A user ZeroID resolved locally, and every workload, take ZeroID's own issuer.
func (s *CredentialService) resolvePrincipal(req IssueRequest) resolvedPrincipal {
	if req.PrincipalType != "" {
		return resolvedPrincipal{Type: req.PrincipalType, Sub: req.PrincipalSub, Iss: req.PrincipalIss}
	}
	if req.SubjectOverride == "" {
		return resolvedPrincipal{Type: domain.PrincipalWorkload, Sub: req.Identity.WIMSEURI, Iss: s.issuer}
	}
	iss := req.PrincipalIss
	if iss == "" {
		if upstream, ok := req.CustomClaims["user_id_iss"].(string); ok && upstream != "" {
			iss = upstream
		}
	}
	if iss == "" {
		iss = s.issuer
	}
	return resolvedPrincipal{Type: domain.PrincipalUser, Sub: req.SubjectOverride, Iss: iss}
}

// ErrGrantTypeNotIssuable is returned when a grant type is requested outside
// the endpoint that alone may mint it: an AAuth agent token anywhere but the
// Agent Provider, an AAuth bridge token without its parent agent token.
var ErrGrantTypeNotIssuable = errors.New("grant type is issued only by its own endpoint")

// ErrCredentialNotRotatable is returned for a credential that rotation would
// turn into a different kind of token. See RotateCredential.
var ErrCredentialNotRotatable = errors.New("credential cannot be rotated")

// checkAAuthIssuance keeps the AAuth grant types to their own endpoints, so
// no other path (an admin issue, a rotation) mints an OAuth token labelled as
// an agent or person token, or such a token under another grant type.
//
// The grant type is compared in its short form: a caller may send the URN.
// The bridge rule only requires a parent; the bridge grant itself checks that
// the parent is a live agent token before it asks for one.
func checkAAuthIssuance(req IssueRequest) error {
	g := domain.NormalizeGrantType(string(req.GrantType))
	switch {
	case req.AAuthTokenSigner != nil && !g.IsAAuthSigned():
		return fmt.Errorf("%w: an AAuth token signer is only for %s, %s, %s and %s", ErrGrantTypeNotIssuable,
			domain.GrantTypeAAuthAgent, domain.GrantTypeAAuthSubagent, domain.GrantTypeAAuthPerson, domain.GrantTypeAAuthAuth)
	case g.IsAAuthSigned() && req.AAuthTokenSigner == nil:
		return fmt.Errorf("%w: %s is minted only at its AAuth endpoint", ErrGrantTypeNotIssuable, req.GrantType)
	case g == domain.GrantTypeAAuthRefresh:
		return fmt.Errorf("%w: %s is a credential policy opt-in, never issued", ErrGrantTypeNotIssuable, req.GrantType)
	case g.RequiresParent() && req.ParentJTI == "":
		return fmt.Errorf("%w: %s needs its parent token", ErrGrantTypeNotIssuable, req.GrantType)
	}
	return nil
}

// ErrScopesNotAllowed is returned when one or more requested scopes are not in the identity's AllowedScopes list.
var ErrScopesNotAllowed = fmt.Errorf("one or more requested scopes are not permitted for this identity")

// ErrDelegationChainTooLong is returned when a token would be delegated from
// more than postgres.MaxLineageDepth credentials. Its text is the OAuth
// error_description, so it names the limit and nothing about the chain.
var ErrDelegationChainTooLong = fmt.Errorf("the delegation chain is longer than %d credentials", postgres.MaxLineageDepth)

// issueTTL is IssueCredential's token lifetime in seconds: the request's or the
// default, capped by the service maximum, the identity's and credential's
// remaining lifetimes, and req.MaxTTL. requested reports whether the caller
// named a lifetime.
func (s *CredentialService) issueTTL(req IssueRequest) (ttl int, requested bool, err error) {
	ttl = req.TTL
	// A grant that names no lifetime gets the server default, which a stricter
	// policy shortens (clampDefaultTTLToPolicy) instead of refusing. Only a
	// lifetime the caller asked for is held to the policy as a hard limit.
	requested = ttl > 0
	if ttl <= 0 {
		ttl = s.defaultTTL
	}
	if ttl > s.maxTTL {
		ttl = s.maxTTL
	}
	// Clamp TTL by the authority's remaining lifetime. A JWT whose exp
	// claim outlives its authority window would still verify locally
	// (tokens.verify() doesn't check revocation) for the gap between
	// authority-expiry and JWT-exp. Clamping here makes time-bound
	// authority an enforced invariant on the issued token itself, not
	// just on the cascade-revocation side.
	//
	// Both bounds (identity + per-credential) are min-combined with the
	// requested TTL. Already-expired authority short-circuits to error
	// — IssueCredential's IsExpired() check normally catches the identity
	// case first; here we also defend against per-credential expiry that
	// the chokepoint doesn't otherwise see.
	clampNow := time.Now()
	if req.Identity.ExpiresAt != nil {
		remaining := int(req.Identity.ExpiresAt.Sub(clampNow).Seconds())
		if remaining <= 0 {
			return 0, false, fmt.Errorf("%w: identity expired at %s", domain.ErrIdentityExpired, req.Identity.ExpiresAt.Format(time.RFC3339))
		}
		if ttl > remaining {
			// Debug level: a busy agent making frequent requests near its
			// expiry would emit this on every issuance — that's normal
			// near-end-of-life behavior, not something operators need
			// flagged at Info. Enable debug logging when diagnosing
			// surprises about shorter-than-expected token lifetimes.
			log.Debug().
				Str("identity_id", req.Identity.ID).
				Int("requested_ttl", ttl).
				Int("identity_remaining_seconds", remaining).
				Msg("clamping token TTL to identity remaining lifetime")
			ttl = remaining
		}
	}
	if req.CredentialExpiresAt != nil {
		remaining := int(req.CredentialExpiresAt.Sub(clampNow).Seconds())
		if remaining <= 0 {
			return 0, false, fmt.Errorf("%w: credential expired at %s", domain.ErrCredentialExpired, req.CredentialExpiresAt.Format(time.RFC3339))
		}
		if ttl > remaining {
			log.Debug().
				Str("identity_id", req.Identity.ID).
				Int("requested_ttl", ttl).
				Int("credential_remaining_seconds", remaining).
				Msg("clamping token TTL to credential remaining lifetime")
			ttl = remaining
		}
	}
	if req.MaxTTL > 0 && ttl > req.MaxTTL {
		ttl = req.MaxTTL
	}
	return ttl, requested, nil
}

// IssueCredential issues a short-lived JWT for an identity.
//
// Gate: identities not in a usable status never receive a fresh credential.
// This is the authoritative chokepoint — every issuance path in the codebase
// (admin /credentials/issue, oauth grants, RotateCredential, attestation
// verification) funnels through here. Per-grant checks elsewhere remain as
// defense-in-depth and for better error messages, but this gate is the
// guarantee that bypasses via a new or forgotten path still fail closed.
func (s *CredentialService) IssueCredential(ctx context.Context, req IssueRequest) (*domain.AccessToken, *domain.IssuedCredential, error) {
	if req.Identity == nil {
		return nil, nil, fmt.Errorf("identity is required")
	}
	// The stricter scope rules' shadow count (nil when off) attributes the
	// request to the identity and client the token is for.
	trace := scopeTraceFrom(ctx)
	trace.setIdentity(req.Identity)
	trace.setClientID(req.ClientID)
	if !req.Identity.Status.IsUsable() {
		return nil, nil, fmt.Errorf("%w (status: %s)", domain.ErrIdentityNotUsable, req.Identity.Status)
	}
	if req.Identity.IsExpired() {
		// Fail-closed even when the cleanup worker hasn't yet swept the
		// identity into status=deactivated. The check at this chokepoint
		// is what guarantees no grant path can mint a token past the
		// authority's expiry window, regardless of worker timing.
		return nil, nil, fmt.Errorf("%w: identity expired at %s", domain.ErrIdentityExpired, req.Identity.ExpiresAt.Format(time.RFC3339))
	}
	// Nor does an identity below one that is no longer active, nor a token
	// delegated from one that speaks for or acts as such an identity
	// (docs/identity-tree.md).
	if err := s.checkAncestorsUsable(ctx, req.Identity); err != nil {
		return nil, nil, err
	}
	if req.ParentJTI != "" {
		if err := s.checkLineageUsable(ctx, req.ParentJTI); err != nil {
			return nil, nil, err
		}
	}
	// EnforcePolicy holds a chain to the same limit; this covers the grants
	// no credential policy governs.
	if req.DelegationDepth > domain.MaxDelegationDepthLimit {
		return nil, nil, errDelegationDepthLimit(req.DelegationDepth)
	}

	ttl, ttlRequested, err := s.issueTTL(req)
	if err != nil {
		return nil, nil, err
	}
	if req.GrantType == "" {
		req.GrantType = domain.GrantTypeClientCredentials
	}
	if err := checkAAuthIssuance(req); err != nil {
		return nil, nil, err
	}

	// The principal is decided first: the person-grant ceiling applies only
	// to a person root, and a policy can require a user subject
	// (required_principal_type).
	principal := s.resolvePrincipal(req)

	// A person's own token is bounded by the deployer's ceiling for that
	// person before any other check sees its scopes.
	if err := s.decidePersonGrant(ctx, &req); err != nil {
		return nil, nil, err
	}

	// Reserved scopes are issued only through the api_key grant's checks; an
	// unbounded ceiling, an exchange or any other grant never yields one.
	if r := s.reserved.in(req.Scopes); len(r) > 0 && !req.ReservedScopesAuthorized {
		trace.refusedByReservedScopes()
		return nil, nil, fmt.Errorf("%w: %q is issued only on the api_key grant, from a key that lists it", ErrScopesNotAllowed, r[0])
	}

	// The identity's allowed_scopes is its absolute ceiling (RFC 7591 §2 client
	// `scope`): no token for this identity may carry a scope outside it, under
	// any grant and whether the identity acts on its own authority or for a
	// person. Credential policies (allowed_scopes, and user_grant_scopes for a
	// chain acting for a person) only narrow within it. The grants narrow to it
	// first (grantScopes); this re-check is the chokepoint, and covers the
	// grants that take their scopes from a person's grant rather than computing
	// them. See docs/scope-ceilings.md. An identity registered by another
	// identity is restricted by its list even when the list is empty, which
	// then admits no scope (domain.Identity.ScopeCeilingRestricts).
	if req.Identity.ScopeCeilingRestricts() && len(req.Scopes) > 0 {
		allowed := make(map[string]bool, len(req.Identity.AllowedScopes))
		for _, s := range req.Identity.AllowedScopes {
			allowed[s] = true
		}
		for _, requested := range req.Scopes {
			if !allowed[requested] {
				trace.identityCeiling(ceilingIdentityScopes, req.Identity)
				return nil, nil, fmt.Errorf("%w: %q not in allowed_scopes", ErrScopesNotAllowed, requested)
			}
		}
	}

	// Enforce credential policies. The identity policy is the authority
	// ceiling attached at identity registration time; the API key policy is
	// an additional per-credential restriction. Both are checked — the
	// issued token is valid only if it satisfies every assigned policy.
	// Intersection semantics fall out naturally: the narrowest policy wins.
	//
	// Why check both even though the subset invariant guarantees
	// key.policy ⊆ identity.policy at creation time?
	//
	// The subset invariant is a point-in-time check. Two writes can break
	// it after the key is created:
	//
	//   1. Admin tightens the identity policy later. Every existing key
	//      whose policy was a valid subset at creation may now be broader
	//      than the current identity policy. If we only enforce the key
	//      policy, those keys keep minting tokens with scopes/TTLs the
	//      security team has since revoked — the tightening never takes
	//      effect until every key is manually rotated.
	//
	//   2. Admin edits an existing key's policy. Unless every update path
	//      re-validates the subset invariant against the current identity
	//      policy (easy to forget; and cross-admin races make this racy
	//      anyway), a bad edit can leave an over-privileged key.
	//
	// Enforcing both layers at every token issuance makes policy drift
	// self-healing: the narrowest currently-active policy wins, without
	// any reconciliation job or per-key migration. This mirrors how AWS
	// STS re-intersects session policies with the IAM policy on every
	// call (not just AssumeRole) — "session policies cannot grant more
	// permissions than those allowed by the identity-based policy."
	//
	// The extra cost is one GetPolicy lookup per token, and only for a key
	// with a policy of its own: a key governed by its identity's policy alone
	// stores none (the common case), and one that names the identity's
	// policy is skipped too, so the hot path pays for exactly one
	// enforcement pass.
	//
	// The identity's governing policy, kept for choices beyond enforcement
	// (the token's typ header). Nil when no identity policy governs the grant.
	// keyPolicy is the API key's own policy, when distinct from it.
	var identityPolicy, keyPolicy *domain.CredentialPolicy
	if s.policySvc != nil {
		var attestationLevel string
		if s.attestationRepo != nil && req.Identity.ID != "" {
			attestationLevel, _ = s.attestationRepo.GetHighestVerifiedLevel(ctx, req.Identity.ID)
		}
		enforceReq := EnforcePolicyRequest{
			TTL:              ttl,
			GrantType:        req.GrantType,
			Scopes:           req.Scopes,
			TrustLevel:       req.Identity.TrustLevel,
			AttestationLevel: attestationLevel,
			DelegationDepth:  req.DelegationDepth,
			PrincipalType:    principal.Type,
			UserGrantBounded: req.UserGrantBounded,
			Resources:        boundResources(req.CustomClaims),
		}

		// Identity policy — governance ceiling.
		//
		// Callers on the OAuth grant paths resolve the identity's policy
		// themselves (via IdentityService.ResolveCredentialPolicy) and pass
		// its ID in IdentityPolicyID — and only do so for grants gated at the
		// identity layer. Three other issuance paths — RotateCredential, the
		// admin issue handler, and post-attestation verification — historically
		// left IdentityPolicyID empty, which turned this "authoritative
		// chokepoint" into a no-op for them and let a since-tightened ceiling be
		// bypassed. They now set ResolveIdentityPolicy so the chokepoint
		// resolves the governing policy when none was supplied, mirroring
		// ResolveCredentialPolicy: prefer the identity's own CredentialPolicyID,
		// else the tenant default (EnsureDefaultPolicy, which always yields a
		// policy so a tenant that never configured one is governed by the
		// default rather than rejected). Callers that pass IdentityPolicyID keep
		// using exactly that policy; we never re-resolve or override it. Callers
		// that neither pass an ID nor opt in are unaffected — preserving the
		// client-gated behavior of authorization_code/refresh_token/CIBA tokens
		// minted for clients with no linked identity.
		identityPolicyID := req.IdentityPolicyID
		if identityPolicyID == "" && req.ResolveIdentityPolicy {
			resolved, err := s.resolveIdentityPolicyID(ctx, req.Identity)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to resolve identity credential policy: %w", err)
			}
			identityPolicyID = resolved
		}

		if identityPolicyID != "" {
			policy, err := s.policySvc.GetPolicy(ctx, identityPolicyID, req.Identity.AccountID, req.Identity.ProjectID)
			if err != nil {
				return nil, nil, fmt.Errorf("identity credential policy %s not found: %w", identityPolicyID, err)
			}
			ttl = clampDefaultTTLToPolicy(ttl, ttlRequested, policy)
			enforceReq.TTL = ttl
			if err := s.policySvc.EnforcePolicy(ctx, policy, enforceReq); err != nil {
				log.Warn().
					Err(err).
					Str("identity_id", req.Identity.ID).
					Str("policy_id", identityPolicyID).
					Str("policy_layer", "identity").
					Msg("Identity policy enforcement denied issuance")
				trace.policyRefused(err, policy, enforceReq, identityPolicyOwner(req.Identity))
				return nil, nil, err
			}
			identityPolicy = policy
		}

		// API key policy — per-credential restriction. Checked only when a
		// distinct policy is supplied; if the API key inherits the identity
		// policy we skip the redundant enforcement. Compared against the
		// resolved identity policy (not the raw request field) so the skip
		// still fires when the identity policy was resolved at this layer.
		if req.CredentialPolicyID != "" && req.CredentialPolicyID != identityPolicyID {
			policy, err := s.policySvc.GetPolicy(ctx, req.CredentialPolicyID, req.Identity.AccountID, req.Identity.ProjectID)
			if err != nil {
				return nil, nil, fmt.Errorf("credential policy %s not found: %w", req.CredentialPolicyID, err)
			}
			ttl = clampDefaultTTLToPolicy(ttl, ttlRequested, policy)
			enforceReq.TTL = ttl
			if err := s.policySvc.EnforcePolicy(ctx, policy, enforceReq); err != nil {
				log.Warn().
					Err(err).
					Str("identity_id", req.Identity.ID).
					Str("policy_id", req.CredentialPolicyID).
					Str("policy_layer", "credential").
					Msg("Credential policy enforcement denied issuance")
				trace.policyRefused(err, policy, enforceReq, ownerAPIKey)
				return nil, nil, err
			}
			keyPolicy = policy
		}
	}

	if identityPolicy == nil && req.EnforcedIdentityPolicy != nil {
		identityPolicy = req.EnforcedIdentityPolicy
	}

	// With token.scope_rules=enforce the stricter scope rules decide the
	// token's scopes here, after every check above and before anything is
	// signed or stored: they judge the request exactly as shadow mode judges
	// the token minted below, refusing it (rules B and C) or dropping the
	// default a request that named no scope was given (rule A). A no-op in
	// any other mode.
	var listings [][]string
	if trace != nil {
		listings = scopeListings(req, principal, identityPolicy, keyPolicy)
	}
	if trace.enforcing() {
		trace.chokepoint(listings)
		trace.listableAt(req, principal, identityPolicy, keyPolicy)
		scopes, err := trace.enforceScopes(req.Scopes)
		if err != nil {
			return nil, nil, err
		}
		req.Scopes = scopes
	}

	now := time.Now()
	expiresAt := now.Add(time.Duration(ttl) * time.Second)
	jti := uuid.New().String()

	// Every token is minted in the RFC 8693 shape: the legacy profile is
	// retired, so there is no tenant setting left to read here. A delegated
	// token's top level describes the principal, so the actor's own
	// attributes move inside the outermost `act`.
	var actClaim map[string]any
	if req.ServiceAct == nil {
		actClaim = rfc8693Act(req.Actors, req.ActClaim)
	}
	// An internal service token's actor is in its ServiceAct, so its top
	// level describes the principal too, as on any delegated token.
	actorsInAct := actClaim != nil || req.ServiceAct != nil

	// Resolve mission_id (issue #81). Caller (token_exchange) propagates it
	// from the subject_token; first-issuance grants leave it empty and we
	// default to this credential's own JTI — making this credential the
	// root of a new delegation tree. The value is opaque to consumers; the
	// "happens to be a JTI" detail must not leak through any API.
	missionID := req.MissionID
	if missionID == "" {
		missionID = jti
	}

	// Build JWT
	token := jwt.New()
	_ = token.Set(jwt.IssuerKey, s.issuer)
	// RFC 8693 §4.1 / RFC 9068 §2.2: `sub` is the principal whose authority
	// is used, fixed for the life of the chain. resolvePrincipal decides it
	// once for every issuance path: the identity's own WIMSE URI on a
	// workload grant, the person a SubjectOverride names, and on an exchange
	// the parent's principal rather than the actor.
	sub := principal.Sub
	_ = token.Set(jwt.SubjectKey, sub)
	_ = token.Set(jwt.IssuedAtKey, now)
	_ = token.Set(jwt.ExpirationKey, expiresAt)
	_ = token.Set(jwt.JwtIDKey, jti)
	_ = token.Set("account_id", req.Identity.AccountID)
	_ = token.Set("project_id", req.Identity.ProjectID)
	_ = token.Set("grant_type", string(req.GrantType))

	// Identity claims. external_id, identity_type and trust_level are the
	// actor's own attributes; on an exchange they are carried inside the
	// outermost `act` instead, because the top level describes the person.
	if !actorsInAct {
		_ = token.Set("external_id", req.Identity.ExternalID)
		_ = token.Set("identity_type", string(req.Identity.IdentityType))
		_ = token.Set("trust_level", string(req.Identity.TrustLevel))
	}
	_ = token.Set("sub_type", string(req.Identity.SubType))
	_ = token.Set("status", string(req.Identity.Status))

	// Owner: the human accountable for this credential. Distinct from:
	//   - sub (the principal itself)
	//   - act.sub (the end user the principal is acting on behalf of)
	//
	// Normally the identity's registered owner. OwnerUserIDOverride wins when
	// set, because a shared placeholder identity's owner is not accountable for
	// a credential someone else provisioned under it (see the field doc).
	owner := req.Identity.OwnerUserID
	if req.OwnerUserIDOverride != "" {
		owner = req.OwnerUserIDOverride
	}
	if owner != "" {
		_ = token.Set("owner_user_id", owner)
	}

	if req.DelegationDepth > 0 {
		_ = token.Set("delegation_depth", req.DelegationDepth)
	}

	// Identity metadata — embedded so downstream services can
	// make identity-aware decisions without calling back to ZeroID.
	if req.Identity.Name != "" {
		_ = token.Set("name", req.Identity.Name)
	} else if req.UserName != "" {
		// No principal-specific name (e.g. the trusted external-principal
		// exchange, where the minted principal is an ephemeral service
		// identity acting on behalf of a human). Fall back to the acting
		// user's display name so the OIDC-standard `name` claim (RFC 7519 /
		// OpenID Connect) is populated for spec-compliant clients that read
		// it. `user_name` below still carries the value verbatim; this only
		// mirrors it into the reserved `name` claim when nothing else owns it.
		_ = token.Set("name", req.UserName)
	}
	if req.Identity.Framework != "" {
		_ = token.Set("framework", req.Identity.Framework)
	}
	if req.Identity.Version != "" {
		_ = token.Set("version", req.Identity.Version)
	}
	if req.Identity.Publisher != "" {
		_ = token.Set("publisher", req.Identity.Publisher)
	}
	if len(req.Identity.Capabilities) > 0 && string(req.Identity.Capabilities) != "[]" {
		_ = token.Set("capabilities", req.Identity.Capabilities)
	}

	// JWT-SVID §3 requires `aud` to be present on every issued token. Default
	// to the issuer URL when no audience was supplied so tokens remain
	// interoperable with spec-compliant verifiers (e.g., pkg/authjwt).
	aud := req.Audience
	if len(aud) == 0 {
		aud = []string{s.issuer}
	}
	_ = token.Set(jwt.AudienceKey, aud)
	if len(req.Scopes) > 0 {
		_ = token.Set("scopes", req.Scopes)
	}
	if req.ApplicationID != "" {
		_ = token.Set("application_id", req.ApplicationID)
	}
	// RFC 9068 §2.2 `client_id` is set after CustomClaims, below. It is emitted
	// alongside `application_id` rather than replacing it: the
	// authorization_code path has been setting `application_id` to the
	// client_id since long before this claim existed, so anything already
	// keying on that keeps working. New consumers should read `client_id` —
	// the registered name, and the one a resource server that has never seen
	// our stack will look for.
	if req.FederatedClientAuth {
		_ = token.Set(ClientAuthClaim, ClientAuthFederatedAssertion)
	}
	if req.UserEmail != "" {
		_ = token.Set("user_email", req.UserEmail)
	}
	if req.UserName != "" {
		_ = token.Set("user_name", req.UserName)
	}

	// Custom claims — extensibility hook for deployment-specific data.
	for k, v := range req.CustomClaims {
		_ = token.Set(k, v)
	}
	// client_id and act identify the client and the actor a resource server
	// attributes the call to, so they are only ever the grant's own values,
	// never CustomClaims (every grant filters caller input against
	// reservedClaims, but internal callers pass CustomClaims too). act is set
	// below, from the grant, or not at all.
	_ = token.Remove("client_id")
	if req.ClientID != "" {
		_ = token.Set("client_id", req.ClientID)
	}
	_ = token.Remove("act")

	// mission_id is set after CustomClaims, not before: every grant filters
	// caller input against reservedClaims, but internal callers also pass
	// CustomClaims, and the lineage a token is grafted onto must come from the
	// exchange's own resolution of the parent and nothing else.
	_ = token.Set("mission_id", missionID)

	// api_key_id: like mission_id, only ever the grant's own value, so neither
	// CustomClaims nor a later exchange from this token can carry one.
	_ = token.Remove("api_key_id")
	if req.APIKeyID != "" {
		_ = token.Set("api_key_id", req.APIKeyID)
	}

	// tenant_source and resolved_user_id/_source: like mission_id, never from
	// CustomClaims. Every grant filters caller input against reservedClaims,
	// but internal callers pass CustomClaims too, and a receiver trusts these
	// claims to describe how ZeroID itself chose the tenant and the user, and
	// what the subject was. Only the internal service grants set them, from
	// their own resolution.
	for k, v := range map[string]string{
		"tenant_source":        req.TenantSource,
		"subject_kind":         req.SubjectKind,
		"resolved_user_id":     req.ResolvedUserID,
		"resolved_user_source": req.ResolvedUserSource,
	} {
		_ = token.Remove(k)
		if v != "" {
			_ = token.Set(k, v)
		}
	}

	// user_idp_iss / user_idp_sub: like mission_id, only ever the grant's own values.
	_ = token.Remove("user_idp_iss")
	_ = token.Remove("user_idp_sub")
	// Only on a token whose sub is the person, which `sub` being the chain's
	// principal makes exactly a user-principal token.
	if req.IdPSubject != "" && principal.Type == domain.PrincipalUser {
		_ = token.Set("user_idp_iss", req.IdPIssuer)
		_ = token.Set("user_idp_sub", req.IdPSubject)
	}

	// RFC 9068 §2.2.3.1 `groups`: the person's IdP groups, only ever the
	// grant's own value and only on a token whose sub is the person, like
	// user_idp_sub.
	_ = token.Remove("groups")
	if len(req.Groups) > 0 && principal.Type == domain.PrincipalUser {
		_ = token.Set("groups", slices.Clone(req.Groups))
	}

	// RFC 9068 §2.2.3.1 `roles`: the person grant's roles, on a person root
	// only. Removed from every other token, so nothing below a root and no
	// caller-supplied claim can carry it.
	_ = token.Remove("roles")
	if isPersonRoot(req, principal) && req.personGrant != nil && len(req.personGrant.roles) > 0 {
		_ = token.Set("roles", req.personGrant.roles)
	}

	// The principal's type is a private claim (RFC 7519 §4.3): no standard
	// claim says whether `sub` is a person or a workload. Reserved, and set
	// after CustomClaims, so it is only ever ZeroID's own derivation. Its
	// presence is also how every reader tells this shape from a legacy token
	// still in flight, so it is emitted on every token ZeroID mints.
	_ = token.Set("principal_type", string(principal.Type))
	// With `sub`, the issuer forms the RFC 9493 iss_sub identifier, so two
	// IdPs' `alice` never collide. Carried on every user-subject token,
	// including exchanged ones.
	if principal.Type == domain.PrincipalUser {
		_ = token.Set("user_id_iss", principal.Iss)
	}
	// RFC 9068 §2.2.3 `scope`: the space-delimited string a 9068 resource
	// server reads, emitted beside the `scopes` array until consumers move.
	if len(req.Scopes) > 0 {
		_ = token.Set("scope", strings.Join(req.Scopes, " "))
	}
	// RFC 8693 §4.1 `act`: the current actor outermost, prior actors
	// nested. Only workloads appear; the person is `sub`, never an actor.
	//
	// ActingUserID never becomes `act` here (D6). Only the api_key grant
	// sets it, to the key's creator, and the creator is not acting: §4.1
	// reserves `act` for the party currently acting, and reading it as
	// "the human" is what let one person's brokered credentials be used
	// for every agent whose key they created. An
	// api-key token is a workload-subject token with no actor; the creator
	// stays identity metadata, carried in owner_user_id and returned by
	// introspection.
	if req.ServiceAct != nil {
		_ = token.Set("act", req.ServiceAct)
	} else if actClaim != nil {
		_ = token.Set("act", actClaim)
	}

	// Sign with the issuer's current key, or the one the request asked for. See
	// accessTokenTyp for typ.
	typ := accessTokenTyp(identityPolicy)
	// Checked on the assembled token, after CustomClaims, so the aud a third
	// party will match is the one checked, however it got there.
	exchangeOnly := false
	if req.AAuthTokenSigner == nil {
		signedAud, _ := token.Audience()
		exchangeOnly, err = s.checkExchangeOnly(req.onBehalfClientID, signedAud)
		if err != nil {
			return nil, nil, err
		}
		// An assertion for a third party, not an access token (see
		// exchange_only.go). It is presented without a DPoP proof, so it is
		// not bound to the key of the proof sent with the request.
		if exchangeOnly {
			typ = domain.JWTTypJWT
			req.DPoPKeyThumbprint = ""
			_ = token.Set(domain.ClaimExchangeOnly, true)
		}
	}

	// DPoP binding: embed cnf.jkt so resource servers can match the proof key (RFC 9449 §6.1).
	if req.DPoPKeyThumbprint != "" {
		_ = token.Set("cnf", map[string]string{"jkt": req.DPoPKeyThumbprint})
	}

	// The status list pointer (draft-ietf-oauth-status-list §5): the bit
	// position this credential occupies, and the URL the list is published at.
	// Allocated before signing because the index is inside the signature, and
	// recorded on the row so the bit comes from the same is_revoked state every
	// other revocation reader sees. An assertion for a third party is not an
	// access token and carries no pointer.
	var statusListIdx *int64
	if s.statusListIdx != nil && req.AAuthTokenSigner == nil && !exchangeOnly {
		idx, idxErr := s.statusListIdx.NextStatusListIndex(ctx)
		if idxErr != nil {
			return nil, nil, fmt.Errorf("failed to allocate a status list index: %w", idxErr)
		}

		statusListIdx = &idx
		_ = token.Set(domain.ClaimStatusList, map[string]any{"idx": idx, "uri": s.statusListURI})
	}

	var signed []byte
	var signErr error
	if req.AAuthTokenSigner != nil {
		// An AAuth agent or person token: its own format and key. The
		// OAuth claims built above are not signed.
		var aauthToken string
		aauthToken, signErr = req.AAuthTokenSigner(jti, now, expiresAt)
		if signErr == nil && aauthToken == "" {
			signErr = errors.New("AAuth token signer returned no token")
		}
		signed = []byte(aauthToken)
	} else {
		key := s.accessTokenKey(ctx)
		// The third party an exchange-only token is for does not know ML-DSA.
		if exchangeOnly && jwtalg.IsMLDSA(key.Alg.String()) {
			return nil, nil, oauthBadRequestCause(oautherror.InvalidRequest,
				"a post-quantum token cannot be issued for this audience", ErrExchangeOnlyResource)
		}
		signed, signErr = jwt.Sign(token, key.Option(typ))
	}
	if signErr != nil {
		return nil, nil, fmt.Errorf("failed to sign JWT: %w", signErr)
	}

	// Persist credential record. AuditRetentionUntil (evidence clock) is
	// stamped at issuance so the row outlives the token: the delegation
	// graph reads expired rows within the retention window (see the
	// cleanup worker's two-clock prune).
	auditRetentionUntil := expiresAt.Add(s.auditRetention)
	// The binding as signed, however it got there. An AAuth token has its own
	// claims, not these.
	recordedAud, resourceBound := req.Audience, false
	if req.AAuthTokenSigner == nil {
		recordedAud, _ = token.Audience()
		resourceBound = token.Has("resource")
	}
	cred := &domain.IssuedCredential{
		ID:                  uuid.New().String(),
		IdentityID:          stringPtrOrNil(req.Identity.ID),
		AccountID:           req.Identity.AccountID,
		ProjectID:           req.Identity.ProjectID,
		JTI:                 jti,
		Subject:             req.Identity.WIMSEURI,
		IssuedAt:            now,
		ExpiresAt:           expiresAt,
		TTLSeconds:          ttl,
		Scopes:              coalesceScopeSlice(req.Scopes),
		GrantType:           req.GrantType,
		DelegationDepth:     req.DelegationDepth,
		ParentJTI:           req.ParentJTI,
		DelegatedByWIMSEURI: req.DelegatedBy,
		MissionID:           missionID,
		RefreshFamilyID:     req.RefreshFamilyID,
		StatusListIdx:       statusListIdx,
		DPoPKeyThumbprint:   req.DPoPKeyThumbprint,
		Audience:            recordedAud,
		ClientID:            req.ClientID,
		FederatedClientAuth: req.FederatedClientAuth,
		ResourceBound:       resourceBound,
		AccessTokenAlg:      requestedAccessTokenAlg(ctx),
		APIKeyID:            req.APIKeyID,
		AuditRetentionUntil: &auditRetentionUntil,
		// Persisted for every tenant, whatever its token profile, so a chain
		// minted today is reachable by per-user revocation (phase 2).
		PrincipalType: principal.Type,
		PrincipalSub:  principal.Sub,
		PrincipalIss:  principal.Iss,
	}

	if err := s.repo.Create(ctx, cred); err != nil {
		return nil, nil, fmt.Errorf("failed to persist credential: %w", err)
	}

	log.Info().
		Str("jti", jti).
		Str("identity_id", req.Identity.ID).
		Str("mission_id", missionID).
		Int("ttl_seconds", ttl).
		Msg("Credential issued")

	s.recordUnboundedScope(ctx, req, principal, identityPolicy)
	if trace != nil {
		trace.minted(req.Scopes, listings...)
	}

	tokenType := "Bearer"
	if req.DPoPKeyThumbprint != "" {
		tokenType = "DPoP"
	}
	accessToken := &domain.AccessToken{
		AccessToken: string(signed),
		TokenType:   tokenType,
		ExpiresIn:   ttl,
		Scope:       strings.Join(req.Scopes, " "),
		JTI:         jti,
		IssuedAt:    now.Unix(),
		// The tenant the JWT's account_id/project_id claims carry, named on
		// the response for every grant. Several grants derive the tenant
		// rather than read it from the request (jwt-bearer from the
		// assertion's identity, token-exchange from the subject token,
		// client_credentials from a client's linked identity), so without
		// this an embedder attributing issuance from the response with a
		// request-body fallback (AuthN's metering) has no tenant at all.
		AccountID: req.Identity.AccountID,
		ProjectID: req.Identity.ProjectID,
	}
	if exchangeOnly {
		// RFC 8693 §2.2.1: not an access token, so the response says what the
		// typ header says.
		accessToken.TokenType = tokenTypeNotApplicable
		accessToken.IssuedTokenType = SubjectTokenTypeJWT
	}

	return accessToken, cred, nil
}

// GetCredential retrieves a credential by ID.
func (s *CredentialService) GetCredential(ctx context.Context, id, accountID, projectID string) (*domain.IssuedCredential, error) {
	return s.repo.GetByID(ctx, id, accountID, projectID)
}

// ListCredentials returns credentials for a given identity.
func (s *CredentialService) ListCredentials(ctx context.Context, identityID, accountID, projectID string) ([]*domain.IssuedCredential, error) {
	return s.repo.ListByIdentity(ctx, identityID, accountID, projectID)
}

// ListCredentialsByMission returns every credential in the delegation tree
// keyed by missionID, ordered by delegation_depth ASC then created_at ASC
// so the chain reads from root to leaves. Issue #81: O(1) replacement for
// the recursive parent_jti walk.
func (s *CredentialService) ListCredentialsByMission(ctx context.Context, missionID, accountID, projectID string) ([]*domain.IssuedCredential, error) {
	return s.repo.ListByMissionID(ctx, missionID, accountID, projectID)
}

// StatusListIndexer allocates bit positions in the deployment's OAuth Token
// Status List (draft-ietf-oauth-status-list). The postgres credential
// repository implements it; a deployment that publishes no list leaves it
// unset, and then issuance never calls it.
type StatusListIndexer interface {
	NextStatusListIndex(ctx context.Context) (int64, error)
}

// SetStatusList turns on the status_list claim: every access token minted
// afterwards names its bit position in the list published at uri. Call it only
// when the deployment actually publishes that list, or every token would point
// a verifier at a URL that answers nothing.
func (s *CredentialService) SetStatusList(idx StatusListIndexer, uri string) {
	s.statusListIdx = idx
	s.statusListURI = uri
}

// SetRevocationDispatcher attaches the shared revocation-event dispatcher.
// Wired once at server construction; the same dispatcher is shared with
// RefreshTokenService so a single Server.SetRevocationNotifier configures every
// revocation path. Nil-safe — when unset, revocation emits no events.
func (s *CredentialService) SetRevocationDispatcher(d *RevocationDispatcher) {
	s.revocationDispatcher = d
}

// RevokeCredential revokes a credential by ID and cascades to any delegated
// descendants. Fires one RevocationNotifier event per affected JTI after the
// revocation commits (on a detached goroutine — never on the request's
// critical path).
//
// Returns ErrCredentialNotFound when the underlying cascade matches zero
// rows. The SQL function filters on id + account_id + project_id, and skips
// rows that are already revoked or past expires_at — so a zero-row outcome
// means one of: wrong id, tenant-scope mismatch, already revoked, or
// already expired. Mapping all four to a typed error turns what used to be
// a silent 200-OK no-op (the handler always set revoked:true) into an
// explicit failure the caller can react to. Real DB errors still surface
// as the underlying error.
func (s *CredentialService) RevokeCredential(ctx context.Context, id, accountID, projectID, reason string) error {
	if reason == "" {
		reason = "manual_revocation"
	}
	revoked, err := s.repo.Revoke(ctx, id, accountID, projectID, reason)
	if err != nil {
		return err
	}
	if len(revoked) == 0 {
		return ErrCredentialNotFound
	}
	s.dispatchRevocations(ctx, revoked, reason)
	// Nothing can be issued under a revoked token afterwards (its row is
	// locked at a child's insert), so whatever this finds was in flight.
	s.sweepLater(reason, func(context.Context) ([]postgres.CredentialRef, error) {
		return []postgres.CredentialRef{{ID: id, AccountID: accountID, ProjectID: projectID}}, nil
	})
	return nil
}

// RevokeByRefreshFamily revokes every active access token issued under the
// given refresh-token family, cascading to each one's delegated descendants,
// and returns how many credentials it revoked. Paired with revoking the
// family's refresh tokens when a rotated refresh token is presented again
// (RFC 9700 §4.14.2) or an authorization code is replayed (RFC 6749 §4.1.2),
// so neither leaves the family's access tokens valid until they expire.
//
// Each anchor is revoked through the same cascade as RevokeCredential, so the
// tenant guard and the RevocationNotifier fan-out are identical. An anchor
// that has already been revoked or expired between the lookup and its revoke
// (a concurrent cascade, say) is skipped rather than reported as an error.
func (s *CredentialService) RevokeByRefreshFamily(ctx context.Context, familyID, reason string) (int, error) {
	if familyID == "" {
		return 0, nil
	}
	anchors, err := s.repo.ListActiveByRefreshFamily(ctx, familyID)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, a := range anchors {
		revoked, err := s.repo.Revoke(ctx, a.ID, a.AccountID, a.ProjectID, reason)
		if err != nil {
			return total, err
		}
		s.dispatchRevocations(ctx, revoked, reason)
		total += len(revoked)
	}
	return total, nil
}

// RevokeAllActiveForIdentity revokes every active credential issued to the given
// identity and cascades to any delegated descendants via the parent_jti chain.
// Returns the total number of credentials revoked. Used during agent deactivation
// (and CAE high/critical signal ingest) so existing tokens stop working
// immediately rather than surviving until TTL.
//
// Fires one RevocationNotifier event per affected JTI after the revocation
// commits — if the cascade revokes N tokens, N events are emitted, each on the
// shared dispatcher's detached goroutine so the caller's path is never blocked.
func (s *CredentialService) RevokeAllActiveForIdentity(ctx context.Context, identityID, reason string) (int64, error) {
	if reason == "" {
		reason = "identity_deactivated"
	}
	revoked, err := s.repo.RevokeAllActiveForIdentity(ctx, identityID, reason)
	if err != nil {
		return 0, err
	}
	s.dispatchRevocations(ctx, revoked, reason)
	s.sweepInFlight(ctx, reason, func(ctx context.Context, t time.Time) ([]postgres.CredentialRef, error) {
		return s.repo.LiveForIdentityInsertedBefore(ctx, identityID, t)
	})
	return int64(len(revoked)), nil
}

// RevokeLongLivedUserAccessTokens revokes a tenant's active user-subject
// access tokens whose lifetime exceeds maxTTLSeconds, cascading to their
// delegated descendants, and returns how many credentials it revoked. Called
// when a tenant switches to the rfc8693 profile, so 90-day roots minted under
// the old no-refresh default do not outlive the switch (D14). Revoking an
// access token leaves its refresh family alone, so a client with the refresh
// grant simply refreshes; one without it re-authorizes.
func (s *CredentialService) RevokeLongLivedUserAccessTokens(ctx context.Context, accountID, projectID string, maxTTLSeconds int, reason string) (int, error) {
	ids, err := s.repo.ListActiveLongLivedUserAccessTokenIDs(ctx, accountID, projectID, maxTTLSeconds)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ids {
		revoked, err := s.repo.Revoke(ctx, id, accountID, projectID, reason)
		if err != nil {
			return total, err
		}
		s.dispatchRevocations(ctx, revoked, reason)
		total += len(revoked)
	}
	return total, nil
}

// RevokeAllActiveForOwner revokes every active credential belonging to an
// identity owned by ownerUserID within accountID, cascading to any delegated
// descendants via the parent_jti chain. Returns the total number revoked. This
// is the offboarding primitive: when a human is deactivated in the IdP, an
// offboarding handler calls this so every agent that person owns — and every
// sub-agent those agents delegated to — stops working immediately rather than
// surviving until TTL.
//
// Fires one RevocationNotifier event per affected JTI after the revocation
// commits, exactly like RevokeAllActiveForIdentity, so Shield's deny-set picks
// them up within seconds.
//
// Both ownerUserID and accountID are REQUIRED and rejected when empty. This is
// a hard guard, not defensive tidiness: identities.owner_user_id is NOT NULL
// (001_init_schema), so an ownerless identity — the documented posture for
// `discovered` ones (identity-lifecycle.md "Ownership: relaxed for discovered
// only") — stores the empty string. An empty ownerUserID would therefore match
// EVERY ownerless identity in the account and cascade-revoke each one's whole
// delegation subtree. The realistic trigger is the intended caller: an IdP
// offboarding webhook whose user-id field arrives blank, turning "revoke one
// departing human's agents" into a tenant-wide outage of exactly the workloads
// nobody watches. Revocation is not reversible, so this fails closed.
//
// The identity-scoped sibling is protected only incidentally — its uuid cast
// rejects "" with a 22P02 — so the guard lives here explicitly rather than
// relying on that accident holding for a TEXT column. Mirrored in SQL by
// migration 042 so it survives a caller that bypasses this service.
func (s *CredentialService) RevokeAllActiveForOwner(ctx context.Context, ownerUserID, accountID, reason string) (int64, error) {
	// Trim-aware (not just non-empty): a whitespace-only or padded owner
	// passes == "" but matches NO stored row (ownerless identities store "";
	// VARCHAR equality is exact), so the cascade would "succeed" with zero
	// revocations and a broken offboarding integration would look healthy
	// indefinitely. Malformed input fails loudly instead.
	if strings.TrimSpace(ownerUserID) == "" || strings.TrimSpace(ownerUserID) != ownerUserID ||
		strings.TrimSpace(accountID) == "" || strings.TrimSpace(accountID) != accountID {
		return 0, fmt.Errorf(
			"%w: RevokeAllActiveForOwner requires trimmed, non-empty owner_user_id and account_id (got owner=%q account=%q): "+
				"an empty owner matches every ownerless identity in the account, and a padded one silently matches nothing",
			ErrInvalidOwnerArgument, ownerUserID, accountID)
	}

	if reason == "" {
		reason = "owner_deactivated"
	}
	revoked, err := s.repo.RevokeAllActiveForOwner(ctx, ownerUserID, accountID, reason)
	if err != nil {
		return 0, err
	}
	s.dispatchRevocations(ctx, revoked, reason)
	s.sweepInFlight(ctx, reason, func(ctx context.Context, t time.Time) ([]postgres.CredentialRef, error) {
		return s.repo.LiveForOwnerInsertedBefore(ctx, ownerUserID, accountID, t)
	})
	return int64(len(revoked)), nil
}

// RevokeAllActiveForAPIKey revokes every active credential issued from an API
// key in accountID, cascading to delegated descendants, and returns how many it
// revoked. The key must already be revoked, so that it issues no more. Fires
// one RevocationNotifier event per affected JTI. Credentials from before
// migration 102 do not name their key and are not reached.
func (s *CredentialService) RevokeAllActiveForAPIKey(ctx context.Context, apiKeyID, accountID, reason string) (int64, error) {
	revoked, err := s.repo.RevokeAllActiveForAPIKey(ctx, apiKeyID, accountID, reason)
	if err != nil {
		return 0, err
	}
	s.dispatchRevocations(ctx, revoked, reason)
	// The sweep walks again rather than looking for live credentials of the
	// key: one in flight may be a delegated child, which does not name the key.
	s.sweepLater(reason, func(ctx context.Context) ([]postgres.CredentialRef, error) {
		late, err := s.repo.RevokeAllActiveForAPIKey(ctx, apiKeyID, accountID, reason)
		s.dispatchRevocations(ctx, late, reason)
		return nil, err
	})
	return int64(len(revoked)), nil
}

// PrincipalRefreshRevoker revokes the refresh families a principal holds.
// *postgres.RefreshTokenRepository satisfies it. It is optional: when no
// revoker is attached, per-principal revocation kills access tokens only, and
// says so in its log line rather than reporting a complete revocation.
type PrincipalRefreshRevoker interface {
	RevokeAllActiveForPrincipal(ctx context.Context, accountID, principalIss, principalSub string) ([]*domain.RefreshToken, error)
}

// SetPrincipalRefreshRevoker attaches the refresh-family revoker used by
// per-principal revocation. Set after construction, like the revocation
// dispatcher, so neither NewCredentialService nor NewIdentityService changes
// shape for deployers who do not use it.
//
// Attach it. Revoking a person's access tokens while their refresh families
// live is not a revocation: the client simply refreshes and carries on, and the
// offboarding looks successful.
func (s *CredentialService) SetPrincipalRefreshRevoker(r PrincipalRefreshRevoker) {
	s.principalRefreshRevoker = r
}

// SetPrincipalRevocationNotifier attaches the per-person revocation notifier.
// Optional, like the refresh revoker: with none attached, per-principal
// revocation behaves exactly as before and emits only the per-JTI stream.
func (s *CredentialService) SetPrincipalRevocationNotifier(fn PrincipalRevocationNotifierFunc) {
	s.principalRevocationNotifier = fn
}

// notifyPrincipalRevoked delivers one PrincipalRevocationEvent. It runs inline
// rather than detached: unlike the per-JTI fan-out, this fires once per call,
// so it cannot burst, and a CAEP receiver that has not yet acknowledged the
// event is worth the bounded wait. A notifier error is logged and swallowed —
// the revocation has already committed and must never be rolled back by a
// failed fan-out, exactly as documented on RevocationNotifier.
func (s *CredentialService) notifyPrincipalRevoked(ctx context.Context, e PrincipalRevocationEvent) {
	if s.principalRevocationNotifier == nil {
		return
	}

	nctx, cancel := context.WithTimeout(ctx, revocationNotifyTimeout)
	defer cancel()

	if err := s.principalRevocationNotifier(nctx, e); err != nil {
		log.Warn().Err(err).
			Str("account_id", e.AccountID).
			Str("principal_iss", e.Subject.Iss).
			Msg("principal revocation notifier failed; the revocation itself stands")
	}
}

// RevokeAllActiveForPrincipal revokes every live credential whose PRINCIPAL is
// (principalIss, principalSub) in accountID, cascading through parent_jti, and
// revokes that principal's refresh families when a revoker is attached.
//
// This is the "revoke everything acting for this person" primitive. It is NOT
// RevokeAllActiveForOwner with different arguments: that one anchors on the
// human who OWNS an agent, this one on the human a chain ACTS FOR. A chain
// rooted in a person's own session has no owning identity at all, which is why
// owner revocation alone never reached it.
//
// The issuer is REQUIRED and the match is exact. Subjects are not globally
// unique: SubjectOverride carries an EXTERNAL user id on some grants, so two
// issuers' subjects can collide inside one account. Dropping the issuer here
// would let one person's offboarding revoke another's chains. Callers that
// must cover every issuer a person holds use RevokeAllActiveForPrincipalSubject,
// which enumerates them instead of guessing.
//
// Returns the number of credentials revoked. Fires one RevocationNotifier event
// per affected JTI, like the owner and identity cascades.
func (s *CredentialService) RevokeAllActiveForPrincipal(
	ctx context.Context, accountID, principalIss, principalSub, reason string,
) (int64, error) {
	// Trim-aware, mirroring RevokeAllActiveForOwner: a padded or whitespace
	// subject matches no stored row, so the revocation would "succeed" with
	// zero rows and a broken offboarding integration would look healthy. An
	// empty issuer would widen the match across issuers, which is the exact
	// cross-person hazard this signature exists to prevent. Both fail loudly.
	for name, v := range map[string]string{
		"account_id": accountID, "principal_iss": principalIss, "principal_sub": principalSub,
	} {
		if strings.TrimSpace(v) == "" || strings.TrimSpace(v) != v {
			return 0, fmt.Errorf(
				"%w: RevokeAllActiveForPrincipal requires a trimmed, non-empty %s (got %q): "+
					"an empty issuer matches across issuers and a padded value silently matches nothing",
				ErrInvalidOwnerArgument, name, v)
		}
	}

	if reason == "" {
		reason = "principal_revoked"
	}

	revoked, err := s.repo.RevokeAllActiveForPrincipal(ctx, accountID, principalIss, principalSub, reason)
	if err != nil {
		return 0, err
	}

	s.dispatchRevocations(ctx, revoked, reason)
	s.sweepInFlight(ctx, reason, func(ctx context.Context, t time.Time) ([]postgres.CredentialRef, error) {
		return s.repo.LiveForPrincipalInsertedBefore(ctx, accountID, principalIss, principalSub, t)
	})

	// Refresh families after the access tokens, not before: if this fails, the
	// access tokens are already dead and the caller retries an idempotent call.
	// The reverse order would leave live access tokens behind on a failure.
	familiesRevoked := 0

	if s.principalRefreshRevoker != nil {
		families, ferr := s.principalRefreshRevoker.RevokeAllActiveForPrincipal(ctx, accountID, principalIss, principalSub)
		if ferr != nil {
			// No PrincipalRevocationEvent here, deliberately. A CAEP
			// session-revoked says the person's sessions are gone; emitting it
			// while refresh families still live would be a false statement a
			// receiver acts on. The whole call is idempotent, so the retry
			// emits it once the revocation is actually complete.
			return int64(len(revoked)), fmt.Errorf(
				"revoked %d credentials for principal, but refresh families survive (retry, idempotent): %w",
				len(revoked), ferr)
		}

		familiesRevoked = len(families)

		log.Info().
			Str("account_id", accountID).
			Str("principal_iss", principalIss).
			Int("credentials_revoked", len(revoked)).
			Int("refresh_families_revoked", familiesRevoked).
			Msg("revoked every chain acting for principal")
	} else {
		log.Warn().
			Str("account_id", accountID).
			Str("principal_iss", principalIss).
			Int("credentials_revoked", len(revoked)).
			Msg("revoked access tokens for principal, but no refresh revoker is attached: refresh families survive")
	}

	// One event naming the person, for a CAEP receiver. The per-JTI stream
	// above already fired for a deny-set subscriber; this is the other shape,
	// and both are wanted.
	s.notifyPrincipalRevoked(ctx, PrincipalRevocationEvent{
		AccountID:              accountID,
		Subject:                PrincipalSubject{Format: "iss_sub", Iss: principalIss, Sub: principalSub},
		Reason:                 reason,
		RevokedAt:              time.Now().UTC(),
		CredentialsRevoked:     len(revoked),
		RefreshFamiliesRevoked: familiesRevoked,
	})

	return int64(len(revoked)), nil
}

// RevokeAllActiveForPrincipalSubject revokes every chain acting for
// principalSub in accountID, under EVERY issuer that subject currently holds
// live credentials under. It enumerates the issuers and calls
// RevokeAllActiveForPrincipal once per issuer, so the exact-match guarantee
// holds on each call.
//
// Why enumerate: one person can have chains under more than one issuer — their
// IdP's for federated sessions, ZeroID's own for locally resolved ones (see
// resolvePrincipal). Revoking a single issuer leaves the rest alive.
//
// CAVEAT, and it is the reason this is a separate method rather than the
// default: if two issuers' subjects collide inside one account, this revokes
// both people's chains. That is acceptable for offboarding, which is explicit,
// account-scoped and admin-initiated, and far less harmful than leaving a
// departed person's chains alive. It is NOT acceptable for an automatic path.
// Automatic callers name the issuer.
//
// Returns the total revoked and the issuers it touched, so the caller can log
// and report what it actually covered.
func (s *CredentialService) RevokeAllActiveForPrincipalSubject(
	ctx context.Context, accountID, principalSub, reason string,
) (int64, []string, error) {
	issuers, err := s.repo.ListPrincipalIssuersForSubject(ctx, accountID, principalSub)
	if err != nil {
		return 0, nil, err
	}

	var total int64

	for _, iss := range issuers {
		n, rerr := s.RevokeAllActiveForPrincipal(ctx, accountID, iss, principalSub, reason)
		total += n

		if rerr != nil {
			// Partial: report what was revoked so far alongside the error. The
			// whole operation is idempotent, so the caller retries.
			return total, issuers, fmt.Errorf("revoking chains for principal under issuer %q: %w", iss, rerr)
		}
	}

	return total, issuers, nil
}

// RevocationSweepDelay is how long after a revocation ZeroID looks again
// for credentials an issuance in flight when it ran inserted after its
// walk: longer than any request runs (server write timeout 15 s by
// default). Tests shorten it.
//
// ponytail: an in-process timer; a restart within the delay loses the
// sweep. A stored sweep the cleanup worker runs, if that window matters.
var RevocationSweepDelay = 30 * time.Second

// sweepInFlight sweeps, after RevocationSweepDelay, what a bulk revocation
// that has just ended missed: the live credentials find returns that were
// inserted before now by the database's clock, so in flight while it ran.
// One issued after it ended, even a second later, is left alone. If the
// database's clock can't be read, the revocation stands without a sweep.
func (s *CredentialService) sweepInFlight(ctx context.Context, reason string, find func(context.Context, time.Time) ([]postgres.CredentialRef, error)) {
	t, err := s.repo.Now(ctx)
	if err != nil {
		log.Warn().Err(err).Str("reason", reason).Msg("revocation sweep: could not read the database's clock; no sweep")
		return
	}
	s.sweepLater(reason, func(ctx context.Context) ([]postgres.CredentialRef, error) { return find(ctx, t) })
}

// sweepLater revokes, after RevocationSweepDelay, the live credentials find
// returns (each with its subtree), with the revocation's reason, and
// notifies as any revocation does. A revocation walks its set in one
// snapshot, so a credential whose insert was in flight when it ran is
// missed; by then the insert has committed and this finds it.
func (s *CredentialService) sweepLater(reason string, find func(context.Context) ([]postgres.CredentialRef, error)) {
	s.sweeps.after(RevocationSweepDelay, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		refs, err := find(ctx)
		if err != nil {
			log.Warn().Err(err).Str("reason", reason).Msg("revocation sweep: could not look for credentials issued during the revocation")
			return
		}
		n := 0
		for _, ref := range refs {
			revoked, err := s.repo.Revoke(ctx, ref.ID, ref.AccountID, ref.ProjectID, reason)
			if err != nil {
				log.Warn().Err(err).Str("credential_id", ref.ID).Msg("revocation sweep: could not revoke a credential issued during the revocation")
				continue
			}
			s.dispatchRevocations(ctx, revoked, reason)
			n += len(revoked)
		}
		if n > 0 {
			log.Info().Int("count", n).Str("reason", reason).Msg("revocation sweep: revoked credentials issued while the revocation ran")
		}
	})
}

// StopSweeps stops the revocation sweeps not yet run, waits for those
// running, and refuses new ones: a server shutting down revokes nothing
// after its database closes. As with a restart, a sweep stopped here is
// lost.
func (s *CredentialService) StopSweeps() { s.sweeps.stop() }

// sweepSet runs functions after a delay until stopped.
type sweepSet struct {
	mu      sync.Mutex
	pending map[*time.Timer]struct{}
	stopped bool
	running sync.WaitGroup
}

func (w *sweepSet) after(d time.Duration, fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	if w.pending == nil {
		w.pending = map[*time.Timer]struct{}{}
	}
	w.running.Add(1)
	var t *time.Timer
	// Held until t is recorded, so a timer that fires at once finds it.
	t = time.AfterFunc(d, func() {
		defer w.running.Done()
		w.mu.Lock()
		delete(w.pending, t)
		w.mu.Unlock()
		fn()
	})
	w.pending[t] = struct{}{}
}

func (w *sweepSet) stop() {
	w.mu.Lock()
	w.stopped = true
	for t := range w.pending {
		if t.Stop() {
			w.running.Done()
		}
	}
	clear(w.pending)
	w.mu.Unlock()
	w.running.Wait()
}

// dispatchRevocations maps the repository's affected-row projection into
// RevocationEvents and hands them to the shared dispatcher. The dispatcher
// itself owns the async/sync decision, the notifier-installed check, and the
// detached-goroutine lifecycle (mirroring the backchannel notifier). No-op when
// no dispatcher is attached or no notifier is installed — the no-listener path
// stays exactly as cheap as before this hook existed.
func (s *CredentialService) dispatchRevocations(ctx context.Context, revoked []postgres.RevokedCredential, reason string) {
	// hasNotifier short-circuit keeps the default no-listener path allocation-free:
	// skip building the events slice + mapping loop when nobody is subscribed.
	if s.revocationDispatcher == nil || !s.revocationDispatcher.hasNotifier() || len(revoked) == 0 {
		return
	}
	events := make([]RevocationEvent, 0, len(revoked))
	for _, rc := range revoked {
		identityID := ""
		if rc.IdentityID != nil {
			identityID = *rc.IdentityID
		}
		events = append(events, RevocationEvent{
			JTI:        rc.JTI,
			IdentityID: identityID,
			AccountID:  rc.AccountID,
			ProjectID:  rc.ProjectID,
			ExpiresAt:  rc.ExpiresAt,
			Reason:     reason,
			RevokedAt:  rc.RevokedAt,
		})
	}
	s.revocationDispatcher.Dispatch(ctx, events)
}

// resolveIdentityPolicyID returns the ID of the credential policy that
// governs this identity, to be used as the authority ceiling at the issuance
// chokepoint when the caller didn't supply one explicitly.
//
// It mirrors IdentityService.ResolveCredentialPolicy: prefer the identity's
// own CredentialPolicyID, otherwise fall back to the tenant default
// (EnsureDefaultPolicy, which creates one on first use). The chokepoint owns
// this resolution so every issuance path is governed even when its caller
// forgot to resolve and pass IdentityPolicyID. CredentialService already holds
// policySvc, so this introduces no new dependency and no import cycle (the
// OAuth-side resolver lives on IdentityService, which depends on
// CredentialService — reaching the other way would cycle).
//
// EnsureDefaultPolicy always returns a policy, so this never produces an
// "unrestricted, no policy" outcome for a tenant that simply never configured
// one — that tenant is governed by the permissive default policy, matching the
// OAuth grant paths exactly.
func (s *CredentialService) resolveIdentityPolicyID(ctx context.Context, identity *domain.Identity) (string, error) {
	if s.policySvc == nil || identity == nil {
		return "", nil
	}
	if identity.CredentialPolicyID != "" {
		return identity.CredentialPolicyID, nil
	}
	policy, err := s.policySvc.EnsureDefaultPolicy(ctx, identity.AccountID, identity.ProjectID)
	if err != nil {
		return "", err
	}
	return policy.ID, nil
}

// RotateCredential issues a new credential for the same identity and revokes the existing one.
// The new credential has the old one's scopes, TTL, grant type and client.
func (s *CredentialService) RotateCredential(ctx context.Context, credID, accountID, projectID string, identity *domain.Identity) (*domain.AccessToken, *domain.IssuedCredential, error) {
	old, err := s.repo.GetByID(ctx, credID, accountID, projectID)
	if err != nil {
		return nil, nil, fmt.Errorf("credential not found: %w", err)
	}
	// Both terminal-state rejections wrap a sentinel so the handler maps
	// them to 409, not 500: with rows now outliving their tokens by the
	// audit-retention window, rotating a long-dead credential is a routine
	// client mistake, not a server fault, and must not fire 5xx alerting.
	if old.IsRevoked {
		return nil, nil, fmt.Errorf("%w: issue a new credential instead of rotating", domain.ErrCredentialAlreadyRevoked)
	}
	// An expired credential cannot be rotated: the revoke half would be a
	// silent no-op (the cascade anchor requires expires_at > revoked_at) and
	// "rotate" would degrade to minting a fresh token off a dead row.
	if time.Now().After(old.ExpiresAt) {
		return nil, nil, fmt.Errorf("%w: issue a new credential instead of rotating", domain.ErrCredentialExpired)
	}

	// AAuth tokens are re-issued by their own endpoints. Refused before
	// anything is revoked, so a refused rotation leaves the token alive.
	if old.GrantType.IsAAuth() {
		return nil, nil, fmt.Errorf("%w: %s tokens are re-issued by their AAuth endpoint", ErrCredentialNotRotatable, old.GrantType)
	}

	// Rotation issues a plain token for the identity. It has no proof, subject
	// token, API key, refresh family, audience or person to carry over, so the
	// replacement would work without the key, outlive the token, API key or
	// sign-in the old one ends with, be accepted elsewhere, or stop naming the
	// person it acted for.
	switch {
	case old.DPoPKeyThumbprint != "":
		return nil, nil, fmt.Errorf("%w: it is bound to a DPoP key; request a new token with a proof", ErrCredentialNotRotatable)
	case old.ParentJTI != "":
		return nil, nil, fmt.Errorf("%w: it was delegated from another token; repeat the token exchange", ErrCredentialNotRotatable)
	case old.GrantType == domain.GrantTypeAPIKey:
		return nil, nil, fmt.Errorf("%w: it was issued from an API key; use the key to request a new token", ErrCredentialNotRotatable)
	case old.RefreshFamilyID != "":
		return nil, nil, fmt.Errorf("%w: it was issued with a refresh token; use that instead", ErrCredentialNotRotatable)
	case len(old.Audience) == 0:
		return nil, nil, fmt.Errorf("%w: it was issued before audiences were recorded, so it may be bound to one; request a new token", ErrCredentialNotRotatable)
	case old.ResourceBound || !slices.Equal(old.Audience, []string{s.issuer}):
		return nil, nil, fmt.Errorf("%w: it is bound to an audience; request a new token for it", ErrCredentialNotRotatable)
	case old.PrincipalType == domain.PrincipalUser:
		return nil, nil, fmt.Errorf("%w: it acts for a person; repeat the grant that issued it", ErrCredentialNotRotatable)
	}

	if old.AccessTokenAlg != "" {
		key, ok := s.jwksSvc.SigningKeyFor(old.AccessTokenAlg)
		if !ok {
			return nil, nil, fmt.Errorf("%w: it was signed with %s, which this server no longer signs with; request a new token", ErrCredentialNotRotatable, old.AccessTokenAlg)
		}
		ctx = withAccessTokenKey(ctx, key)
	}

	// Issue first: a policy or scope tightened since may refuse the new token,
	// and the old one must then keep working.
	token, issued, err := s.IssueCredential(ctx, IssueRequest{
		Identity:              identity,
		Scopes:                old.Scopes,
		TTL:                   old.TTLSeconds,
		GrantType:             old.GrantType,
		ClientID:              old.ClientID,
		FederatedClientAuth:   old.FederatedClientAuth,
		ResolveIdentityPolicy: true,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := s.RevokeCredential(ctx, credID, accountID, projectID, "rotated"); err != nil {
		// Nobody receives the new token, but it is live until revoked.
		if rerr := s.RevokeCredential(ctx, issued.ID, accountID, projectID, "rotation_failed"); rerr != nil {
			log.Error().Err(rerr).Str("jti", issued.JTI).Msg("failed to revoke the replacement of a credential that could not be rotated")
		}
		if errors.Is(err, ErrCredentialNotFound) { // revoked or expired since it was read above
			return nil, nil, fmt.Errorf("%w: issue a new credential instead of rotating", domain.ErrCredentialAlreadyRevoked)
		}
		return nil, nil, fmt.Errorf("failed to revoke old credential during rotation: %w", err)
	}
	return token, issued, nil
}

// coalesceScopeSlice returns an empty slice if scopes is nil (avoids DB NOT NULL violations).
func coalesceScopeSlice(scopes []string) []string {
	if scopes == nil {
		return []string{}
	}
	return scopes
}

// stringPtrOrNil returns a pointer to s if non-empty, or nil (for nullable UUID columns).
func stringPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// IntrospectToken checks the validity of a JTI against the credential store:
// a token is active while it is unrevoked, unexpired, and its identity, every
// identity a token it was delegated from was issued to, and every identity
// above any of them in the registration tree is active and unexpired. A
// failure to read those returns an error with active false.
func (s *CredentialService) IntrospectToken(ctx context.Context, jti string) (*domain.IssuedCredential, bool, error) {
	cred, err := s.repo.GetByJTI(ctx, jti)
	if err != nil {
		return nil, false, nil // not found = inactive
	}
	if cred.IsRevoked {
		return cred, false, nil
	}
	if time.Now().After(cred.ExpiresAt) {
		return cred, false, nil
	}
	// Nor is a token whose identity, or an identity a token it was
	// delegated from was issued to, is stopped or sits below a stopped
	// identity in the registration tree (docs/identity-tree.md). Suspending
	// an identity does not revoke the tokens of the identities below it, so
	// this is what makes them inactive.
	reason, err := s.credentialTreeRefusal(ctx, cred)
	if err != nil {
		return cred, false, fmt.Errorf("check the identities the token speaks for: %w", err)
	}
	if reason != "" {
		log.Debug().Str("jti", jti).Str("reason", reason).Msg("introspection: token inactive, its identity chain is stopped")
		return cred, false, nil
	}
	return cred, true, nil
}

// clampDefaultTTLToPolicy shortens a server-default lifetime to the policy's
// max_ttl_seconds. A lifetime the caller requested is returned unchanged, so
// EnforcePolicy still refuses one that exceeds the policy.
func clampDefaultTTLToPolicy(ttl int, requested bool, policy *domain.CredentialPolicy) int {
	if requested || policy == nil || policy.MaxTTLSeconds <= 0 || ttl <= policy.MaxTTLSeconds {
		return ttl
	}
	return policy.MaxTTLSeconds
}

// CredentialByJTI returns the credential row for jti. Unlike IntrospectToken
// it keeps storage errors apart from absence: a missing row wraps
// sql.ErrNoRows, anything else is a failure to read. For grants that must not
// answer "revoked" because the database blinked (the AAuth endpoints).
func (s *CredentialService) CredentialByJTI(ctx context.Context, jti string) (*domain.IssuedCredential, error) {
	return s.repo.GetByJTI(ctx, jti)
}

// boundResources returns the RFC 8707 resource binding a token will carry:
// its reserved `resource` claim, set by bindResourceOnIssue or the ID-JAG
// grant. Nil when the token is unbound.
func boundResources(claims map[string]any) []string {
	r, _ := claims["resource"].([]string)
	return r
}
