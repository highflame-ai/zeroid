package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/internal/signing"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// OAuthService handles OAuth2 grant type implementations.
type OAuthService struct {
	credentialSvc   *CredentialService
	identitySvc     *IdentityService
	oauthClientSvc  *OAuthClientService
	apiKeyRepo      *postgres.APIKeyRepository
	authCodeRepo    *postgres.AuthCodeRepository
	jwksSvc         *signing.JWKSService
	refreshTokenSvc *RefreshTokenService
	issuer          string
	wimseDomain     string // configurable WIMSE URI domain (e.g. "zeroid.dev")
	hmacSecret      string // HS256 shared secret for auth code JWT verification
	authCodeIssuer  string // expected issuer in auth code JWTs
	// audienceScopeProfiles maps an external-principal-exchange audience name to
	// its server-defined scope set (built-in defaults + deployer config, merged
	// and validated at construction — see ResolveAudienceScopeProfiles). Nil is
	// treated as the built-in defaults.
	audienceScopeProfiles map[string][]string
	// externalPrincipalRefreshTokenTTL is the lifetime (seconds) of a refresh
	// token minted by the external-principal exchange when the caller requests
	// one (IssueRefreshToken). It bounds how long a harness session can keep
	// itself alive by self-rotating before the user must re-authenticate. 0 ⇒
	// the built-in default (defaultExternalPrincipalRefreshTokenTTL).
	externalPrincipalRefreshTokenTTL int
	// trustedServiceValidator checks if the caller is a trusted service for external principal exchange.
	trustedServiceValidator trustedServiceValidatorFunc
	// customGrants holds registered custom grant type handlers.
	customGrants map[string]CustomGrantHandler
	// externalIssuerRegistry resolves direct-federation token-exchange
	// requests (subject_token_type=id_token) to a configured upstream IdP.
	// Nil when no external_issuers are configured — direct federation is
	// disabled in that case and only the broker path remains.
	externalIssuerRegistry *ExternalIssuerRegistry
	// issuerBindings maps federated agents to identities when issuers are
	// account rows. Nil in static mode.
	issuerBindings issuerBindingSource
	// firstContact registers an agent a verified credential names when no
	// binding maps it yet, as its issuer row's first_contact says. Nil keeps
	// first contact off. Wired via SetFirstContact.
	firstContact *FirstContactRegistrar
	// federatedPerson resolves the person in an IdP token to the deployer's
	// user.
	federatedPerson federatedPersonHook
	// backchannelSvc handles the urn:openid:params:grant-type:ciba grant.
	// Wired after construction via SetBackchannelService.
	backchannelSvc *BackchannelService
	// cimdSvc resolves Client ID Metadata Document (CIMD) client_id URLs into
	// ephemeral public PKCE clients on the authorization_code flow. Nil (or a
	// disabled instance) means CIMD is off and the auth-code paths use only the
	// client registry. Wired after construction via SetCIMDService.
	cimdSvc *CIMDService
	// cimdAdmissionSvc holds each account's CIMD admission policy. The
	// refresh_token grant re-checks it for a CIMD client, against the refresh
	// token's account. Nil admits every client.
	cimdAdmissionSvc *CIMDAdmissionService
	// idJAGReplayStore is the single-use ledger for redeemed MCP ID-JAG jti
	// values. The ID-JAG path consumes the jti here LAST (after
	// every other check passes) so a replayed ID-JAG is rejected with
	// invalid_grant. Wired after construction via SetIDJAGReplayStore. Nil when
	// ID-JAG federation is not configured; idJAGBearer already fails closed in
	// that case (no external issuers → no ID-JAG path), so a nil store can never
	// silently skip replay protection while ID-JAG is actually in use — but the
	// handler also guards against nil defensively (fail closed).
	idJAGReplayStore IDJAGReplayStore
	// observedIDJAGResources records which MCP servers this tenant's agents have
	// actually reached, learned from the `resource` claim of successful ID-JAG
	// redemptions (zeroid#259). Wired after construction via
	// SetObservedIDJAGResourceStore. Nil is valid and simply means the inventory
	// is not being collected — it must NEVER affect whether a token is minted.
	observedIDJAGResources ObservedIDJAGResourceStore
	// clientAssertionReplay is the single-use ledger for redeemed RFC 7523 §2.2
	// client-assertion jti values. Wired after construction via
	// SetClientAssertionReplayStore, backed by the same shared Postgres replay
	// table DPoP and actor-key proofs use (jtis are namespaced "cla:" so the
	// three producers cannot collide). Nil makes private_key_jwt client
	// authentication fail CLOSED — verifyClientAssertion refuses rather than
	// accept an assertion it cannot mark as spent, because the alternative is
	// silently downgrading single-use to unlimited-use.
	clientAssertionReplay clientAssertionReplayGuard
	// clientJWKS caches a live JWKS client per registered `jwks_uri`. Wired
	// after construction via SetClientJWKSCache with an SSRF-guarded HTTP
	// client. Nil means only inline `jwks` clients can authenticate; a
	// jwks_uri client then fails closed with a server error rather than
	// skipping verification.
	clientJWKS *ClientJWKSCache
	// identityKeyLookup loads the identity whose key verifies a client that
	// uses its identity's key (identityKeySet). Nil reads it from the
	// identity store; a test sets it to stand one in.
	identityKeyLookup func(ctx context.Context, identityID string) (*domain.Identity, error)
	// requireTokenInspectionAuth, when true, makes the introspection (RFC 7662)
	// and revocation (RFC 7009) endpoints reject anonymous callers — a caller
	// MUST present client credentials. When false the endpoints accept-and-
	// verify (anonymous allowed, presented credentials still verified). atomic
	// so a test can flip it on a shared server without racing concurrent
	// introspect/revoke reads under -race.
	requireTokenInspectionAuth atomic.Bool
	// legacyPublicClientInspection restores the earlier handling of public
	// callers on introspection and revocation. Off (the zero value) by
	// default; see SetLegacyPublicClientInspection.
	legacyPublicClientInspection atomic.Bool
	// inspectionTrustedServices names the services, as the deployer's
	// TrustedServiceValidator reports them, that may introspect without
	// client credentials. Empty (the default) admits none.
	inspectionTrustedServices atomic.Pointer[map[string]bool]
	// allowUnverifiedExternalPrincipalSubject restores the external-principal
	// exchange's old handling of a presented subject_token: accepted without
	// verification. Off by default; see SetAllowUnverifiedExternalPrincipalSubject.
	allowUnverifiedExternalPrincipalSubject atomic.Bool
	// serviceTokens holds the internal service token settings (see
	// service_tokens.go). Nil disables every internal service grant.
	serviceTokens atomic.Pointer[serviceTokenConfig]
	// auditRepo receives the audit row the asserted-tenant grant writes.
	auditRepo *postgres.AuditLogRepository
	// customGrantResource names the custom grants registered as accepting
	// the RFC 8707 resource parameter (RegisterGrantAcceptingResource).
	customGrantResource map[string]bool
}

// CustomGrantHandler implements a custom OAuth2 grant type.
type CustomGrantHandler func(ctx context.Context, req TokenRequest) (*domain.AccessToken, error)

// IDJAGReplayStore is the durable single-use ledger for redeemed MCP ID-JAG jti
// values. Insert records a previously-unredeemed jti and MUST
// return a replay sentinel (postgres.ErrIDJAGReplay) when the jti is already
// present. The check-and-insert must be atomic (a unique-constraint violation
// is the replay signal) — a non-atomic read-then-write is a TOCTOU bug that
// defeats the single-use guarantee. The concrete impl is
// postgres.IDJAGReplayStore; an interface here keeps the service testable and
// the dependency narrow.
//
// Redeemed is a read-only pre-check so a replay is refused before work that
// should not run for it (the person-grant resolver). It is not the gate:
// Insert stays the atomic single-use check.
type IDJAGReplayStore interface {
	Insert(ctx context.Context, jti string, expiresAt time.Time) error
	Redeemed(ctx context.Context, jti string) (bool, error)
}

// ObservedIDJAGResourceStore records the MCP servers named by the `resource`
// claim of successfully-redeemed ID-JAGs (zeroid#259), giving a tenant an
// inventory of the servers its agents actually reach.
//
// Record is called on the SUCCESS path only and is strictly best-effort: the
// token is already minted by that point, so a bookkeeping failure must never
// withhold it. The concrete impl is postgres.ObservedIDJAGResourceStore; an
// interface here keeps the service testable and the dependency narrow.
type ObservedIDJAGResourceStore interface {
	Record(ctx context.Context, accountID, projectID, authorizingISS string, resources []string) error
}

// defaultUserAccessTokenTTL is the access token lifetime for a person's
// authorization_code or refresh token when the client sets no TTL of its own:
// 1 hour, whether or not the client holds the refresh grant (D14).
//
// A client without the refresh grant used to get 90 days instead. For a
// person that is a 90-day sub=alice root: every delegated child is clamped
// only to it, and revoking her IdP session does not touch it. A client that
// needs continuity registers for the refresh grant; one that does not
// re-authorizes. An explicit per-client access_token_ttl is still honoured,
// within the server's max TTL.
const defaultUserAccessTokenTTL = 3600

// externalPrincipalAccessTokenTTL is the lifetime (seconds) of the SHORT-LIVED
// access token issued by the external-principal exchange — 15 minutes, whether
// or not a refresh token accompanies it. Kept short so a stolen access token
// has a small window; continuity comes from the refresh token, not a long
// access-token TTL. The refresh grant re-issues at this same TTL.
const externalPrincipalAccessTokenTTL = 900

// defaultExternalPrincipalRefreshTokenTTL bounds how long an external-principal
// session (e.g. an embedded codeoid workspace) can keep itself alive by
// self-rotating its refresh token before the user must re-authenticate through
// the broker. 12 hours: comfortably longer than an interactive coding session,
// short enough to cap a leaked refresh token's usefulness. Overridable per
// deployment via OAuthServiceConfig.ExternalPrincipalRefreshTokenTTL.
const defaultExternalPrincipalRefreshTokenTTL = 12 * 3600

// reservedClaims are standard JWT and ZeroID claims that additional_claims cannot override.
var reservedClaims = map[string]bool{
	// RFC 7519 registered claims
	"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true,
	// RFC 8707 resource binding. A resource server reads `resource` as proof
	// that ZeroID recorded a resource restriction AT THE MINT and enforces the
	// binding on it — so the claim only means that if ZeroID is the only party
	// who can set it. Reserving it keeps the presence of the claim load-bearing: a caller
	// must never be able to make a token look resource-bound when it isn't, or
	// to widen a real binding by overriding it through additional_claims.
	"resource": true,
	// ZeroID identity claims
	"account_id": true, "project_id": true, "user_id": true, "owner_user_id": true,
	"external_id": true, "identity_type": true, "sub_type": true, "trust_level": true,
	"status": true, "name": true, "framework": true, "version": true, "publisher": true,
	"capabilities": true, "scopes": true, "grant_type": true, "delegation_depth": true,
	"user_email": true, "user_name": true,
	// ZeroID internal claims
	"act": true, "token_exchange": true, "trusted_by": true, "user_id_iss": true,
	// Set at issuance on an assertion for a third party, and refused here.
	domain.ClaimExchangeOnly: true,
	// The status list pointer (draft-ietf-oauth-status-list §5) names the bit a
	// verifier must read and where to read it. Only issuance can know either:
	// a caller-supplied one would point at a list the deployment does not
	// publish, or at a position whose bit says VALID.
	domain.ClaimStatusList: true,
	// grant_profile names the authorization grant profile a token was minted
	// from (a Workload Authorization Grant); only that grant writes it.
	GrantProfileClaim: true,
	// The IdP's issuer and subject for a person ZeroID resolved to the
	// deployer's user; only the federated grants write them.
	"user_idp_iss": true, "user_idp_sub": true,
	// RFC 9449 — cnf.jkt is set only from a validated DPoP proof. Block
	// callers from injecting it via additional_claims, which would otherwise
	// let a trusted-service caller mint a token that appears DPoP-bound to
	// an attacker-chosen key thumbprint.
	"cnf": true,
	// Authorization claims. `role` and
	// `privilege_scope` carry authorization weight downstream, so they must
	// never be settable via the ungated additional_claims map on ANY grant —
	// that would be a privilege-escalation vector for any caller that can
	// reach the token endpoint. They are honoured ONLY on the trusted-service
	// external-principal exchange path, set from dedicated request fields
	// after the TrustedServiceValidator has authorised the caller (see
	// ExternalPrincipalExchange). Reserving them here makes the additional_claims
	// route fail closed regardless of which grant is in play.
	"role":            true,
	"privilege_scope": true,
	// RFC 9068 §2.2.3.1 `roles` comes only from the deployer's person-grant
	// resolver, on a person root (see decidePersonGrant).
	"roles": true,
	// RFC 9068 §2.2.3.1 `groups` comes only from the IdP token, through the
	// issuer's claim_mapping.groups, on the person grants (and from the
	// verified parent on token exchange). A resource server may decide by
	// group, so a caller must never be able to set it.
	"groups": true,
	// RFC 9068 §2.2 `client_id` — set from the OAuth client the grant actually
	// authenticated or resolved (IssueRequest.ClientID), never from caller
	// input. It exists so a resource server can attribute a call to a client,
	// which makes a forgeable one worse than none: the CustomClaims loop in
	// IssueCredential runs AFTER the dedicated set, so without this entry an
	// `additional_claims: {"client_id": "..."}` would silently win and let a
	// caller impersonate any client — including a CIMD client, whose entire
	// identity is that one string because it has no registration row.
	//
	// `application_id` is deliberately NOT added here. It has carried the same
	// value on the authorization_code path since long before this claim
	// existed and is equally unreserved, so reserving it now could break a
	// trusted-service caller that legitimately sets it. That pre-existing gap
	// is worth its own change rather than being smuggled into this one.
	"client_id": true,
	// Step-up approvals (RFC 9396). A policy decision point may honour an
	// `authorization_details` entry only on a CIBA-minted token, and only
	// when its `approval_id` names a challenge it raised — but the claim
	// must still never be writable through additional_claims, or a token
	// from another grant could carry an approval nobody gave. ZeroID writes
	// it only on the CIBA path, from the approved request row
	// (stampAuthorizationDetails, which also stamps `approval_id` inside
	// each entry). `approval_id` is reserved at the top level too so no
	// caller can mint a look-alike.
	"authorization_details": true,
	"approval_id":           true,
	// Agent provenance. A policy decision point may project `origin`,
	// `agent_idp_iss` and `agent_idp_parent` into its principal and actor
	// context, where policies use them to tell native agents from IdP-registered ones
	// (e.g. "forbid unless origin == native", or trusting one IdP tenant).
	// ZeroID does not mint them yet; until it does from the identity row,
	// nothing may set them, or a caller with an id_token exchange could
	// claim to be a native agent.
	"origin":           true,
	"agent_idp_iss":    true,
	"agent_idp_parent": true,
	// Delegation lineage. `mission_id` names the delegation tree a token
	// belongs to, so audit and revocation that group by mission trust it; a
	// caller who could set it through additional_claims on the broker,
	// id_token or ID-JAG paths could graft a token onto someone else's tree.
	// `principal_type` says whether `sub` is a person or a workload, and is
	// what a `required_principal_type` policy and every RFC 8693-profile
	// consumer decide on, so a forged `user` would launder a workload chain
	// into a human-rooted one. `may_act` (RFC 8693 §4.4) names who may act
	// for the subject; only the issuer may assert it. `scope` is the RFC 9068
	// §2.2.3 string form ZeroID emits beside `scopes`, so it must carry the
	// same authority — never a caller-supplied value.
	"mission_id":     true,
	"principal_type": true,
	// `client_auth` says the client authenticated with a federated client
	// assertion; agent self-service refuses such tokens.
	ClientAuthClaim: true,
	"may_act":       true,
	"scope":         true,
	// Internal service tokens. `tenant_source` says the issuing grant took the
	// tenant from the caller rather than from a verified credential, and a
	// receiver refuses such a token wherever the tenant must be proven.
	// `resolved_user_id` names the user whose delegated credentials the
	// subject may use, and `resolved_user_source` says how ZeroID resolved
	// it; a receiver serves that user's credentials and no other.
	// `subject_kind` says whether the subject of an on-behalf exchange was a
	// person's own session or a workload, and a receiver gates person-only
	// routes on it. All four are worth something only if ZeroID alone writes
	// them, so neither additional_claims nor any other caller input may set or
	// remove them.
	"tenant_source":        true,
	"resolved_user_id":     true,
	"resolved_user_source": true,
	"subject_kind":         true,
	// Agent self-service (AgentAuthMiddleware) takes the identity it acts on
	// from `identity_id`, and introspection reports `agent_id`. ZeroID sets
	// neither, so additional_claims is the only way either reaches a signed
	// token; unreserved, a caller could name any agent and enroll its own key
	// on it through POST /agents/self/public-key.
	"identity_id": true,
	"agent_id":    true,
	// `api_key_id` names the API key an api_key-grant token was minted from.
	// An embedding service records it in its audit trail, so a
	// forged value would attribute a change to another key. Set only from the
	// key apiKeyGrant resolved.
	"api_key_id": true,
}

// audienceCodeoid is the audience profile for codeoid embedded-UI SSO tokens.
// Studio requests it on the user_session/external-principal exchange so a
// short-lived, user-identity JWT can drive the codeoid daemon's web operator
// surface. The name is the ONLY input a caller supplies — it maps to exactly
// one server-defined scope profile (never caller-supplied scopes).
const audienceCodeoid = "codeoid"

// defaultAudienceScopeProfiles is the BUILT-IN fallback map of audience name →
// the fixed scope set minted for that audience on the trusted external-principal
// exchange. Deployers ADD or OVERRIDE profiles via config
// (Config.AudienceScopeProfiles → ResolveAudienceScopeProfiles), so a NEW
// audience is a reviewed CONFIG change, not a code release. It stays
// server-defined either way (never caller-supplied): a caller only names an
// audience, which resolves to exactly one profile the deployer controls.
var defaultAudienceScopeProfiles = map[string][]string{
	// codeoid: the web-operator scope set the codeoid daemon re-verifies (via
	// JWKS) and reads from the `scopes` claim to authorize embedded-UI actions.
	// The `pipeline:*` scopes drive the embedded /packs Pack Browser + /pipeline
	// runner (pack.list needs pipeline:read); without them the embedded UI renders
	// but every pipeline verb is rejected "Missing scope: pipeline:read". Unlike
	// the api-key exchange flow (which widens its own request), the embed-handoff
	// token is used verbatim, so this server-side profile is the only lever.
	// `settings:*` drive the Settings screen and `fleet:read` the fleet board —
	// without them those surfaces fail "Missing scope: settings:read" (#400).
	// Together this is codeoid's full scope set (its protocol ALL_SCOPES): the
	// embedded UI is the user's own workspace, with the owner's reach.
	audienceCodeoid: {
		"session:list",
		"session:create",
		"session:attach",
		"session:watch",
		"session:send",
		"session:interrupt",
		"session:approve",
		"session:destroy",
		"session:read",
		"session:dispatch",
		"fs:read",
		"pipeline:read",
		"pipeline:create",
		"pipeline:answer",
		"pipeline:manage",
		"settings:read",
		"settings:write",
		"fleet:read",
	},
}

// allowedProfileScopes bounds what ANY audience profile (built-in default OR
// deployer config) may grant, so a config entry can never invent authority the
// server doesn't recognize. A profile scope outside this set fails startup
// (ResolveAudienceScopeProfiles, fail closed).
var allowedProfileScopes = map[string]bool{
	"session:list":      true,
	"session:create":    true,
	"session:attach":    true,
	"session:watch":     true,
	"session:send":      true,
	"session:interrupt": true,
	"session:approve":   true,
	"session:destroy":   true,
	"session:read":      true,
	"session:dispatch":  true,
	"fs:read":           true,
	"pipeline:read":     true,
	"pipeline:create":   true,
	"pipeline:answer":   true,
	"pipeline:manage":   true,
	"settings:read":     true,
	"settings:write":    true,
	"fleet:read":        true,
}

// ResolveAudienceScopeProfiles merges deployer-configured audience profiles over
// the built-in defaults and validates that every granted scope is in
// allowedProfileScopes. It returns an error (→ startup failure, fail closed) on
// an empty audience name or an unrecognized scope, so a config typo/mistake can
// never silently widen authority. Called once at server construction; the merged
// result is stored on the OAuthService. A nil/empty config yields the defaults.
func ResolveAudienceScopeProfiles(configured map[string][]string) (map[string][]string, error) {
	out := make(map[string][]string, len(defaultAudienceScopeProfiles)+len(configured))
	for aud, scopes := range defaultAudienceScopeProfiles {
		out[aud] = slices.Clone(scopes)
	}
	for aud, scopes := range configured {
		out[aud] = slices.Clone(scopes)
	}
	// Validate the MERGED set (built-in defaults AND deployer config) uniformly and
	// fail closed. Validating the defaults too guards against a future default
	// scope drifting out of allowedProfileScopes (a config trying to grant the same
	// scope would then be rejected while the default silently grants it).
	for aud, scopes := range out {
		if strings.TrimSpace(aud) == "" {
			return nil, fmt.Errorf("audience_scope_profiles: empty audience name")
		}
		if len(scopes) == 0 {
			// A recognized-but-empty profile mints a token with the audience stamped
			// and ZERO scopes — every scope-gated action then silently denies. Reject
			// at boot (fail loud) rather than shipping a scopeless audience.
			return nil, fmt.Errorf(
				"audience_scope_profiles[%q]: empty scope list — a recognized audience must grant at least one scope",
				aud)
		}
		for _, sc := range scopes {
			if !allowedProfileScopes[sc] {
				return nil, fmt.Errorf(
					"audience_scope_profiles[%q]: scope %q is not in the server's allowed profile-scope set",
					aud, sc)
			}
		}
	}
	return out, nil
}

// trustedServiceValidatorFunc checks whether the current request comes from a trusted
// internal service that is allowed to perform external principal exchange.
// The public type is zeroid.TrustedServiceValidator (hooks.go).
type trustedServiceValidatorFunc func(ctx context.Context) (serviceName string, err error)

// OAuthServiceConfig holds configuration for the OAuthService.
type OAuthServiceConfig struct {
	Issuer         string
	WIMSEDomain    string
	HMACSecret     string
	AuthCodeIssuer string
	// AudienceScopeProfiles is the merged+validated audience→scope map for the
	// external-principal exchange (from ResolveAudienceScopeProfiles). Nil falls
	// back to the built-in defaults.
	AudienceScopeProfiles map[string][]string
	// ExternalPrincipalRefreshTokenTTL is the lifetime (seconds) of a refresh
	// token minted by the external-principal exchange when the caller sets
	// IssueRefreshToken. 0 ⇒ the built-in default (12h).
	ExternalPrincipalRefreshTokenTTL int
	// TrustedServiceValidator is called during external principal token exchange
	// to verify the caller is a trusted internal service. If nil, external
	// principal exchange is disabled.
	TrustedServiceValidator trustedServiceValidatorFunc
}

// NewOAuthService creates a new OAuthService.
func NewOAuthService(
	credentialSvc *CredentialService,
	identitySvc *IdentityService,
	oauthClientSvc *OAuthClientService,
	apiKeyRepo *postgres.APIKeyRepository,
	authCodeRepo *postgres.AuthCodeRepository,
	jwksSvc *signing.JWKSService,
	refreshTokenSvc *RefreshTokenService,
	cfg OAuthServiceConfig,
) *OAuthService {
	return &OAuthService{
		credentialSvc:                    credentialSvc,
		identitySvc:                      identitySvc,
		oauthClientSvc:                   oauthClientSvc,
		apiKeyRepo:                       apiKeyRepo,
		authCodeRepo:                     authCodeRepo,
		jwksSvc:                          jwksSvc,
		refreshTokenSvc:                  refreshTokenSvc,
		issuer:                           cfg.Issuer,
		wimseDomain:                      cfg.WIMSEDomain,
		hmacSecret:                       cfg.HMACSecret,
		authCodeIssuer:                   cfg.AuthCodeIssuer,
		audienceScopeProfiles:            audienceProfilesOrDefault(cfg.AudienceScopeProfiles),
		externalPrincipalRefreshTokenTTL: cfg.ExternalPrincipalRefreshTokenTTL,
		trustedServiceValidator:          cfg.TrustedServiceValidator,
	}
}

// audienceProfilesOrDefault returns a deep copy of the configured profiles, or of
// the built-in defaults when nil — so direct NewOAuthService callers (e.g. tests)
// that don't set them still resolve the standard audiences. It always clones, so
// an OAuthService can never alias the package-global defaults (nil path) nor a map
// the caller retains and later mutates (non-nil path).
func audienceProfilesOrDefault(configured map[string][]string) map[string][]string {
	source := configured
	if source == nil {
		source = defaultAudienceScopeProfiles
	}
	out := make(map[string][]string, len(source))
	for aud, scopes := range source {
		out[aud] = slices.Clone(scopes)
	}
	return out
}

// SetTrustedServiceValidator sets the validator for external principal token exchange.
// Can be called after construction to override the config-provided validator.
func (s *OAuthService) SetTrustedServiceValidator(v trustedServiceValidatorFunc) {
	s.trustedServiceValidator = v
}

// HasTrustedServiceValidator reports whether a validator is installed, i.e.
// whether external principal exchange is enabled. Exists so the Server-level
// setter can be tested for the property its godoc promises — that passing nil
// DISABLES the feature rather than installing a wrapper that panics when called.
func (s *OAuthService) HasTrustedServiceValidator() bool {
	return s.trustedServiceValidator != nil
}

// SetBackchannelService wires the CIBA service after construction. Two-phase
// wiring avoids a circular dependency: BackchannelService needs CredentialService
// (which OAuthService already has) but OAuthService also needs to dispatch into
// BackchannelService for the CIBA grant.
func (s *OAuthService) SetBackchannelService(bc *BackchannelService) {
	s.backchannelSvc = bc
	if bc != nil {
		bc.setRequestingTokenVerifier(s.verifyRequestingToken)
		bc.setTrustedCallerCheck(s.isTrustedServiceCaller)
	}
}

// isTrustedServiceCaller reports whether the deployer's TrustedServiceValidator
// accepts the current request. False when none is installed.
func (s *OAuthService) isTrustedServiceCaller(ctx context.Context) bool {
	v := s.trustedServiceValidator
	if v == nil {
		return false
	}
	_, err := v(ctx)
	return err == nil
}

// verifyRequestingToken verifies a bc-authorize requesting_token: an access
// token this server issued (signature against its own keys, iss equal to its
// issuer), unexpired, and backed by an active, unrevoked credential row.
// The tenant comparison is the caller's.
func (s *OAuthService) verifyRequestingToken(ctx context.Context, tokenStr string) (*RequestingToken, error) {
	parsed, err := s.parseToken(tokenStr, true)
	if err != nil {
		return nil, fmt.Errorf("requesting_token is not a valid token from this issuer: %w", err)
	}
	if iss, _ := parsed.Issuer(); iss != s.issuer {
		return nil, fmt.Errorf("requesting_token was not issued by this server")
	}
	jti, _ := parsed.JwtID()
	if jti == "" {
		return nil, fmt.Errorf("requesting_token has no jti")
	}
	cred, active, err := s.credentialSvc.IntrospectToken(ctx, jti)
	if err != nil || cred == nil || !active {
		return nil, fmt.Errorf("requesting_token is not active")
	}
	// A CIBA chain continues the requesting token's act, so an internal
	// service token must not start one: the chain would carry a service's
	// actor, or an asserted tenant, into a token the receiver never asked for.
	if isInternalServiceToken(parsed, cred, s.serviceTokenCfg(), s.parseWIMSEURI) {
		return nil, fmt.Errorf("requesting_token is an internal service token")
	}
	sub, _ := parsed.Subject()
	rt := &RequestingToken{
		JTI: jti, Subject: sub, AccountID: cred.AccountID, ProjectID: cred.ProjectID,
		DPoPKeyThumbprint: cred.DPoPKeyThumbprint,
	}
	if cred.IdentityID != nil {
		rt.IdentityID = *cred.IdentityID
	}
	if act, err := jwt.Get[map[string]any](parsed, "act"); err == nil {
		rt.ActSubject, _ = act["sub"].(string)
		if b, merr := json.Marshal(act); merr == nil {
			rt.Act = b
		}
	}
	if exp, ok := parsed.Expiration(); ok {
		rt.ExpiresAt = exp
	}
	if cid, err := jwt.Get[string](parsed, "client_id"); err == nil {
		rt.ClientID = cid
	}
	rt.Groups = parentGroups(parsed)
	return rt, nil
}

// SetCIMDService wires the Client ID Metadata Document resolver after
// construction. When set to an enabled instance, the authorization_code flow
// resolves https:// client_id URLs by fetching + validating their published
// metadata documents (see internal/service/cimd.go). A nil or disabled
// instance leaves CIMD off — the auth-code paths use only the client registry.
func (s *OAuthService) SetCIMDService(c *CIMDService) {
	s.cimdSvc = c
}

// SetCIMDAdmissionService wires the per-account CIMD admission policy into the
// refresh_token grant. /oauth2/authorize checks it in the handler, after
// principal resolution; see CIMDAdmissionService.
func (s *OAuthService) SetCIMDAdmissionService(c *CIMDAdmissionService) {
	s.cimdAdmissionSvc = c
}

// checkCIMDRefreshAdmission refuses a refresh_token grant for a CIMD client
// that the refresh token's account no longer admits.
// draft-ietf-oauth-client-id-metadata-document-03 §6.1 answers a client
// rejected on trust grounds with invalid_client at the token endpoint. It
// allows, but does not require, revoking the client's tokens; they are kept,
// so an account that admits the client again makes them usable again.
func (s *OAuthService) checkCIMDRefreshAdmission(ctx context.Context, accountID, clientID string) error {
	decision, err := s.cimdAdmissionSvc.Check(ctx, accountID, clientID, "")
	if err != nil {
		return oauthServerError("failed to read the account's client admission policy", err)
	}
	if !decision.Admitted {
		log.Warn().
			Str("client_id", clientID).
			Str("account_id", accountID).
			Str("reason", decision.Reason).
			Msg("refresh_token grant refused: the account does not admit this CIMD client")
		return oauthUnauthorized(decision.Description(), nil)
	}
	return nil
}

// cimdOAuthError maps a CIMD resolution error sentinel to the RFC 6749 §5.2
// OAuth error the /oauth2/authorize and /oauth2/token responses should carry.
// It never surfaces the wrapped cause's message to the client (fetch details
// can leak our DNS view / internal topology); the cause is preserved on the
// OAuthError for server-side logs.
func cimdOAuthError(err error) error {
	switch {
	case errors.Is(err, ErrCIMDInvalidClientID):
		return oauthBadRequestCause(oautherror.InvalidRequest,
			"client_id is not a valid metadata document URL", err)
	case errors.Is(err, ErrCIMDInvalidDocument):
		// RFC 7591 invalid_client_metadata — the document exists but is
		// malformed or declares an unsupported shape.
		return oauthBadRequestCause(oautherror.InvalidClientMetadata,
			"client id metadata document is invalid", err)
	case errors.Is(err, ErrCIMDDomainNotAllowed):
		return oauthUnauthorized("client_id metadata domain is not allowed", err)
	case errors.Is(err, ErrCIMDFetch):
		return oauthUnauthorized("could not retrieve client id metadata document", err)
	case errors.Is(err, ErrCIMDDisabled):
		return oauthUnauthorized("client id metadata documents are not enabled", err)
	default:
		return oauthServerError("client id metadata resolution failed", err)
	}
}

// SetIDJAGReplayStore wires the single-use ledger for redeemed MCP ID-JAG jti
// values. Required whenever ID-JAG federation is enabled — the
// idJAGBearer path consumes jti against this store as its final gate. Wired in
// server.go alongside the external-issuer registry.
func (s *OAuthService) SetIDJAGReplayStore(store IDJAGReplayStore) {
	s.idJAGReplayStore = store
}

// SetObservedIDJAGResourceStore wires the observed-MCP-server inventory
// (zeroid#259). Optional: when unset, ID-JAG exchanges behave exactly as before
// and nothing is recorded. Wired in server.go alongside the replay store.
func (s *OAuthService) SetObservedIDJAGResourceStore(store ObservedIDJAGResourceStore) {
	s.observedIDJAGResources = store
}

// SetClientAssertionReplayStore wires the single-use ledger for redeemed RFC
// 7523 §2.2 client-assertion jti values. REQUIRED for private_key_jwt client
// authentication: verifyClientAssertion fails closed when this is unset, so a
// deployment that forgets to wire it rejects key-based clients rather than
// accepting replayable assertions.
func (s *OAuthService) SetClientAssertionReplayStore(store clientAssertionReplayGuard) {
	s.clientAssertionReplay = store
}

// SetClientJWKSCache wires the per-client JWKS cache used to verify assertions
// from clients that published a `jwks_uri` rather than an inline `jwks`. The
// cache must be constructed with an SSRF-guarded HTTP client (server.go does
// this) — a registered jwks_uri is attacker-supplied input that this server
// makes outbound requests to.
func (s *OAuthService) SetClientJWKSCache(cache *ClientJWKSCache) {
	s.clientJWKS = cache
}

// SetAllowUnverifiedExternalPrincipalSubject makes the external-principal
// exchange accept a presented subject_token without verifying it, as it did
// before subject verification. Off (the default) means a presented
// subject_token must be an active token this server issued, for the same
// tenant and person the request names. For a deployment whose trusted
// services present tokens from another issuer on that exchange; such a
// deployment should move them to the ID-token exchange or send no
// subject_token instead. atomic so a test can flip it on a shared server.
func (s *OAuthService) SetAllowUnverifiedExternalPrincipalSubject(allow bool) {
	s.allowUnverifiedExternalPrincipalSubject.Store(allow)
}

// SetRequireTokenInspectionAuth toggles strict client authentication on the
// introspection (RFC 7662) and revocation (RFC 7009) endpoints. When true,
// anonymous callers are rejected; when false, the accept-and-verify posture
// is used (anonymous allowed, presented credentials still verified). Wired
// from config at startup (server.go) and flippable at runtime so a test can
// exercise both modes on a shared server without standing up a second one.
func (s *OAuthService) SetRequireTokenInspectionAuth(require bool) {
	s.requireTokenInspectionAuth.Store(require)
}

// RegisterGrant registers a custom grant type handler on the OAuth service.
func (s *OAuthService) RegisterGrant(name string, handler CustomGrantHandler) {
	if s.customGrants == nil {
		s.customGrants = make(map[string]CustomGrantHandler)
	}
	s.customGrants[name] = handler
	// Registering again without the resource option withdraws it.
	delete(s.customGrantResource, name)
}

// RegisterGrantAcceptingResource registers a custom grant that accepts the RFC
// 8707 resource parameter. The handler receives the validated list in
// TokenRequest.Resource and must bind the token it issues to it (the
// external-principal exchange does); a custom grant registered with
// RegisterGrant is refused a resource with invalid_target.
func (s *OAuthService) RegisterGrantAcceptingResource(name string, handler CustomGrantHandler) {
	s.RegisterGrant(name, handler)
	if s.customGrantResource == nil {
		s.customGrantResource = make(map[string]bool)
	}
	s.customGrantResource[name] = true
}

// TokenRequest represents an OAuth2 token request.
// Tenant (account_id, project_id) is required for client_credentials grant
// (multi-tenant client_id lookup) and optional for other grants where tenant
// is derived from the credential material (WIMSE URI, auth code JWT, etc.).
type TokenRequest struct {
	GrantType string
	// AccessTokenAlg asks for an access token signed with this algorithm.
	// Empty means the server's default. One the server cannot sign with is
	// refused, never replaced by the default.
	AccessTokenAlg string
	ClientID       string
	ClientSecret   string
	// ClientAssertion / ClientAssertionType carry RFC 7523 §2.2 private_key_jwt
	// CLIENT AUTHENTICATION — distinct from Assertion below, which is the RFC
	// 7523 §2.1 authorization GRANT. The two are easy to conflate because both
	// are signed JWTs defined by the same RFC: §2.1 answers "on whose authority
	// is this token issued", §2.2 answers "which client is asking". A single
	// request may legitimately carry both (a jwt-bearer grant presented by a
	// private_key_jwt client), so they are separate fields and are never read
	// interchangeably.
	ClientAssertion     string
	ClientAssertionType string
	Scope               string
	AccountID           string // tenant — required for client_credentials and external principal exchange
	ProjectID           string // tenant — required for client_credentials and external principal exchange
	// Assertion is the RFC 7523 §2.1 assertion JWT for the jwt-bearer grant.
	// Named for the spec rather than ZeroID's legacy `subject` wire spelling,
	// which now survives only as the deprecated request alias the handler
	// resolves — so the old name lives at exactly one place instead of three.
	Assertion string
	APIKey    string // zid_sk_* API key for api_key grant
	// token_exchange (RFC 8693) fields:
	SubjectToken     string // the subject token being exchanged
	SubjectTokenType string // urn:ietf:params:oauth:token-type:access_token or jwt
	ActorToken       string // the sub-agent's JWT assertion (NHI delegation only)
	// External principal exchange fields (RFC 8693 with subject_token_type=jwt):
	// Populated by the trusted service (e.g. admin) that already authenticated the user.
	UserID           string         // external user ID (e.g. Clerk user ID)
	UserEmail        string         // user email
	UserName         string         // user display name
	ApplicationID    string         // optional application scope
	AdditionalClaims map[string]any // arbitrary claims to inject into the issued JWT
	// Role and PrivilegeScope are authorization claims
	// that the trusted service (already authenticated via TrustedServiceValidator)
	// may set on the issued token. They are minted into the `role` (string) and
	// `privilege_scope` (array of strings) JWT claims ONLY on the trusted-service
	// external-principal exchange path. They CANNOT be set via AdditionalClaims —
	// both names are in reservedClaims — so an untrusted caller can never inject
	// them. On any non-trusted path these fields are ignored (never reach the
	// token), because only ExternalPrincipalExchange reads them and that function
	// rejects untrusted callers before issuance.
	Role           string   // authorization role claim (`role`)
	PrivilegeScope []string // authorization privilege scope claim (`privilege_scope`)
	// Audience is an OPTIONAL, server-recognized audience profile name (e.g.
	// "codeoid"). Honoured ONLY on the trusted external-principal exchange:
	// when it matches a known profile in audienceScopeProfiles, the issued
	// token carries `aud` = the audience name plus that profile's fixed scope
	// set in the `scopes` claim. Arbitrary caller scopes are never honoured for
	// a profiled audience — the audience name is the whole input. An empty
	// value leaves issuance unchanged (default `aud` = issuer, scopes from
	// Scope); a non-empty value that names no known profile is rejected with
	// `invalid_target` (RFC 8693) rather than silently downgraded. Like
	// Role/PrivilegeScope this is a dedicated field, never settable via
	// AdditionalClaims (`aud`/`scopes` are reserved).
	Audience string
	// IssueRefreshToken requests that the external-principal exchange ALSO mint a
	// rotating refresh token alongside the short-lived access token, so the
	// external principal (e.g. an embedded codeoid workspace) can keep its
	// session alive by self-rotating at /oauth2/token instead of the broker
	// re-minting on a timer. Honoured ONLY on the trusted external-principal
	// exchange AND ONLY for a profiled Audience (the refresh grant re-stamps that
	// `aud`/scope profile on every rotation). Ignored when Audience is empty.
	IssueRefreshToken bool
	// Resource carries the RFC 8707 `resource` request parameter — the protected
	// resource(s) the minted token is being bound to. A single
	// value or several; the wire accepts a bare string or an array, and a
	// form-encoded request may repeat the parameter (RFC 8707 §2).
	//
	// It only ever NARROWS. The values are stamped as the token's `aud` AND as
	// the reserved `resource` claim that a resource server enforces the binding on, and
	// grant no authority the grant did not already carry — which is why an
	// arbitrary caller-supplied identifier is safe to accept without a registry
	// of known resource servers.
	//
	// Mutually exclusive with Audience: that names a server-defined scope profile
	// (it widens), this names a resource (it narrows). Both on one request is
	// `invalid_request` — see checkResourceAudienceExclusive.
	//
	// Validated once in Token() before dispatch, so every grant sees a list that
	// is already syntax-checked and de-duplicated.
	Resource []string
	// authorization_code grant fields:
	Code         string // HS256 auth code JWT
	CodeVerifier string // PKCE S256 code verifier
	RedirectURI  string // OAuth redirect URI
	// refresh_token grant fields:
	RefreshTokenStr string // raw refresh token (zid_rt_*)
	// TrustedService is true when the caller has been authenticated as a trusted
	// internal service (via AdminAuth middleware). Required for external principal exchange.
	TrustedService bool
	// CIBA (urn:openid:params:grant-type:ciba) grant fields:
	AuthReqID string // opaque handle returned by POST /oauth2/bc-authorize
	// RequestingToken is the requesting_token a CIBA poll presents when the
	// bc-authorize request was made with one.
	RequestingToken string
	// DPoPKeyThumbprint is the base64url JWK thumbprint of the client's DPoP key.
	// Non-empty when the token endpoint received a valid DPoP proof (RFC 9449).
	// The issued credential will carry cnf.jkt and token_type "DPoP" when set.
	DPoPKeyThumbprint string
	// AuthorizationHeaderSent is true when the token request carried an
	// Authorization header, whatever its scheme. It authenticates nothing: only
	// the success line of an authorization_code redemption reads it, so an
	// operator can show that a public client sent no client credentials at all.
	AuthorizationHeaderSent bool
}

// Token handles the /oauth2/token endpoint dispatch.
func (s *OAuthService) Token(ctx context.Context, req TokenRequest) (tok *domain.AccessToken, err error) {
	ctx = WithPolicyMemo(ctx)
	// With token.scope_rules=shadow, record what the stricter scope rules
	// would change about this request once its outcome is known. The trace
	// only observes: the token and the error returned are untouched. With
	// enforce, the same trace decides where the token is minted, and records
	// what it changed.
	ctx, trace := s.credentialSvc.traceScopes(ctx, scopeTraceGrant(req.GrantType))
	// With enforce, a scope refusal is answered invalid_scope (rule D).
	// Deferred first so it runs last, after done has judged the refusal as
	// today's rules answered it.
	defer func() { err = trace.answer(err) }()
	defer func() { trace.done(ctx, err) }()
	// RFC 8707 resource indicators. Resolved here, once, BEFORE
	// grant dispatch so every grant — including custom ones registered via
	// RegisterGrant — sees the same validated list and no grant can forget the
	// exclusivity rule. Order matters: the audience/resource conflict is a
	// malformed REQUEST (invalid_request) and is reported as such even when the
	// resource values would also have failed validation, so a caller that made
	// both mistakes is told about the structural one first.
	if err := checkResourceAudienceExclusive(req); err != nil {
		return nil, err
	}
	// Refused here, before any grant spends a single-use code or assertion.
	if req.AccessTokenAlg != "" {
		key, ok := s.jwksSvc.SigningKeyFor(req.AccessTokenAlg)
		if !ok {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				fmt.Sprintf("access_token_signed_response_alg %.16q is not supported by this server", req.AccessTokenAlg))
		}
		ctx = withAccessTokenKey(ctx, key)
	}
	validatedResources, err := validateResourceIndicators(req.Resource)
	if err != nil {
		return nil, err
	}
	req.Resource = validatedResources
	if len(req.Resource) > 0 && !grantSupportsResource(req.GrantType) && !s.customGrantResource[req.GrantType] {
		return nil, rejectUnsupportedResource(req, req.GrantType)
	}
	// An exchange-only resource is refused here, before any grant spends a
	// single-use code or assertion, so the client can retry with another
	// resource. IssueCredential checks the signed aud again, which also
	// covers the on-behalf exchange skipped here and audiences that do not
	// come from this parameter.
	if !s.isOnBehalfCandidate(req) {
		if _, err := s.credentialSvc.checkExchangeOnly("", req.Resource); err != nil {
			return nil, err
		}
	}

	switch req.GrantType {
	case "client_credentials":
		return s.clientCredentials(ctx, req)
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		return s.jwtBearer(ctx, req)
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		// RFC 8693 §2.2.1 makes issued_token_type REQUIRED on every
		// token-exchange response. Stamped here, at the one dispatch point,
		// so all three exchange modes (NHI delegation, the trusted-broker
		// principal exchange, OIDC ID-token federation) carry it and a new
		// mode cannot forget to. Every mode issues a ZeroID access token,
		// except a token with an exchange-only audience, which
		// IssueCredential already labels as a JWT assertion.
		tok, err = s.tokenExchange(ctx, req)
		if tok != nil && tok.IssuedTokenType == "" {
			tok.IssuedTokenType = TokenTypeAccessToken
		}
		return tok, err
	case "api_key":
		return s.apiKeyGrant(ctx, req)
	case "authorization_code":
		return s.authorizationCode(ctx, req)
	case "refresh_token":
		return s.refreshToken(ctx, req)
	case domain.GrantTypeAssertedTenantURN:
		return s.assertedTenantGrant(ctx, req)
	case string(domain.GrantTypeCIBA):
		if s.backchannelSvc == nil {
			return nil, oauthBadRequest(oautherror.UnsupportedGrantType, "CIBA is not enabled on this deployment")
		}
		return s.backchannelSvc.Redeem(ctx, RedeemInput{
			AuthReqID:         req.AuthReqID,
			ClientID:          req.ClientID,
			ClientSecret:      req.ClientSecret,
			RequestingToken:   req.RequestingToken,
			DPoPKeyThumbprint: req.DPoPKeyThumbprint,
		})
	default:
		// Check custom grant handlers registered via RegisterGrant.
		if handler, ok := s.customGrants[req.GrantType]; ok {
			return handler(ctx, req)
		}
		return nil, oauthBadRequest(oautherror.UnsupportedGrantType, req.GrantType)
	}
}

func (s *OAuthService) clientCredentials(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	// RFC 6749 §4.4.2: the client MUST authenticate. Checked first, so nothing
	// below (tenant derivation included) runs for an anonymous caller.
	if req.ClientID == "" {
		return nil, oauthUnauthorized("client_credentials requires client authentication", nil)
	}

	// Naming half a tenant is malformed whichever way the tenant is decided.
	if (req.AccountID == "") != (req.ProjectID == "") {
		return nil, oauthBadRequest(oautherror.InvalidRequest,
			"account_id and project_id must be sent together, or both omitted")
	}
	trace := scopeTraceFrom(ctx)
	trace.ask(parseScopeString(req.Scope), true)
	// The tenant is recorded from the identity once it resolves, never from
	// the request: a caller could otherwise name any tenant it likes.

	// A client_assertion from a trusted workload issuer authenticates the
	// agent with no registered client. Not for a reserved client id: that
	// names one of the deployment's own clients, which authenticates as
	// itself (a workload_token service client presents a platform token
	// too). Otherwise any account that added the deployment's cluster as
	// a workload issuer row would capture its services' requests here.
	if !s.isReservedClientID(req.ClientID) {
		entry, ok, err := s.workloadIssuerFor(ctx, req)
		if err != nil {
			return nil, err
		}
		if ok {
			return s.federatedClientCredentials(ctx, req, entry)
		}
	}

	// Authenticate the client with whatever its REGISTERED method requires —
	// a client_secret, or an RFC 7523 §2.2 client_assertion. This used to call
	// VerifyClientSecret directly and consult the registered method nowhere,
	// which both accepted a secret from a key-based client and made a
	// secretless key-based client unable to authenticate here at all.
	// cimdFallback=false: client_credentials does not admit CIMD clients.
	client, err := s.authenticateRegisteredClient(ctx, req, false)
	if err != nil {
		return nil, err
	}
	// A workload_token client is only ever a service client: linked to a
	// usable service identity in the service tenant. Its token, good for
	// minutes, must never mint for an identity outside it (the other service
	// grants already require this).
	if client.TokenEndpointAuthMethod == ClientAuthMethodWorkloadToken {
		if _, err := s.requireServiceClient(ctx, client, s.serviceTokenCfg()); err != nil {
			return nil, err
		}
	}
	trace.setClient(client)

	// Ensure client_credentials grant is permitted.
	allowed := slices.Contains(client.GrantTypes, "client_credentials")
	if !allowed {
		return nil, oauthBadRequest(oautherror.UnauthorizedClient, "client not authorized for client_credentials grant")
	}

	// A client_credentials client registered with zero scopes can mint
	// NOTHING — there is no human or delegation chain to fall back to here,
	// so the client's registered scope set IS the entire authority ceiling.
	// intersectScopes treats an empty allow-list as "no restriction" (RFC 6749
	// §3.3 default) which is correct for the chained api_key/jwt_bearer/
	// token_exchange paths (they have a separate identity/policy ceiling), but
	// for client_credentials it would let a scope-less client echo arbitrary
	// requested scopes. Deny outright instead of calling the shared helper,
	// except where token.scope_rules=enforce bounds the request instead
	// (refuseScopelessClient).
	if len(client.Scopes) == 0 {
		if err := refuseScopelessClient(trace); err != nil {
			return nil, err
		}
	}

	// Resolve the identity this token is for.
	//
	// A client whose REGISTRATION links an identity (identity_id) mints for
	// that identity, in that identity's tenant, whether or not the request
	// names a tenant. The link is written by an administrator inside the
	// identity's own tenant, so the caller cannot steer it. A request that
	// does name a tenant must name the link's (the rule the ID-JAG grant
	// applies); otherwise the request is refused rather than quietly
	// minted into the other tenant's external_id match, which would let the
	// caller pick between two identities. A conformant client (RFC 6749
	// §4.4.2 defines only grant_type and scope) names none.
	//
	// A client with no link keeps the original rule: the request must name a
	// tenant, and the token is for the identity whose external_id is the
	// client_id within it. There is deliberately no cross-tenant external_id
	// search for such a client: anyone in another tenant can create an
	// identity with this client's id as its external_id, and a search would
	// let them make the answer ambiguous or, for a client with no identity
	// yet, decide it.
	var identity *domain.Identity
	if client.IdentityID != nil && *client.IdentityID != "" {
		identity, err = s.identitySvc.repo.GetLinkedByID(ctx, *client.IdentityID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, oauthUnauthorized("the client's linked identity no longer exists", err)
			}
			return nil, oauthServerError("failed to resolve the client's linked identity", err)
		}
		if identity.AccountID == "" || identity.ProjectID == "" {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "the client's linked identity has no complete tenant")
		}
		// The messages do not echo the linked tenant: the caller either
		// already knows it or has no business learning it from an error.
		if req.AccountID != "" && req.AccountID != identity.AccountID {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				"account_id does not match the tenant of the identity this client is registered to; "+
					"omit account_id and project_id to use it")
		}
		if req.ProjectID != "" && req.ProjectID != identity.ProjectID {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				"project_id does not match the tenant of the identity this client is registered to; "+
					"omit account_id and project_id to use it")
		}
	} else {
		if req.AccountID == "" {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				"this client's registration links no identity, so its tenant cannot be derived; "+
					"link one (identity_id) or send account_id and project_id")
		}
		// The service tenant is reached only through a client linked to a
		// service identity there: an unlinked client takes its tenant from
		// the request, and anyone can register one.
		if s.serviceTokenCfg().inServiceTenant(req.AccountID) {
			return nil, oauthBadRequest(oautherror.UnauthorizedClient, "client is not authorized for this tenant")
		}
		identity, err = s.identitySvc.repo.GetByExternalID(ctx, req.ClientID, req.AccountID, req.ProjectID)
		if err != nil {
			return nil, oauthUnauthorized(fmt.Sprintf("no identity found for client_id %s", req.ClientID), err)
		}
	}
	if !identity.Status.IsUsable() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
	}
	if identity.IsExpired() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
	}
	// An approval channel's token comes only from a client registered as its
	// channel, by a caller marked with WithTrustedApprovalChannelWrite. The
	// embedder recognises a channel by its identity, and this is the grant it
	// accepts a channel token from, so the client is what proves the channel:
	// a client registered before the identity became a channel, or an
	// unlinked client whose client_id matches the channel's external_id, must
	// not mint for it.
	if IsApprovalChannel(identity) && !client.ChannelTrusted {
		return nil, oauthBadRequest(oautherror.UnauthorizedClient,
			"an approval channel's token comes only from a client registered as its channel")
	}
	trace.setIdentity(identity)
	// A token in the service tenant is one of the deployment's services
	// calling as itself, which a receiver recognises by client_id and this
	// account. Only such a service's own client may mint one, and it lives
	// at most five minutes.
	var serviceTokenExpiry *time.Time
	if cfg := s.serviceTokenCfg(); cfg.inServiceTenant(identity.AccountID) {
		if _, err := s.requireServiceClient(ctx, client, cfg); err != nil {
			return nil, err
		}
		// Bound to the one receiver it is for, like every internal service token.
		if len(req.Resource) != 1 {
			return nil, oauthBadRequest(oautherror.InvalidTarget,
				"a token in the service tenant requires exactly one resource")
		}
		exp := time.Now().Add(serviceTokenMaxTTL * time.Second)
		serviceTokenExpiry = &exp
	}

	// Resolve the identity policy — the authority ceiling. Without this
	// the chokepoint can't enforce TTL, scope, delegation-depth, trust-
	// level, or policy-expiry caps for client_credentials. Mirrors the
	// pattern used in jwt_bearer / token_exchange / api_key.
	//
	// Resolved BEFORE the scope grant is computed (rather than after, as
	// before) so its AllowedScopes narrows the grant here too — not only
	// deep inside IssueCredential's EnforcePolicy/dual-read checks, which
	// hard-reject the whole request instead of narrowing, and would
	// otherwise let this grant say "grantable" while IssueCredential still
	// refuses the same request for the same underlying reason.
	policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return nil, oauthServerError("failed to resolve identity credential policy", err)
	}

	// Narrow against the client's own scopes first (checked above: a
	// client with none can mint nothing), then against the identity's
	// policy and row ceilings. client.Scopes is non-empty, so grantScopes
	// always sees a restricting ceiling and never returns an empty grant,
	// except for an identity whose own ceiling lists no scope, which gets
	// none (grantIdentityScopes). In enforce mode a client with no scopes
	// reaches here too, for a request that names no scope
	// (refuseScopelessClient): it is narrowed as any omitted request is, and
	// IssueCredential then takes that default away (rule A).
	policyScopes, rowScopes := identityScopeCeilings(policy, identity)
	trace.strictCeiling(clientCeilingName(client), client.Scopes)
	trace.ceiling(policyCeilingName(ownerIdentity, false), policyScopes)
	trace.identityCeiling(ceilingIdentityScopes, identity)
	scopes, err := grantIdentityScopes(req.Scope, identity, client.Scopes, policyScopes, rowScopes)
	if err != nil {
		return nil, err
	}

	issue := IssueRequest{
		Identity:          identity,
		IdentityPolicyID:  policy.ID,
		Scopes:            scopes,
		GrantType:         domain.GrantTypeClientCredentials,
		DPoPKeyThumbprint: req.DPoPKeyThumbprint,
		// RFC 9068 §2.2: the client just authenticated. A resource server
		// attributing the call (an approval channel's recorded client, for
		// one) reads this claim, not the identity's WIMSE sub.
		ClientID: client.ClientID,

		CredentialExpiresAt: serviceTokenExpiry,
	}
	bindResourceOnIssue(&issue, req.Resource)

	// IssueCredential names the identity's tenant on the response, so a
	// caller that sent none still learns which tenant it minted into.
	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		return nil, err
	}

	return accessToken, nil
}

// refuseScopelessClient returns the refusal of a client_credentials request
// from a client registered with no scopes, or nil when the request goes on.
// Today's rules refuse it whatever it names: the client's registered scopes
// are its whole ceiling on this grant, and an empty one would otherwise place
// no restriction. With token.scope_rules=enforce, rules A and B bound it
// instead, as they bound a federated client assertion of an agent with no
// scope limit (issuesNoScopeLimit): a request that names no scope goes on,
// through every check the grant makes, and is issued a token with no scopes;
// one that names a scope stays refused, since the client lists none. In
// shadow mode the refusal stands and the change is recorded; in off mode
// there is no trace and the refusal stands.
func refuseScopelessClient(trace *scopeTrace) error {
	refusal := oauthBadRequest(oautherror.InvalidScope, "client is registered with no scopes and cannot be granted any")
	if trace.issuesNoScopeLimit(refusal) {
		return nil
	}
	return refusal
}

// jwtBearer implements RFC 7523: the agent presents a self-signed JWT assertion.
// The assertion is validated against the identity's registered public_key_pem.
// iss must equal the agent's WIMSE URI; aud must equal the issuer URL.
func (s *OAuthService) jwtBearer(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if req.Assertion == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "assertion is required for the jwt-bearer grant (RFC 7523 §2.1)")
	}

	// MCP Enterprise-Managed-Authorization ID-JAG: an assertion
	// whose JWS typ header is oauth-id-jag+jwt is an Identity Assertion
	// Authorization Grant signed by a corporate IdP — it MUST be validated
	// against that IdP's JWKS (the #88 external-issuer substrate), NOT this
	// path's registered-per-identity public key. Branch before any NHI-specific
	// work so the two validation modes stay cleanly separate (D2: the branch
	// must be unambiguous). Every other (non-ID-JAG) assertion keeps the exact
	// NHI self-signed behavior below.
	// A Workload Authorization Grant (typ oauth-wag+jwt) is likewise verified
	// against its WIP's workload issuer row, not this path's key (oauth_wag.go).
	if hdr, ok := decodeJWTHeader(req.Assertion); ok {
		switch hdr.Typ {
		case idJAGTyp:
			return s.idJAGBearer(ctx, req)
		case WAGTyp:
			return s.wagBearer(ctx, req)
		}
	}

	// `resource` is honoured on the ID-JAG profile only, where it narrows the
	// set the corporate IdP authorized. The NHI self-signed path has no such
	// authorized set — the assertion proves possession of a registered key and
	// says nothing about which resources the agent may reach — so there is
	// nothing to narrow against and binding would be an unreviewed grant of
	// exactly the kind resource binding avoids by only ever narrowing. Reject rather
	// than ignore: the grant type is marked as supporting `resource`, so without
	// this the parameter would be silently dropped here.
	if err := rejectUnsupportedResource(req, "self-signed jwt-bearer (RFC 7523)"); err != nil {
		return nil, err
	}

	// Reject alg=none / HS* before any further work — JWT-SVID §3.
	if err := s.validateAssertionAlg(req.Assertion); err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "assertion JWT uses an unsupported algorithm", err)
	}

	// Peek at the assertion without signature verification to extract the iss claim (WIMSE URI).
	peeked, err := jwt.ParseInsecure([]byte(req.Assertion))
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "assertion JWT is malformed", err)
	}

	wimseURI, _ := peeked.Issuer()
	if wimseURI == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "assertion JWT missing iss claim")
	}

	// Parse tenant from the WIMSE URI itself — no caller-supplied tenant headers needed.
	accountID, projectID, err := s.parseWIMSEURI(wimseURI)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "invalid WIMSE URI in assertion", err)
	}

	// Resolve the identity by WIMSE URI, scoped to the tenant extracted above.
	identity, err := s.identitySvc.repo.GetByWIMSEURI(ctx, wimseURI, accountID, projectID)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, fmt.Sprintf("unknown issuer %s", wimseURI), err)
	}
	if !identity.Status.IsUsable() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "agent identity is suspended or deactivated")
	}
	if identity.IsExpired() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
	}
	if identity.PublicKeyPEM == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, fmt.Sprintf("no public key registered for identity %s — register a key before using jwt_bearer", identity.ID))
	}

	agentPubKey, keyAlg, err := parseAcceptedKey(s.jwksSvc.Profile(), identity.PublicKeyPEM)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "registered public key is invalid", err)
	}

	// Fully validate the assertion JWT against the agent's registered public key.
	assertionToken, err := jwt.Parse([]byte(req.Assertion),
		jwt.WithKey(keyAlg, agentPubKey),
		jwt.WithValidate(true),
		jwt.WithAudience(s.issuer),
	)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "assertion JWT validation failed", err)
	}

	// RFC 7523 §3 mandatory claims. jwx's WithValidate(true) honors them
	// when present but does not require them — supplement here.
	//   §3 (2): "The JWT MUST contain a 'sub' (subject) claim ..."
	//   §3 (4): "The JWT MUST contain an 'exp' (expiration) claim ..."
	if _, ok := assertionToken.Subject(); !ok {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "assertion JWT missing required sub claim")
	}
	if _, ok := assertionToken.Expiration(); !ok {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "assertion JWT missing required exp claim")
	}

	// iss must match the identity's WIMSE URI.
	if iss, _ := assertionToken.Issuer(); iss != identity.WIMSEURI {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "iss claim does not match identity WIMSE URI")
	}

	// Resolve the identity policy — the authority ceiling for scopes, TTL,
	// grant types, and trust level. Its allowed_scopes and the identity's own
	// allowed_scopes ceiling both narrow the grant (identityScopeCeilings).
	policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return nil, oauthServerError("failed to resolve identity credential policy", err)
	}
	trace := scopeTraceFrom(ctx)
	trace.setIdentity(identity)
	trace.ask(parseScopeString(req.Scope), true)
	policyScopes, rowScopes := identityScopeCeilings(policy, identity)
	trace.ceiling(policyCeilingName(ownerIdentity, false), policyScopes)
	trace.identityCeiling(ceilingIdentityScopes, identity)
	scopes, err := grantIdentityScopes(req.Scope, identity, policyScopes, rowScopes)
	if err != nil {
		return nil, err
	}

	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, IssueRequest{
		// The ceiling rule (P1) counts a workload that named a scope no layer capped.
		ScopeCeilingUnbounded: len(policyScopes) == 0 && !identity.ScopeCeilingRestricts(),
		Identity:              identity,
		IdentityPolicyID:      policy.ID,
		Scopes:                scopes,
		GrantType:             domain.GrantTypeJWTBearer,
		DPoPKeyThumbprint:     req.DPoPKeyThumbprint,
	})
	if err != nil {
		return nil, err
	}

	return accessToken, nil
}

// tokenExchange implements RFC 8693 for agent-to-agent delegation.
//
// An orchestrator agent delegates a downscoped credential to a sub-agent.
// The orchestrator proves its current authority via subject_token (its active JWT).
// The sub-agent proves its identity via actor_token (a self-signed JWT assertion,
// same mechanism as jwt_bearer). The issued credential carries:
//
//	sub  = sub-agent's WIMSE URI  (who holds/uses this token; authz checks sub-agent's policies)
//	act  = {"sub": orchestrator's WIMSE URI}  (RFC 8693 section 4.1 delegation chain for audit)
//	scopes = requested intersection of orchestrator's granted scopes intersection of sub-agent's allowed_scopes
//
// Both parties must belong to the same tenant. The sub-agent must have a registered
// public key (same requirement as jwt_bearer).
func (s *OAuthService) tokenExchange(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if req.SubjectToken == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "subject_token is required for token_exchange grant")
	}

	// RFC 8693 defines several exchange modes:
	//   1. Direct OIDC federation (issue #88): subject_token_type=id_token →
	//      ZeroID itself verifies the upstream IdP's signature against a
	//      configured JWKS. The TrustedServiceValidator hook is *not* used —
	//      this path is the trust anchor. Dispatch happens before the
	//      actor_token check because direct federation never carries one.
	//      An authenticated client that names the subject only as a JWT
	//      takes this path too (jwtSubjectIsIDTokenExchange).
	//   2. NHI delegation: subject_token (orchestrator) + actor_token
	//      (sub-agent) → delegated token.
	//   3. External principal exchange (broker): subject_token from a
	//      trusted upstream service → zeroid token. ZeroID gates on the
	//      caller via TrustedServiceValidator and trusts the relay to
	//      have done the IdP-side verification.
	if req.SubjectTokenType == SubjectTokenTypeIDToken {
		return s.externalIDTokenExchange(ctx, req)
	}
	if req.ActorToken == "" {
		// A session broker naming a person, and one of the deployment's own
		// services exchanging a caller's token, authenticate as clients and
		// are routed before the ID-token check, which would otherwise read
		// any authenticated client with a jwt subject as federation. Both
		// apply only while internal service tokens are configured.
		if s.isSessionBrokerRequest(req) {
			return s.ExternalPrincipalExchange(ctx, req)
		}
		if s.isOnBehalfCandidate(req) {
			// Routed on a VERIFIED client only, so a caller of the paths
			// below that happens to send a client_id or a stray assertion
			// keeps its route. A reserved client id is one of the
			// deployment's own services, which has no other route here:
			// its failure is reported, not retried elsewhere.
			client, err := s.authenticateRegisteredClient(ctx, req, false)
			if err == nil {
				return s.onBehalfExchange(ctx, req, client)
			}
			if s.isReservedClientID(req.ClientID) {
				return nil, err
			}
		}
		if s.jwtSubjectIsIDTokenExchange(ctx, req) {
			return s.externalIDTokenExchange(ctx, req)
		}
		return s.ExternalPrincipalExchange(ctx, req)
	}

	// Step 1: Verify the subject_token (orchestrator's active access token).
	// Accept both ES256 and RS256 tokens — the library matches kid + alg from the JWKS.
	subjectParsed, err := s.parseToken(req.SubjectToken, true)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "subject_token validation failed", err)
	}

	subjectJTI, _ := subjectParsed.JwtID()
	if subjectJTI == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "subject_token missing jti claim")
	}

	// Check that the credential has not been revoked.
	subjectCred, active, err := s.credentialSvc.IntrospectToken(ctx, subjectJTI)
	if err != nil || subjectCred == nil || !active {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "subject_token is inactive or has been revoked")
	}
	// An internal service token is bound to one receiver and is never the
	// root of a delegation: delegating from one would carry a tenant a
	// service asserted, or a service's own authority, into a tenant's chain.
	if isInternalServiceToken(subjectParsed, subjectCred, s.serviceTokenCfg(), s.parseWIMSEURI) {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "subject_token is an internal service token and cannot be delegated")
	}

	// Step 2: Verify the actor_token (sub-agent's signed JWT assertion).
	// Reject alg=none / HS* before any further work — JWT-SVID §3.
	if err := s.validateAssertionAlg(req.ActorToken); err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "actor_token uses an unsupported algorithm", err)
	}
	actorPeeked, err := jwt.ParseInsecure([]byte(req.ActorToken))
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "actor_token is malformed", err)
	}

	actorWIMSEURI, _ := actorPeeked.Issuer()
	if actorWIMSEURI == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "actor_token missing iss claim")
	}

	// Derive the tenant from the actor's WIMSE URI.
	accountID, projectID, err := s.parseWIMSEURI(actorWIMSEURI)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "actor_token iss is not a valid WIMSE URI", err)
	}

	// Subject and actor must belong to the same tenant.
	if accountID != subjectCred.AccountID || projectID != subjectCred.ProjectID {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "subject_token and actor_token must belong to the same tenant")
	}

	// Look up the actor (sub-agent) identity.
	actorIdentity, err := s.identitySvc.repo.GetByWIMSEURI(ctx, actorWIMSEURI, accountID, projectID)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, fmt.Sprintf("unknown actor identity %s", actorWIMSEURI), err)
	}
	if !actorIdentity.Status.IsUsable() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "actor identity is suspended or deactivated")
	}
	if actorIdentity.IsExpired() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
	}
	if actorIdentity.PublicKeyPEM == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, fmt.Sprintf("no public key registered for actor identity %s — register a key before using token_exchange", actorIdentity.ID))
	}

	// Fully validate the actor_token against the sub-agent's registered public key.
	actorPubKey, keyAlg, err := parseAcceptedKey(s.jwksSvc.Profile(), actorIdentity.PublicKeyPEM)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "actor's registered public key is invalid", err)
	}

	validatedActorToken, err := jwt.Parse([]byte(req.ActorToken),
		jwt.WithKey(keyAlg, actorPubKey),
		jwt.WithValidate(true),
		jwt.WithAudience(s.issuer),
	)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "actor_token validation failed", err)
	}
	// RFC 7523 §3 mandatory claims apply to the actor_token too (RFC 8693
	// §1.2 inherits the JWT-bearer assertion contract). jwx's validator
	// honors them when present but does not require them — supplement here.
	//   §3 (2): sub REQUIRED
	//   §3 (4): exp REQUIRED
	if _, ok := validatedActorToken.Subject(); !ok {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "actor_token missing required sub claim")
	}
	if _, ok := validatedActorToken.Expiration(); !ok {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "actor_token missing required exp claim")
	}
	if iss, _ := validatedActorToken.Issuer(); iss != actorIdentity.WIMSEURI {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "actor_token iss does not match actor identity WIMSE URI")
	}

	// RFC 8693 §4.4: a subject token that carries may_act names who may act
	// for its subject, and this actor must be that party. ZeroID does not
	// emit may_act yet (when to set it is design question Q7), and it is a
	// reserved claim callers cannot inject, so this binds only tokens a future
	// issuance path stamps.
	if mayAct, err := jwt.Get[map[string]any](subjectParsed, "may_act"); err == nil {
		if !mayActPermits(mayAct, actorIdentity.WIMSEURI, s.issuer) {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "subject_token's may_act does not name this actor")
		}
	}

	// Step 3: Resolve the actor's identity policy — the authority ceiling
	// for delegation. Scopes, max_delegation_depth, required_trust_level,
	// and the token_exchange grant type allow-list are all enforced from
	// this policy by IssueCredential (see CredentialService).
	actorPolicy, err := s.identitySvc.ResolveCredentialPolicy(ctx, actorIdentity)
	if err != nil {
		return nil, oauthServerError("failed to resolve actor credential policy", err)
	}

	// Step 4: Compute the granted scopes as the intersection of
	// requested ∩ orchestrator.granted ∩ actor.policy.allowed_scopes ∩ the
	// actor identity's allowed_scopes ceiling (identityScopeCeilings; an
	// empty layer places no restriction). The orchestrator's granted
	// scopes remain authoritative for what can be delegated — a sub-agent can
	// never receive more than its principal currently holds, per RFC 8693
	// intent.
	requestedScopes := parseScopeString(req.Scope)
	trace := scopeTraceFrom(ctx)
	trace.ask(requestedScopes, false)
	trace.markDelegation()
	trace.setIdentity(actorIdentity)
	trace.setClientID(actorIdentity.ExternalID)
	// The parent's depth. jwx v4: jwt.Get[float64] replaces the v2 Token.Get
	// + assertion; JSON numbers decode as float64 regardless of integer intent.
	var parentDepth int
	if d, err := jwt.Get[float64](subjectParsed, "delegation_depth"); err == nil {
		parentDepth = int(d)
	}
	// The child inherits its chain's principal and never re-derives it, so a
	// person stays the principal at every hop however deep the chain goes.
	// Resolved before the scope computation: a chain acting for a person is
	// capped by the actor's user-grant ceiling, not its own authority (D10).
	parent := s.parentPrincipal(subjectParsed, subjectCred, parentDepth)
	actorPolicyScopes, actorRowScopes := identityScopeCeilings(actorPolicy, actorIdentity)
	userGrantCeiling := parent.Type == domain.PrincipalUser
	if userGrantCeiling {
		// D10: a token the actor holds for a person is capped by its policy's
		// user_grant_scopes instead of its policy's allowed_scopes. Empty means
		// no extra cap from the policy: the person's grant, which the parent's
		// scopes already carry, bounds the chain. The identity's own
		// allowed_scopes is its absolute ceiling and still binds.
		actorPolicyScopes = actorPolicy.UserGrantScopes
	}
	orchSet := make(map[string]bool, len(subjectCred.Scopes))
	for _, s := range subjectCred.Scopes {
		orchSet[s] = true
	}
	// The terms below, in the order they narrow, for the stricter scope
	// rules' refusal text: in delegation the subject token is one more
	// ceiling.
	trace.strictCeiling(ceilingSubjectToken, subjectCred.Scopes)
	trace.ceiling(policyCeilingName(ownerActor, userGrantCeiling), actorPolicyScopes)
	trace.identityCeiling(ceilingActorScopes, actorIdentity)
	// The orchestrator term is filtered explicitly rather than through
	// narrowScopes: an orchestrator holding no scopes can delegate nothing,
	// whereas narrowScopes reads an empty ceiling as "no restriction".
	var scopes []string
	for _, s := range requestedScopes {
		if orchSet[s] {
			scopes = append(scopes, s)
		}
	}
	scopes = narrowScopes(narrowScopes(scopes, actorPolicyScopes), actorRowScopes)
	if actorIdentity.ListsNoScope() {
		// An actor whose own ceiling lists no scope can be delegated none:
		// narrowScopes would read its empty list as no restriction.
		scopes = nil
	}
	if len(scopes) == 0 {
		denial := delegationScopeDenial(requestedScopes, orchSet, actorPolicyScopes, actorRowScopes, actorIdentity.ListsNoScope(), userGrantCeiling)
		// With token.scope_rules=enforce, rule C issues a delegation that
		// names no scope with none, where today's rules refuse it. Every
		// other empty result stays refused.
		if !trace.issuesRefusedDelegation(denial) {
			return nil, denial
		}
	}

	// Step 5: the child's delegation depth is the parent's plus one
	// (parentDepth, read above).

	// The delegating agent, persisted as delegated_by_wimse_uri for the
	// delegation graph. Under the legacy shape that is the parent's `sub`;
	// under rfc8693 the parent's `sub` is the principal, and the agent that
	// delegated is the parent's current actor.
	parentActors := priorActorsOf(subjectParsed)
	delegatedBy, _ := subjectParsed.Subject()
	if len(parentActors) > 0 {
		delegatedBy = parentActors[0].Sub
	}
	// Under rfc8693, an agent exchanging a token it already acts on (a person
	// token from ID-JAG or the ID-token exchange names it as act) is
	// re-scoping, not delegating: no new actor level and no added depth.
	sameActor := isCurrentActor(parentActors, actorIdentity)
	childDepth := parentDepth + 1
	if sameActor {
		childDepth = parentDepth
		delegatedBy = delegatorBefore(subjectParsed, parentActors)
	}

	// Resolve mission_id from the subject_token (issue #81). Prefer the
	// explicit mission_id claim; fall back to the subject_token's own jti
	// for credentials issued before the denormalisation landed (the subject
	// IS a mission root by definition). Either way, the new credential
	// inherits the same mission so the whole tree shares one identifier.
	missionID, _ := jwt.Get[string](subjectParsed, "mission_id")
	if missionID == "" {
		missionID = subjectJTI
	}

	// Step 6: Issue a delegated credential for the sub-agent. The full
	// policy constraint set (delegation depth ceiling, required trust
	// level, allowed grant types, max TTL) is enforced inside
	// IssueCredential against actor.IdentityPolicyID.
	//
	// CredentialExpiresAt clamps the child's exp to the subject_token's:
	// a delegated credential must never outlive its parent. Without this
	// bound, an exchange near the end of the parent's lifetime mints a
	// child that survives the parent's expiry — and once the parent row
	// expires, the cascade-revocation walk can no longer reach the child
	// (the traversal anchors on live ancestry).
	issue := IssueRequest{
		Identity:            actorIdentity,
		IdentityPolicyID:    actorPolicy.ID,
		Scopes:              scopes,
		GrantType:           domain.GrantTypeTokenExchange,
		DelegatedBy:         delegatedBy,
		ParentJTI:           subjectJTI,
		DelegationDepth:     childDepth,
		MissionID:           missionID,
		DPoPKeyThumbprint:   req.DPoPKeyThumbprint,
		CredentialExpiresAt: &subjectCred.ExpiresAt,
		// RFC 9068 §2.2 / RFC 8693 §4.3 client_id (D8): the client the token
		// is issued to, which on an exchange is the actor. For a ZeroID agent
		// that is its external_id. Emitted for every tenant — it is additive,
		// unlike the sub/act change the token profile gates.
		ClientID: actorIdentity.ExternalID,
	}
	// No OAuth client authenticated here: the actor proved its identity key,
	// and external_id is a name its tenant chose. A name the deployment
	// reserved for its own clients is written as client_id only when that
	// reserved client is linked to this very identity, so an identity merely
	// named after one cannot mint a token that reads as that client.
	if s.oauthClientSvc.IsReservedClientID(issue.ClientID) && !s.clientLinkedTo(ctx, issue.ClientID, actorIdentity.ID) {
		issue.ClientID = ""
	}
	issue.PrincipalType = parent.Type
	issue.PrincipalSub = parent.Sub
	issue.PrincipalIss = parent.Iss
	// A delegated chain is bounded by its parent, so a user-subject child is
	// capped by the actor's user-grant ceiling at the chokepoint too (D10).
	issue.UserGrantBounded = true

	// The principal's IdP pair (user_idp_iss, user_idp_sub) describes sub, which the
	// chain keeps, so it is carried like user_id_iss. Read
	// from the verified parent; never from the request. The person's groups
	// describe sub too and travel the same way.
	if parent.Type == domain.PrincipalUser {
		idpIss, _ := jwt.Get[string](subjectParsed, "user_idp_iss")
		idpSub, _ := jwt.Get[string](subjectParsed, "user_idp_sub")
		if idpIss != "" && idpSub != "" {
			issue.IdPIssuer, issue.IdPSubject = idpIss, idpSub
		}
		issue.Groups = parentGroups(subjectParsed)
	}

	// RFC 8693 §4.1 actor chain, used under the rfc8693 profile: this actor
	// outermost, then the parent's actors. A parent with no actors was a root
	// grant; its client acted for the principal, so it becomes the first
	// prior actor (T0's client A in the design's three-hop example). When the
	// actor already is the parent's current actor, it replaces itself.
	if sameActor && len(parentActors) > 0 {
		parentActors = parentActors[1:]
	}
	issue.Actors = append([]domain.Actor{{
		Sub:          actorIdentity.WIMSEURI,
		IdentityType: string(actorIdentity.IdentityType),
		TrustLevel:   string(actorIdentity.TrustLevel),
		ExternalID:   actorIdentity.ExternalID,
	}}, parentActors...)
	if len(parentActors) == 0 && !sameActor {
		if cid, _ := jwt.Get[string](subjectParsed, "client_id"); cid != "" {
			issue.Actors = append(issue.Actors, domain.Actor{Sub: cid})
		}
	}
	if len(issue.Actors) > domain.MaxActorChainDepth {
		issue.Actors = issue.Actors[:domain.MaxActorChainDepth]
	}
	// A child may only narrow its parent's RFC 8707 binding, never widen or
	// escape it. The ceiling is on the verified parent token, which is why
	// this reads subjectParsed rather than a stored row: a token minted before
	// any of this shipped still carries its binding as a claim.
	childResources, err := narrowExchangeResources(subjectParsed, req.Resource)
	if err != nil {
		return nil, err
	}

	bindResourceOnIssue(&issue, childResources)

	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		return nil, err
	}

	return accessToken, nil
}

// isCurrentActor reports whether actor is already the subject token's
// current actor: its act.sub under rfc8693. parentActors is
// empty for a legacy token, which keeps today's nesting (no new
// behaviour for legacy).
func isCurrentActor(parentActors []domain.Actor, actor *domain.Identity) bool {
	return len(parentActors) > 0 && parentActors[0].Sub == actor.WIMSEURI
}

// delegatorBefore names who delegated to the parent's current actor, for a
// re-scoping exchange that keeps that actor: the next prior actor, else the
// parent's sub (the principal).
func delegatorBefore(subject jwt.Token, parentActors []domain.Actor) string {
	if len(parentActors) > 1 {
		return parentActors[1].Sub
	}
	sub, _ := subject.Subject()
	return sub
}

// mayActPermits reports whether an RFC 8693 §4.4 may_act claim names actor.
// The claim's members identify the party the same way `act` does: `sub` must
// equal the actor's WIMSE URI. When it also names an issuer, that issuer must
// be ZeroID's own, since ZeroID is what vouches for the actor's identity. A
// claim that names no subject permits no one (fail closed).
func mayActPermits(mayAct map[string]any, actorSub, issuer string) bool {
	sub, _ := mayAct["sub"].(string)
	if sub == "" || sub != actorSub {
		return false
	}
	if iss, ok := mayAct["iss"]; ok {
		if s, _ := iss.(string); s != issuer {
			return false
		}
	}
	return true
}

// priorActorsOf returns a subject token's RFC 8693 actor chain, current actor
// first, as prior actors carrying only their `sub`. Only a token issued under
// the rfc8693 profile has one: the legacy shape's single-level `act` holds a
// delegating orchestrator or an end user depending on the grant, not an actor
// chain, so it is not read as one. The profile is recognised by the presence
// of `principal_type`, which only rfc8693 tokens carry.
func priorActorsOf(token jwt.Token) []domain.Actor {
	if _, err := jwt.Get[string](token, "principal_type"); err != nil {
		return nil
	}
	act, err := jwt.Get[map[string]any](token, "act")
	if err != nil {
		return nil
	}
	var out []domain.Actor
	for act != nil && len(out) < domain.MaxActorChainDepth {
		sub, _ := act["sub"].(string)
		if sub == "" {
			break
		}
		out = append(out, domain.Actor{Sub: sub})
		next, _ := act["act"].(map[string]any)
		act = next
	}
	return out
}

// parentPrincipal returns the principal of a subject token's chain, which an
// exchange passes down unchanged.
//
// A parent minted since migration 048 carries its principal on its row. A
// parent minted before has none, and the design's legacy rule applies:
//
//   - At depth 0 the parent's `sub` is genuine — no exchange has rewritten it.
//     A WIMSE URI there is a workload; anything else is a person, whose issuer
//     is the upstream IdP's when the token says so.
//   - Above depth 0 the legacy profile put the actor in `sub`, so the original
//     principal is lost. The child gets principal_type = unknown, which never
//     satisfies a principal requirement (fail closed).
func (s *OAuthService) parentPrincipal(subjectParsed jwt.Token, subjectCred *domain.IssuedCredential, parentDepth int) resolvedPrincipal {
	if subjectCred.PrincipalType != "" {
		return resolvedPrincipal{Type: subjectCred.PrincipalType, Sub: subjectCred.PrincipalSub, Iss: subjectCred.PrincipalIss}
	}
	sub, _ := subjectParsed.Subject()
	if parentDepth > 0 {
		return resolvedPrincipal{Type: domain.PrincipalUnknown, Sub: sub, Iss: s.issuer}
	}
	if _, _, err := s.parseWIMSEURI(sub); err == nil {
		return resolvedPrincipal{Type: domain.PrincipalWorkload, Sub: sub, Iss: s.issuer}
	}
	iss, _ := jwt.Get[string](subjectParsed, "user_id_iss")
	if iss == "" {
		iss = s.issuer
	}
	return resolvedPrincipal{Type: domain.PrincipalUser, Sub: sub, Iss: iss}
}

// externalPrincipalExchange handles RFC 8693 token exchange for externally-authenticated
// principals (e.g. human users authenticated by Clerk, Google, Okta).
//
// A trusted internal service (e.g. an admin gateway) authenticates the external principal,
// resolves tenant context, and calls the token endpoint with:
//
//	grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//	subject_token=<a token this server issued for user_id>
//	subject_token_type=urn:ietf:params:oauth:token-type:jwt
//	account_id=<resolved_tenant>
//	project_id=<resolved_tenant>
//	user_id=<external_user_id>
//
// ZeroID trusts the caller (verified by TrustedServiceValidator), refuses a
// workload URI as user_id, verifies a presented subject_token
// (verifyExternalPrincipalSubject) unless the deployment opted out, and issues
// a ZeroID-signed token with the external principal's claims embedded. A
// deployer's own grant calling this in-process presents no subject_token.
// ExternalPrincipalExchange issues a token for an externally-authenticated principal.
// Exported so deployers can call it from custom grant handlers.
func (s *OAuthService) ExternalPrincipalExchange(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	trace := scopeTraceFrom(ctx)
	trace.setGrant(PersonGrantExternalPrincipal)
	// Step 1: Verify the caller. A session broker (a client on
	// service_tokens.session_broker_clients) authenticates as that client and
	// nothing else: its client authentication must pass, the trusted-service
	// validator is not consulted, and the token names the client in both
	// client_id and trusted_by. Every other caller must pass the validator,
	// and its token carries no client_id.
	var serviceName, brokerClientID string
	if s.isSessionBrokerRequest(req) {
		client, _, err := s.authenticateServiceClient(ctx, req, s.serviceTokenCfg(), "")
		if err != nil {
			return nil, err
		}
		// A refresh token outlives the workload token the broker presented
		// (minutes) by hours and rotates without client authentication, so a
		// keyless broker may start a session but never mint one.
		if client.TokenEndpointAuthMethod == ClientAuthMethodWorkloadToken && req.IssueRefreshToken {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				"a session broker that authenticates with a workload token cannot request a refresh token")
		}
		serviceName, brokerClientID = client.ClientID, client.ClientID
	} else {
		if s.trustedServiceValidator == nil {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "external principal exchange is not configured")
		}
		name, err := s.trustedServiceValidator(ctx)
		if err != nil {
			return nil, oauthBadRequestCause(oautherror.InvalidGrant, "caller is not a trusted service", err)
		}
		// The validator's name becomes trusted_by. A reserved client id or a
		// session broker's id there would let any caller the validator admits
		// mint a token that reads as one of the deployment's own services,
		// which a receiver may trust: those names are reached only through
		// the broker path, which authenticates the client itself.
		if cfg := s.serviceTokenCfg(); s.isReservedClientID(name) || (cfg != nil && cfg.brokers[name]) {
			log.Warn().Str("trusted_service", name).
				Msg("external principal exchange refused a trusted-service caller whose name is a reserved client id " +
					"or a session broker; that service must authenticate as its client (service_tokens.session_broker_clients)")
			return nil, oauthBadRequest(oautherror.InvalidGrant, "caller is not a trusted service")
		}
		serviceName = name
	}

	// Step 2: Validate required fields. The trusted service is responsible for
	// authenticating the external principal and resolving tenant context.
	if req.AccountID == "" || req.ProjectID == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "account_id and project_id are required for external principal exchange")
	}
	if req.UserID == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "user_id is required for external principal exchange")
	}
	// The service tenant holds the deployment's services and no person. A
	// broker's token there would carry its client_id in that account, which
	// is how a receiver recognises the service itself.
	if s.serviceTokenCfg().inServiceTenant(req.AccountID) {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "the service tenant cannot be named")
	}
	// The exchange mints a token whose sub is user_id and whose principal is
	// a person. A WIMSE/SPIFFE URI names a workload, so minting it as a person
	// would let a workload be presented downstream as someone's own session.
	if isWorkloadURI(req.UserID) {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "user_id must name a person, not a workload identity URI")
	}
	// A subject_token, when the caller presents one, must back the request:
	// an active token this server issued, in the named tenant, whose person
	// is user_id. A caller that presents none is trusted on the
	// TrustedServiceValidator alone, as before.
	if req.SubjectToken != "" && !s.allowUnverifiedExternalPrincipalSubject.Load() {
		if err := s.verifyExternalPrincipalSubject(ctx, req); err != nil {
			// The response does not say which check failed; the log does, and
			// names the opt-out, since a deployment whose trusted service
			// relays another issuer's token first meets this on upgrade.
			var oe *OAuthError
			if errors.As(err, &oe) && oe.Code == oautherror.InvalidGrant {
				log.Warn().Err(errors.Unwrap(err)).Str("trusted_service", serviceName).
					Msg("external principal exchange refused its subject_token; a trusted service that presents " +
						"another issuer's token there needs token.allow_unverified_external_principal_subject " +
						"until it moves to the ID-token exchange")
			}
			return nil, err
		}
	}

	// Step 3: Resolve the identity for the token.
	// When ApplicationID is set, look up the real identity from the DB so the JWT
	// carries the full identity claims (external_id, identity_type, sub_type, trust_level).
	// Fails if the identity doesn't exist or doesn't belong to the tenant (IDOR protection).
	// When ApplicationID is absent, fall back to a synthetic identity for the external principal.
	var identity *domain.Identity
	if req.ApplicationID != "" {
		resolved, err := s.identitySvc.GetIdentity(ctx, req.ApplicationID, req.AccountID, req.ProjectID)
		if err != nil {
			// Distinguish "row not found / wrong tenant" (client error,
			// 400 invalid_request) from transient infrastructure failures
			// (server error, 500 — retriable by the client). The bun
			// repository wraps sql.ErrNoRows for "no row matches id +
			// account_id + project_id" — that covers both genuine-missing
			// and IDOR-protected cross-tenant lookups. Anything else is
			// an infra problem (DB unreachable, query timeout, etc.) the
			// client can't act on; 500 with the cause preserved for logs
			// lets the client retry instead of getting a misleading 400.
			//
			// Previously this branch used plain fmt.Errorf, which
			// extractOAuthError didn't match as *OAuthError — every
			// failure ended up as a 500 server_error regardless of cause.
			if errors.Is(err, sql.ErrNoRows) {
				return nil, oauthBadRequestCause(
					oautherror.InvalidRequest,
					fmt.Sprintf("application_id %s not found or access denied", req.ApplicationID),
					err,
				)
			}
			return nil, oauthServerError(
				fmt.Sprintf("failed to look up application_id %s", req.ApplicationID),
				err,
			)
		}
		if !resolved.Status.IsUsable() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
		}
		if resolved.IsExpired() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
		}
		identity = resolved
	} else {
		identity = &domain.Identity{
			AccountID:    req.AccountID,
			ProjectID:    req.ProjectID,
			IdentityType: domain.IdentityTypeService,
			Status:       domain.IdentityStatusActive,
		}
	}

	// Resolve the identity policy when we have a real identity row.
	// Without this the chokepoint can't enforce policy expiry, allowed
	// scopes, max TTL, or any other policy axis — the synthetic carrier
	// branch above has no identity row so no policy to resolve.
	var identityPolicyID string
	if identity.ID != "" {
		policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
		if err != nil {
			return nil, oauthServerError("failed to resolve identity credential policy", err)
		}
		identityPolicyID = policy.ID
	}

	// Step 4: Build custom claims for the external principal.
	customClaims := map[string]any{
		"token_exchange": "external_principal",
		"trusted_by":     serviceName,
	}
	// Merge caller-provided additional claims (deployment-specific fields like gateway_id).
	// Blocklist prevents overriding standard JWT/ZeroID claims — including the
	// reserved authorization claims `role` and `privilege_scope`, which can only
	// be set via the dedicated request fields below, never through additional_claims.
	for k, v := range req.AdditionalClaims {
		if reservedClaims[k] {
			continue
		}
		customClaims[k] = v
	}

	// Authorization claims. We are PAST the
	// TrustedServiceValidator gate at the top of this function, so the caller
	// is an authorised trusted service — only here may `role` / `privilege_scope`
	// be minted. Set them from the dedicated request fields (not additional_claims,
	// which is reserved-blocked) so an untrusted caller has no path to inject an
	// authorization role. Empty values are omitted so legacy callers that don't
	// supply them produce identical tokens to before (backward-compatible).
	if req.Role != "" {
		customClaims["role"] = req.Role
	}
	if len(req.PrivilegeScope) > 0 {
		customClaims["privilege_scope"] = req.PrivilegeScope
	}

	// Step 5: Issue the token.
	scopes := parseScopeString(req.Scope)

	// Audience profile (e.g. "codeoid"): the audience NAME maps to a fixed,
	// server-defined scope set + `aud` claim (audienceScopeProfiles). This is
	// the ONLY place these scopes come from — arbitrary caller-supplied scopes
	// are never honoured for a profiled audience, so a profiled token cannot be
	// widened past the hard-coded set. slices.Clone hands the token a private
	// copy so the shared profile can never be mutated through an issued token.
	//
	// Empty audience is backward-compatible: issuance is unchanged (`scopes`
	// from req.Scope, `aud` defaults to the issuer) — legacy callers that pass
	// no audience get exactly the token they got before. A non-empty audience
	// that names no known profile is rejected with `invalid_target` (RFC 8693
	// §2.1/§2.2.2) rather than silently downgraded: a caller that asked for a
	// scoped audience must not be handed an unscoped/misscoped token believing
	// it got the profile it requested (scope-confusion / privilege-escalation).
	var audience []string
	if req.Audience != "" {
		profile, ok := s.audienceScopeProfiles[req.Audience]
		if !ok {
			return nil, oauthBadRequest(oautherror.InvalidTarget, "unrecognized audience profile")
		}
		scopes = slices.Clone(profile)
		audience = []string{req.Audience}
	}
	// A profiled audience's scopes are the server's, not the caller's: they
	// are what was asked, every one is listed, and rule A keeps them.
	trace.setIdentity(identity)
	trace.ask(scopes, len(audience) == 0)
	if len(audience) > 0 {
		trace.listAll()
	}

	issue := IssueRequest{
		// Bounded only by the trusted caller's request unless a server-defined
		// audience profile chose the scopes (ceiling rule, P1).
		RequestBoundedRoot: len(audience) == 0,
		Identity:           identity,
		IdentityPolicyID:   identityPolicyID,
		GrantType:          domain.GrantTypeTokenExchange,
		Scopes:             scopes,
		Audience:           audience,
		SubjectOverride:    req.UserID,
		UserEmail:          req.UserEmail,
		UserName:           req.UserName,
		ApplicationID:      req.ApplicationID,
		TTL:                externalPrincipalAccessTokenTTL, // 15 minutes — short-lived for external principals
		CustomClaims:       customClaims,
		DPoPKeyThumbprint:  req.DPoPKeyThumbprint,
		TrustedRole:        req.Role,
		PersonGrantType:    PersonGrantExternalPrincipal,
		// RFC 9068 §2.2: set only when a session broker authenticated as
		// this client; empty on the validator path.
		ClientID: brokerClientID,
	}
	// A token bound to one resource server lives no longer than an internal
	// service token: it is what a broker presents to that server on the
	// person's behalf.
	if len(req.Resource) > 0 && issue.TTL > serviceTokenMaxTTL {
		issue.TTL = serviceTokenMaxTTL
	}
	// The external-principal exchange binds too. It cannot collide with the
	// audience profile above — `audience` and `resource` are mutually exclusive
	// at the Token() gate, so exactly one of them is ever non-empty here. That
	// exclusivity also means the refresh token in step 6 is unreachable for a
	// bound request (it is gated on a profiled audience), which is why this path
	// needs no separate refresh suppression.
	bindResourceOnIssue(&issue, req.Resource)

	// Fix the refresh family's id before minting, when step 6 will issue a
	// refresh token, so this access token is revoked along with the family.
	var refreshFamilyID string
	if req.IssueRefreshToken && len(audience) > 0 && s.refreshTokenSvc != nil {
		refreshFamilyID = NewRefreshFamilyID()
		issue.RefreshFamilyID = refreshFamilyID
	}

	accessToken, cred, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		if mapped := personGrantOAuthError(err, oautherror.InvalidScope); mapped != err {
			return nil, mapped
		}
		if issuanceRefusal(err) {
			return nil, err
		}
		return nil, oauthServerError("failed to issue external principal token", err)
	}

	accessToken.AccountID = req.AccountID
	accessToken.ProjectID = req.ProjectID
	accessToken.UserID = req.UserID

	// Step 6 (optional): mint a rotating refresh token so the external principal
	// can keep its session alive on its own — self-rotating at /oauth2/token —
	// rather than the broker re-minting on a timer. Gated to a PROFILED audience
	// (audience != "" was validated above): the refresh grant re-stamps the same
	// `aud`/scope profile on every rotation, which only exists for a profiled
	// audience. The audience NAME is persisted as the refresh token's client_id
	// binding (RFC 6749 §10.4) — the principal presents it as `client_id` on
	// refresh; there is no confidential OAuth client, so possession of the
	// rotating token plus family reuse-detection is the security boundary.
	if req.IssueRefreshToken && len(audience) > 0 && s.refreshTokenSvc != nil {
		refreshTTL := s.externalPrincipalRefreshTokenTTL
		if refreshTTL <= 0 {
			refreshTTL = defaultExternalPrincipalRefreshTokenTTL
		}
		rtResult, rtErr := s.refreshTokenSvc.IssueRefreshToken(ctx, &RefreshTokenParams{
			ClientID:          req.Audience, // audience name is the client_id binding
			AccountID:         req.AccountID,
			ProjectID:         req.ProjectID,
			UserID:            req.UserID,
			Scopes:            strings.Join(scopes, " "),
			Audience:          req.Audience,
			TTL:               refreshTTL,
			DPoPKeyThumbprint: req.DPoPKeyThumbprint,
			// The family records whose issuer vouched for the user, so it
			// is revoked by the RFC 9493 (issuer, subject) pair.
			PrincipalIss: cred.PrincipalIss,
			// The family re-stamps the user's display attributes on every
			// rotation, as the access token above carries them.
			UserEmail: req.UserEmail,
			UserName:  req.UserName,
			// The id already stamped on the access token above.
			FamilyID: refreshFamilyID,
		})
		if rtErr != nil {
			// Fail CLOSED: the caller explicitly asked for a refresh token (its
			// session continuity depends on it). Surfacing the error is better
			// than silently returning an access-token-only response the caller
			// would treat as a working self-refreshing session.
			return nil, oauthServerError("failed to issue refresh token for external principal", rtErr)
		}
		accessToken.RefreshToken = rtResult.RawToken
	}

	return accessToken, nil
}

// delegationDepthOf reads delegation_depth whatever numeric type holds it: a
// parsed token carries float64, a token built in memory may carry an int.
func delegationDepthOf(tok jwt.Token) int {
	v, err := jwt.Get[any](tok, "delegation_depth")
	if err != nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	}
	return 0
}

// clientLinkedTo reports whether the registered client clientID is linked to
// identityID. Any lookup failure reads as "not linked": the caller then
// withholds a claim rather than writes one it could not confirm.
func (s *OAuthService) clientLinkedTo(ctx context.Context, clientID, identityID string) bool {
	c, err := s.oauthClientSvc.GetClientByClientID(ctx, clientID)
	return err == nil && c.IdentityID != nil && *c.IdentityID == identityID
}

// isWorkloadURI reports whether v is a SPIFFE/WIMSE workload URI, ignoring
// case and surrounding space, so "SPIFFE://..." is caught too.
func isWorkloadURI(v string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "spiffe://")
}

// verifyExternalPrincipalSubject checks that the external-principal exchange's
// subject_token backs the request: it is a token this server issued, its
// signature and expiry hold, it has not been revoked, its tenant is the
// request's account_id and project_id, and the person it names is user_id.
// Every failure is invalid_grant, and none says which check failed.
func (s *OAuthService) verifyExternalPrincipalSubject(ctx context.Context, req TokenRequest) error {
	refuse := func(cause error) error {
		return oauthBadRequestCause(oautherror.InvalidGrant, "subject_token does not back this exchange", cause)
	}
	parsed, err := s.parseToken(req.SubjectToken, true)
	if err != nil {
		return refuse(err)
	}
	jti, _ := parsed.JwtID()
	if jti == "" {
		return refuse(errors.New("subject_token has no jti"))
	}
	cred, active, err := s.credentialSvc.IntrospectToken(ctx, jti)
	if err != nil {
		// A store failure is not a bad token: let the caller retry.
		return oauthServerError("failed to check subject_token", err)
	}
	if cred == nil || !active {
		return refuse(errors.New("subject_token is inactive or revoked"))
	}
	if isInternalServiceToken(parsed, cred, s.serviceTokenCfg(), s.parseWIMSEURI) {
		return refuse(errors.New("subject_token is an internal service token"))
	}
	// The credential row, not the token, is the tenant of record.
	if cred.AccountID != req.AccountID || cred.ProjectID != req.ProjectID {
		return refuse(errors.New("subject_token is for another tenant"))
	}
	if person := subjectPerson(parsed); person == "" || person != req.UserID {
		return refuse(errors.New("subject_token names a different person, or none"))
	}
	return nil
}

// subjectPerson returns the person a verified token acts for, or "" when it
// acts for none. Under the rfc8693 profile that is sub when principal_type is
// user. Under the legacy profile it is the user_id claim, else, on a
// delegated token, an act.sub that is not a workload URI, else sub when it is
// not a workload URI. A workload URI never qualifies.
//
// This is the ladder resource servers use to find the person behind a chain,
// so a caller can name in user_id exactly the person a token it verified acts
// for, and no one else.
func subjectPerson(tok jwt.Token) string {
	person := func(v string) string {
		if v == "" || isWorkloadURI(v) {
			return ""
		}
		return v
	}
	sub, _ := tok.Subject()
	if pt, err := jwt.Get[string](tok, "principal_type"); err == nil && pt != "" {
		if pt == string(domain.PrincipalUser) {
			return person(sub)
		}
		return ""
	}
	if uid, _ := jwt.Get[string](tok, "user_id"); person(uid) != "" {
		return uid
	}
	if delegationDepthOf(tok) >= 1 {
		if act, err := jwt.Get[map[string]any](tok, "act"); err == nil {
			if actSub, _ := act["sub"].(string); person(actSub) != "" {
				return actSub
			}
		}
	}
	return person(sub)
}

// APIKeyResolution is the public result of OAuthService.ResolveAPIKey —
// a narrow, stable type that does not leak zeroid internals (Identity,
// APIKey row, policy records). Consumers project this onto whatever
// shape their layer needs (e.g. mapping to zeroid.Principal for the
// /oauth2/authorize PrincipalResolver hook).
//
// The Scopes field is the api key's intrinsic scope set BEFORE policy
// intersection — credential-policy and identity-policy narrowing happen
// at issuance time and may produce a smaller effective set on the
// minted token. Callers that just need "what tenant + user does this
// key belong to" should ignore Scopes; callers that need to mirror
// zeroid's pre-token-mint authority surface should treat this as the
// starting point.
type APIKeyResolution struct {
	AccountID string
	ProjectID string
	// UserID is the human who created the API key (sk.CreatedBy) — i.e.
	// the developer whose CLI is being used right now. Empty for keys
	// minted programmatically without a creator.
	UserID string
	// Scopes is the api key's intrinsic scope set. Always non-nil
	// (possibly len 0). Empty means "no per-key restriction";
	// downstream policy may still narrow. Non-nil contract is to
	// keep consumer code (range/len) safe without nil-checking and
	// to JSON-marshal as `[]` rather than `null`.
	Scopes []string
	// KeyID is the API key's row UUID. Useful for audit/log
	// attribution — never returned to end users.
	KeyID string
}

// apiKeyContext is the rich internal result of resolveAPIKeyContext —
// everything apiKeyGrant needs to continue past resolution into policy
// + scope intersection + token mint. Not exported because Identity is
// an internal-shaped type and consumers should use the public
// APIKeyResolution projection instead.
type apiKeyContext struct {
	// Resolution is the narrow public projection — what ResolveAPIKey
	// returns to deployers.
	Resolution *APIKeyResolution
	// APIKey is the resolved row, in case the caller needs metadata
	// (expires_at, credential_policy_id) beyond the projection.
	APIKey *domain.APIKey
	// Identity is the linked identity record OR a synthetic minimal
	// identity built from the api key's tenant scalars when the key
	// has no linked identity. Never nil after a successful resolution.
	Identity *domain.Identity
}

// ResolveAPIKey looks up a zid_sk_* API key and returns the resolved
// tenant context + user binding. This is the public surface used by
// deployer-supplied PrincipalResolvers for the /oauth2/authorize
// endpoint, and any other consumer that needs to authenticate an api
// key out-of-band from the token endpoint.
//
// Returns:
//   - (*APIKeyResolution, nil) on a valid, active, non-expired key.
//   - (nil, *OAuthError) with code invalid_grant and HTTP 400 when the
//     key is unknown, deactivated, or linked to a suspended/expired or
//     unknown identity, and server_error when that identity cannot be
//     read. Error is shaped for direct return from the
//     /oauth2/authorize handler.
//
// Identity-state checks (IsUsable / IsExpired) match what apiKeyGrant
// already enforces at token-mint time — a key whose identity is
// suspended must not even authenticate at /authorize, let alone mint
// a token. Same gate, same error shape.
func (s *OAuthService) ResolveAPIKey(ctx context.Context, apiKey string) (*APIKeyResolution, error) {
	rc, err := s.resolveAPIKeyContext(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	return rc.Resolution, nil
}

// resolveAPIKeyContext is the shared resolution core used by both
// apiKeyGrant (which needs the rich Identity for policy intersection)
// and ResolveAPIKey (which projects to the narrow public type). Kept
// unexported because *domain.Identity is not part of zeroid's public
// surface.
//
// The function never returns a nil Identity on success — it builds a
// synthetic identity from the key's tenant scalars when the key names no
// identity, matching the established api_key behaviour. This lets
// downstream callers always assume Identity is populated. A key that names
// an identity which cannot be read is refused rather than given that
// synthetic identity, which no credential policy governs.
func (s *OAuthService) resolveAPIKeyContext(ctx context.Context, apiKey string) (*apiKeyContext, error) {
	if apiKey == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "api_key is required")
	}

	// Hash the API key with SHA-256 to look up in the database.
	hash := sha256.Sum256([]byte(apiKey))
	keyHash := hex.EncodeToString(hash[:])

	sk, err := s.apiKeyRepo.GetByKeyHash(ctx, keyHash)
	if err != nil {
		// GetByKeyHash already filters on state=active and rejects keys past
		// their expires_at — both surface as a not-found from the caller's
		// perspective. No service-layer expiry check needed.
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "invalid api key", err)
	}

	// Build a synthetic identity for the API key holder.
	// API keys may or may not be linked to an identity.
	var identity *domain.Identity
	if sk.IdentityID != "" {
		// Key is linked to an identity — look up the full record.
		// A key is governed by its identity's credential policy, and a key
		// with no policy of its own by that alone, so a key whose identity
		// cannot be read gets nothing: a stand-in identity would carry no
		// policy at all.
		identity, err = s.identitySvc.repo.GetByID(ctx, sk.IdentityID, sk.AccountID, sk.ProjectID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, oauthBadRequestCause(oautherror.InvalidGrant, "api key is linked to an unknown identity", err)
		} else if err != nil {
			return nil, oauthServerError("failed to load the API key's identity", err)
		} else if !identity.Status.IsUsable() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
		} else if identity.IsExpired() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
		}
	}

	if identity == nil {
		// A key with no linked identity (written before every key had one) —
		// build a minimal one from the API key metadata.
		// ID is left empty so identity_id is stored as NULL in issued_credentials.
		identity = &domain.Identity{
			AccountID: sk.AccountID,
			ProjectID: sk.ProjectID,
			Status:    domain.IdentityStatusActive,
		}
	}

	return &apiKeyContext{
		Resolution: &APIKeyResolution{
			AccountID: sk.AccountID,
			ProjectID: sk.ProjectID,
			UserID:    sk.CreatedBy,
			// Always non-nil (possibly len 0) so consumers can range /
			// len safely without nil-checking. JSON-marshals to `[]`
			// instead of `null` — better API hygiene for downstream
			// serializers. Defensive copy so caller mutation can't
			// leak back into the api_key row's slice.
			Scopes: append(make([]string, 0, len(sk.Scopes)), sk.Scopes...),
			KeyID:  sk.ID,
		},
		APIKey:   sk,
		Identity: identity,
	}, nil
}

// apiKeyGrant validates a zid_sk_* API key and issues a JWT.
// Tenant is derived from the API key record — no caller-supplied headers needed.
func (s *OAuthService) apiKeyGrant(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if req.APIKey == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "api_key is required for api_key grant")
	}

	if alg := s.credentialSvc.accessTokenKey(ctx).Alg; alg != jwa.RS256() && !jwtalg.IsMLDSA(alg.String()) {
		return nil, oauthServerError("api_key grant requires RSA keys to be configured", nil)
	}

	rc, err := s.resolveAPIKeyContext(ctx, req.APIKey)
	if err != nil {
		return nil, err
	}
	sk := rc.APIKey
	identity := rc.Identity

	// Resolve the identity policy (authority ceiling) whenever the key is
	// linked to a real identity. api_key tokens then pass through both
	// layers of policy enforcement: the identity policy and the key's
	// own (optionally narrower) policy.
	var identityPolicy *domain.CredentialPolicy
	var identityPolicyID string
	if identity != nil && identity.ID != "" {
		ip, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
		if err != nil {
			return nil, oauthServerError("failed to resolve identity credential policy", err)
		}
		identityPolicy = ip
		identityPolicyID = ip.ID
	}

	// Scope resolution chain (narrowest wins, composed by grantScopes):
	//   requested
	//     ∩ key.scopes               (per-key legacy restriction, if set)
	//     ∩ key.policy.allowed_scopes (per-credential restriction)
	//     ∩ identity.policy.allowed_scopes (authority ceiling)
	//     ∩ identity.allowed_scopes  (the identity's absolute ceiling)
	var keyPolicyScopes []string
	if sk.CredentialPolicyID != "" && s.credentialSvc.policySvc != nil {
		// Hard fail rather than silently skip the intersection: a
		// transient DB error during scope resolution must not widen
		// authority. IssueCredential's own policy lookup is a separate
		// layer — we don't want to degrade layer one on the expectation
		// that layer two will catch the miss, especially since a DB
		// blip would likely fail there too with a less specific error.
		// Same-shape failure matches jwtBearer/tokenExchange above.
		kp, err := s.credentialSvc.policySvc.GetPolicy(ctx, sk.CredentialPolicyID, sk.AccountID, sk.ProjectID)
		if err != nil {
			return nil, oauthServerError("failed to resolve API key credential policy", err)
		}
		keyPolicyScopes = kp.AllowedScopes
	}
	// The key's stored scopes are a deployer-controlled listing, and the
	// default an omitted request keeps under rule A when the key has any.
	trace := scopeTraceFrom(ctx)
	trace.setIdentity(identity)
	trace.ask(parseScopeString(req.Scope), len(sk.Scopes) == 0)
	trace.addListing(sk.Scopes)
	trace.addListing(keyPolicyScopes)
	trace.listableIn(ceilingAPIKeyScopes)
	if sk.CredentialPolicyID != "" {
		trace.listableIn(policyCeilingName(ownerAPIKey, false))
	}
	identityPolicyScopes, rowScopes := identityScopeCeilings(identityPolicy, identity)
	trace.ceiling(ceilingAPIKeyScopes, sk.Scopes)
	trace.ceiling(policyCeilingName(ownerAPIKey, false), keyPolicyScopes)
	trace.ceiling(policyCeilingName(identityPolicyOwner(identity), false), identityPolicyScopes)
	trace.identityCeiling(ceilingIdentityScopes, identity)
	scopes, err := grantIdentityScopes(req.Scope, identity, sk.Scopes, keyPolicyScopes, identityPolicyScopes, rowScopes)
	if err != nil {
		return nil, err
	}

	issue := IssueRequest{
		Identity:           identity,
		IdentityPolicyID:   identityPolicyID,
		CredentialPolicyID: sk.CredentialPolicyID,
		Scopes:             scopes,
		GrantType:          domain.GrantTypeAPIKey,
		// sub = WIMSE URI (the identity), not the creator.
		// The creator is the acting user (the developer using the SDK right now).
		ActingUserID:        sk.CreatedBy,
		OwnerUserIDOverride: apiKeyOwnerOverride(identity, sk),
		// Clamp the JWT exp by the API key's own expires_at — a 7-day key
		// must never mint a 30-day token even if the identity policy allows.
		CredentialExpiresAt:   sk.ExpiresAt,
		DPoPKeyThumbprint:     req.DPoPKeyThumbprint,
		ScopeCeilingUnbounded: len(sk.Scopes) == 0 && len(keyPolicyScopes) == 0 && len(identityPolicyScopes) == 0 && !identity.ScopeCeilingRestricts(),

		APIKeyID: sk.ID,
	}
	if err := s.authorizeReservedScopes(ctx, &issue, sk, identity); err != nil {
		return nil, err
	}
	bindResourceOnIssue(&issue, req.Resource)

	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		return nil, err
	}

	// Populate convenience fields on response so callers don't need to decode the JWT.
	accessToken.AccountID = sk.AccountID
	accessToken.ProjectID = sk.ProjectID
	accessToken.UserID = sk.CreatedBy
	if identity != nil {
		accessToken.ExternalID = identity.ExternalID
	}

	// Update last_used metadata asynchronously (best-effort).
	go func() {
		_ = s.apiKeyRepo.UpdateLastUsed(context.Background(), sk.ID, "")
	}()

	return accessToken, nil
}

// apiKeyOwnerOverride returns the human to carry owner_user_id for a credential
// minted from sk, or "" to keep the identity's registered owner. A key with no
// identity_id shares one placeholder identity per (account, project, product)
// whose owner is frozen at first creation, so it names the wrong human for every
// later key. Registered identities keep their registrant.
//
// Known gap: an explicitly registered identity_type=service identity is not
// distinguishable from the auto-provisioned placeholder (both leave created_by
// empty), so its registrant is displaced too. Needs a marker column to fix.
func apiKeyOwnerOverride(identity *domain.Identity, sk *domain.APIKey) string {
	if identity == nil || sk == nil || identity.IdentityType != domain.IdentityTypeService {
		return ""
	}

	// usableHuman is the repo's filter for this value class: it trims, caps
	// length, and rejects the reserved system: prefix case-insensitively.
	return usableHuman(sk.CreatedBy)
}

// IssueAuthCodeRequest is the input shape for OAuthService.IssueAuthCode —
// the upstream half of the authorization_code grant. Callers (the /oauth2/
// authorize handler in this repo, plus deployer code that wants to issue
// codes programmatically) populate every field; zeroid enforces every
// invariant the authorizationCode decoder later validates.
//
// All fields are required except OrgID and Scopes (both optional).
type IssueAuthCodeRequest struct {
	// ClientID identifies the OAuth client requesting the code. Must
	// be registered, active, and have "authorization_code" in its
	// GrantTypes — IssueAuthCode rejects clients that don't.
	ClientID string

	// RedirectURI is the callback URI the issued code's holder will
	// receive at after token exchange. IssueAuthCode validates that it
	// matches one of the client's pre-registered RedirectURIs
	// (normalizeLoopback applied per RFC 8252). Mismatched URIs are
	// rejected with invalid_request so an attacker cannot redirect the
	// code to their own callback.
	RedirectURI string

	// CodeChallenge is the PKCE S256 challenge (RFC 7636 §4.2). Will
	// be encoded into the auth code as the "cc" claim and verified at
	// /oauth2/token against the caller-supplied code_verifier.
	CodeChallenge string

	// CodeChallengeMethod is the PKCE method. ONLY "S256" is accepted —
	// "plain" (RFC 7636 §4.2) confers no protection and OAuth 2.1
	// removes it entirely. Misconfigured CLI clients cannot downgrade
	// themselves silently; "plain" returns invalid_request.
	CodeChallengeMethod string

	// AccountID and ProjectID are the tenant scalars baked into the
	// auth code's "aid"/"pid" claims. AccountID is required; ProjectID
	// is optional but strongly recommended (zeroid won't reject an
	// empty pid, but downstream tenant-isolation gates may).
	AccountID string
	ProjectID string

	// UserID is the human (or workload) the issued token will be bound
	// to. Baked into the "uid" claim. May be empty for tenant-only
	// tokens.
	UserID string

	// OrgID is an optional org-level scope above AccountID. Baked into
	// the "oid" claim only when non-empty; omitted otherwise.
	OrgID string

	// UserEmail and UserName are optional display attributes of UserID,
	// baked into the "uem" / "unm" claims and stamped as `user_email` /
	// `user_name` on the access token the code is exchanged for (and on
	// every refresh of it). IssueAuthCode drops a value that fails
	// sanitizePrincipalAttribute rather than refusing the code. See
	// Principal.UserEmail.
	UserEmail string
	UserName  string

	// Scopes is the pre-narrowed scope set this code authorizes the
	// token exchange to mint. IssueAuthCode intersects this with the
	// OAuth client's registered Scopes — a code can never authorize a
	// scope the client itself isn't allowed. Empty means "no
	// resolver-side narrowing"; the client's full registered scope
	// surface is encoded — UNLESS RequestedScope shows the caller asked
	// explicitly, in which case empty means a real denial and the code
	// refuses instead.
	Scopes []string

	// RequestedScope is the raw, unparsed `scope` value the caller supplied
	// at /oauth2/authorize, before any resolver-side narrowing folded it
	// into Scopes above. It exists only to tell apart two states that look
	// identical once collapsed into Scopes==[]: "the caller never asked for
	// a scope" (default to the client's full registered surface, RFC 6749
	// §3.3) and "the caller asked explicitly, and narrowing upstream
	// already denied it" (refuse — resetting to the client's full surface
	// here would silently grant scopes the caller was just denied).
	//
	// Optional. A caller that leaves it empty (including every existing
	// caller of this exported function predating this field) gets the
	// pre-existing behavior: Scopes==[] is always read as "omitted."
	RequestedScope string

	// Resources is the RFC 8707 resource ceiling the resource owner
	// consented to, baked into the code's "rsc" claim.
	// Optional; empty means no ceiling was recorded, and the token exchange
	// may then bind to whatever it names.
	//
	// IssueAuthCode validates these itself via ValidateAuthorizeResource
	// rather than trusting the caller, for the same reason it re-runs
	// checkAuthorizeClientPolicy against a pre-resolved Client: a
	// programmatic caller that bypasses the /oauth2/authorize handler must
	// not be able to skip a gate. The handler validates too, so a bad value
	// is reported as an RFC 6749 §4.1.2.1 redirect on the common path
	// instead of surfacing here.
	Resources []string

	// Client is an already-resolved OAuth client, as returned by
	// ResolveAuthorizeClient. Optional. When non-nil, IssueAuthCode skips the
	// registry/CIMD LOOKUP and the client-state gate, because
	// ResolveAuthorizeClient already applied them.
	//
	// It does NOT skip checkAuthorizeClientPolicy — the grant-type allow-list and
	// the redirect_uri allow-list. Both are I/O-free and both are re-run against
	// this Client rather than assumed, so a caller passing a redirect_uri the
	// client never registered, or a client without the authorization_code grant,
	// is refused however the client was resolved.
	//
	// This exists so the /oauth2/authorize handler can validate the client
	// and redirect_uri BEFORE resolving the principal, which is what lets it
	// redirect later failures back to the client per RFC 6749 §4.1.2.1
	// instead of answering JSON (#279). Leaving it nil preserves the
	// original behaviour exactly, for programmatic callers that have no
	// reason to split the two steps.
	//
	// A caller that sets this MUST pass the same ClientID and RedirectURI it
	// resolved with; IssueAuthCode re-checks that they match and refuses
	// otherwise, so a mismatch cannot smuggle an unvalidated redirect_uri
	// past the allow-list.
	Client *domain.OAuthClient
}

// ResolveAuthorizeClient resolves an authorization request's client and checks
// its redirect_uri against that client's registered list. It is the first half
// of IssueAuthCode's validation, split out so a caller can run it EARLY.
//
// Why split it. RFC 6749 §4.1.2.1 wants most /oauth2/authorize failures
// redirected back to the client as error + state, and exempts exactly the two
// cases where redirecting would itself be the vulnerability: an invalid
// client_id, and a missing or unregistered redirect_uri. A handler therefore
// cannot redirect anything until it has established both — and inside
// IssueAuthCode that happens after principal resolution has already run and
// failed. Calling this first gives the caller a validated redirect_uri to send
// later errors to. See #279.
//
// The checks, in order, and each one's error:
//
//  1. Client lookup — registry first, CIMD fallback (resolveClientRegistryOrCIMD,
//     one shared policy). A registry row wins whether active or not, so
//     deactivation stays a kill switch and cannot fall through to CIMD.
//  2. Client state — issuance is restricted to ACTIVE clients that may obtain a
//     code (MayObtainAuthorizationCode): 401 invalid_client. A SECRET-based
//     confidential client cannot obtain a code here; a key-based one can, since
//     it authenticates with its key at the token endpoint.
//  3. Grant-type allow-list — 400 unauthorized_client.
//  4. Redirect-URI allow-list — 400 invalid_request. normalizeLoopback handles
//     the 127.0.0.1 ↔ localhost equivalence (RFC 8252 §7.3) so native-app CLI
//     clients are not tripped up by the form their loopback URI takes.
//
// Every failure returns an *OAuthError carrying the same status and code
// IssueAuthCode has always returned for it, so a caller that only reorders when
// these run does not change any response.
//
// The returned client is non-nil ON FAILURE when the redirect_uri was validated
// before the failure occurred — currently only the grant-type refusal. That is
// how a caller knows whether §4.1.2.1 permits reporting the error by redirect:
// nil client means no vetted redirect target exists and the answer must be a
// JSON body, non-nil means there is one. A caller that ignores the client on
// error is still correct, just less conformant.
//
// Callers that do not need the split should leave IssueAuthCodeRequest.Client
// nil and let IssueAuthCode call this itself.
func (s *OAuthService) ResolveAuthorizeClient(
	ctx context.Context, clientID, redirectURI string,
) (*domain.OAuthClient, error) {
	oauthClient, viaCIMD, err := s.resolveClientRegistryOrCIMD(ctx, clientID)
	switch {
	case err == nil:
		// State gate lives in checkAuthorizeClientPolicy now, so it applies on
		// every path into IssueAuthCode rather than only this one.
	case viaCIMD:
		return nil, cimdOAuthError(err)
	case errors.Is(err, ErrOAuthClientNotFound):
		return nil, oauthUnauthorized("unknown or inactive client_id", err)
	default:
		return nil, oauthServerError("failed to resolve client for authorization_code issuance", err)
	}

	redirectURIValidated, err := checkAuthorizeClientPolicy(oauthClient, redirectURI)
	if err != nil {
		if redirectURIValidated {
			// Hand the client back alongside the error: the caller now holds a
			// vetted redirect_uri, so it may report this by redirect.
			return oauthClient, err
		}

		return nil, err
	}

	return oauthClient, nil
}

// checkAuthorizeClientPolicy applies the two authorization-request gates that
// depend only on an already-resolved client plus the requested redirect_uri —
// no I/O, just a slice scan and a string comparison.
//
// It is a named function called on EVERY path into IssueAuthCode, including the
// one that supplies a pre-resolved client, rather than a pair of inline checks
// inside the resolution branch. That is deliberate. When these lived inline they
// were skipped whenever a caller passed IssueAuthCodeRequest.Client, and the
// skip was silent: the redirect_uri allow-list was missed first, and after that
// was fixed by re-checking it in the other branch, the grant-type gate was still
// missed, because "re-add the check to both branches" does not scale to the next
// gate anyone adds. One function both paths must call removes the class.
//
// Neither gate is safe to skip on the strength of "the caller already resolved
// it". redirect_uri is baked into the issued code as the "ruri" claim and
// honoured at exchange, so accepting one the client never registered defeats the
// allow-list end to end. The grant-type gate is the same check authorizationCode
// runs at exchange, applied here so a client without the grant cannot obtain a
// code in the first place.
func checkAuthorizeClientPolicy(
	client *domain.OAuthClient, redirectURI string,
) (redirectURIValidated bool, err error) {
	// Issuance is restricted to ACTIVE clients that may obtain a code (the
	// pre-CIMD GetPublicClient contract, widened only to key-based clients):
	// a SECRET-based confidential client cannot obtain a code here, and
	// deactivation stays a kill switch. CIMD-synthesized clients are always
	// active and public (see synthesizeCIMDClient), so this is not a carve-out
	// they need — it applies to every path.
	if !client.IsActive || !client.MayObtainAuthorizationCode() {
		return false, oauthUnauthorized("unknown or inactive client_id", nil)
	}

	// redirect_uri FIRST, before any redirectable failure. RFC 6749 §4.1.2.1
	// exempts an unregistered redirect_uri from being redirected to — obviously,
	// since redirecting there is the attack — so it has to be settled before we
	// can tell a caller whether a later error may be reported by redirect.
	// Otherwise an attacker who steals a code could redirect it to their own
	// callback.
	if !redirectURIAllowed(redirectURI, client.RedirectURIs) {
		return false, oauthBadRequest(oautherror.InvalidRequest,
			"redirect_uri is not in the client's registered list")
	}

	// From here the redirect target is established, so failures are reportable to
	// the client the way §4.1.2.1 wants. unauthorized_client is on the spec's
	// redirect list, and checking the grant type before redirect_uri would have
	// forced it to answer JSON — the exact dead end this PR set out to remove.
	if !slices.Contains(client.GrantTypes, string(domain.GrantTypeAuthorizationCode)) {
		return true, oauthBadRequest(oautherror.UnauthorizedClient,
			"client is not authorized for authorization_code grant")
	}

	return true, nil
}

// IssueAuthCode is the upstream half of the OAuth 2.0 + PKCE
// authorization_code grant — the symmetric counterpart to the
// authorizationCode method below (which consumes codes at /oauth2/token).
// It validates the OAuth context, intersects the requested scopes against
// the client's registered allow-list, and mints a stateless HS256 JWT in
// the AuthCodeClaims shape that decodeAuthCodeJWT reads. No row is
// inserted at issuance — the authCodeRepo is touched only at consumption
// time (ON CONFLICT (jti) DO NOTHING), so issuance is a pure signing
// operation with no DB write and no race.
//
// Validation gates (in order):
//
//  1. Required fields: client_id, redirect_uri, code_challenge,
//     code_challenge_method, account_id.
//  2. code_challenge_method must be "S256" (plain rejected, OAuth 2.1).
//  3. Client must exist + be active (GetPublicClient).
//  4. Client must have "authorization_code" in its registered grant
//     types.
//  5. Redirect URI must match one of the client's registered URIs
//     (loopback-normalized).
//  6. HMAC secret must be configured on the service (deployer wired
//     cfg.Token.HMACSecret).
//
// resolveClientRegistryOrCIMD is the ONE place that encodes the registry-first
// + CIMD-fallback client resolution policy shared by the authorization_code
// and refresh_token flows:
//
//   - A registry row ALWAYS wins, active or not, any client_type — CIMD must
//     never resurrect a deactivated client (deactivation is a kill switch) or
//     shadow a registered row (registering a client under a CIMD URL is the
//     documented pinning mechanism). Callers apply their own IsActive /
//     client_type gates to the returned row.
//   - CIMD resolution runs only when the registry genuinely has NO row, CIMD
//     is enabled, and the client_id is CIMD-shaped (https:// URL with a path).
//     The synthesized client is always active. It is a public PKCE client
//     when its document declares token_endpoint_auth_method "none", and a
//     confidential one that must authenticate with private_key_jwt against
//     the document's own keys when it declares that (zeroid#264). Callers that
//     authenticate the client directly go through authenticateRegisteredClient,
//     which accepts only the latter.
//   - An operational registry error is returned as-is — fail closed; a DB
//     outage must not be misread as "unregistered".
//
// viaCIMD reports that the CIMD path decided the outcome: with err == nil the
// client is synthesized (not a registry row); with err != nil the error is a
// CIMD sentinel the caller maps via cimdOAuthError. When viaCIMD is false a
// non-nil error is either ErrOAuthClientNotFound or operational.
func (s *OAuthService) resolveClientRegistryOrCIMD(ctx context.Context, clientID string) (client *domain.OAuthClient, viaCIMD bool, err error) {
	client, err = s.oauthClientSvc.GetClientByClientID(ctx, clientID)
	if err == nil || !errors.Is(err, ErrOAuthClientNotFound) {
		return client, false, err
	}
	if !s.cimdSvc.Enabled() || !IsCIMDClientID(clientID) {
		return nil, false, ErrOAuthClientNotFound
	}
	client, err = s.cimdSvc.ResolveClient(ctx, clientID)
	return client, true, err
}

// ResolveCIMDClientForDisplay resolves a CIMD client_id for a consent screen.
//
// READ-ONLY, and it decides nothing. Admission is still /oauth2/authorize, with
// the same resolution and the same cache; this exists so a consent surface can
// show a human WHO is asking before they approve, which
// draft-ietf-oauth-client-id-metadata-document §8.5 asks of an authorization
// server and which no surface can do while the only resolution happens after
// the human has already said yes.
//
// It opens no new capability. The resolution it performs, including the
// outbound fetch, is exactly what an unauthenticated /oauth2/authorize carrying
// the same client_id already performs: same SSRF-guarded fetcher, same
// allowed_domains gate, same positive and negative cache, same singleflight. A
// caller who can reach this can reach that.
//
// The returned client's Name, ClientURI and LogoURI are UNTRUSTED strings from
// a document at a URL the caller chose. See domain.OAuthClient.
func (s *OAuthService) ResolveCIMDClientForDisplay(
	ctx context.Context, clientID string,
) (*domain.OAuthClient, error) {
	if !s.cimdSvc.Enabled() {
		return nil, ErrCIMDDisabled
	}
	if !IsCIMDClientID(clientID) {
		return nil, ErrCIMDInvalidClientID
	}

	return s.cimdSvc.ResolveClient(ctx, clientID)
}

// Returns a signed JWT on success, or an *OAuthError shaped for direct
// surfacing from the /oauth2/authorize handler.
func (s *OAuthService) IssueAuthCode(ctx context.Context, req IssueAuthCodeRequest) (code string, err error) {
	// The authorization request is where an omitted scope, and a narrowing
	// of the scope the caller named, are visible: the code carries only the
	// result. With token.scope_rules=shadow, record what the stricter rules
	// would change about it; the code and the error are untouched.
	ctx, trace := s.credentialSvc.traceScopes(ctx, string(domain.GrantTypeAuthorizationCode))
	// Rule D's answer in enforce mode, after done judges today's (see Token).
	defer func() { err = trace.answer(err) }()
	defer func() { trace.done(ctx, err) }()
	trace.setClientID(req.ClientID)
	trace.setTenant(req.AccountID, req.ProjectID)

	// Required-field gate.
	if req.ClientID == "" {
		return "", oauthBadRequest(oautherror.InvalidRequest, "client_id is required")
	}
	if req.RedirectURI == "" {
		return "", oauthBadRequest(oautherror.InvalidRequest, "redirect_uri is required")
	}
	if req.CodeChallenge == "" {
		return "", oauthBadRequest(oautherror.InvalidRequest, "code_challenge is required")
	}
	if req.CodeChallengeMethod == "" {
		return "", oauthBadRequest(oautherror.InvalidRequest, "code_challenge_method is required")
	}
	if req.AccountID == "" {
		return "", oauthBadRequest(oautherror.InvalidRequest, "account_id is required")
	}

	// S256-only. plain is deprecated (RFC 7636 §4.2) and removed in
	// OAuth 2.1 — reject explicitly so misconfigured CLI clients
	// cannot downgrade themselves silently.
	if req.CodeChallengeMethod != "S256" {
		return "", oauthBadRequest(oautherror.InvalidRequest,
			"code_challenge_method must be S256 (plain is not supported)")
	}

	if s.hmacSecret == "" {
		return "", oauthServerError("authorization_code issuance requires HMAC secret to be configured", nil)
	}

	// Client + redirect_uri validation. Either the caller already did it via
	// ResolveAuthorizeClient and handed us the result, or we do it here — the
	// checks are identical because both paths run the same function.
	oauthClient := req.Client
	if oauthClient == nil {
		var err error
		if oauthClient, err = s.ResolveAuthorizeClient(ctx, req.ClientID, req.RedirectURI); err != nil {
			return "", err
		}
	} else if oauthClient.ClientID != req.ClientID {
		// A pre-resolved client must be the one these parameters were validated
		// against. Everything else it lets the caller skip is just the LOOKUP —
		// the expensive part, a DB read or a CIMD fetch.
		return "", oauthServerError("pre-resolved client does not match request client_id", nil)
	}

	// Re-established on BOTH paths, never assumed from the fact that a caller
	// handed us a resolved client. Idempotent and I/O-free, so running it again
	// after ResolveAuthorizeClient costs nothing worth saving — and it is the only
	// arrangement in which a caller supplying Client cannot skip a gate.
	if _, err := checkAuthorizeClientPolicy(oauthClient, req.RedirectURI); err != nil {
		return "", err
	}
	trace.setClient(oauthClient)
	if oauthClient.IdentityID != nil {
		// The identity a token redeemed from this code is minted for.
		trace.setIdentityID(*oauthClient.IdentityID)
	}
	trace.ask(parseScopeString(req.RequestedScope), true)

	// Scope intersection: the issued code can never authorize a scope the
	// client itself isn't allowed. Which meaning req.Scopes==[] carries is
	// decided by RequestedScope, not re-derived from req.Scopes itself —
	// req.Scopes alone cannot tell "no resolver-side narrowing happened"
	// (pass through the client's full surface, RFC 6749 §3.3) apart from "the
	// caller asked explicitly and narrowing upstream already denied it"
	// (refuse). Collapsing both into "empty means unrestricted" is exactly
	// the escalation class the self-mint grants (apiKeyGrant et al.) were
	// fixed for elsewhere in this file: a denial silently reinterpreted as an
	// omitted request and reset to a wider ceiling.
	narrow := intersectScopes
	if len(parseScopeString(req.RequestedScope)) > 0 {
		narrow = narrowScopes
		// What narrowed a named request, for the stricter scope rules'
		// refusal text: the principal's scopes, folded into Scopes upstream,
		// then the client's.
		trace.strictCeiling(ceilingPrincipalScopes, req.Scopes)
		trace.ceiling(clientCeilingName(oauthClient), oauthClient.Scopes)
	}
	scopes := narrow(req.Scopes, oauthClient.Scopes)
	if err := requireGrantableScope(req.RequestedScope, scopes); err != nil {
		return "", err
	}

	// Validate the consented resource ceiling here as well as in the handler.
	// Re-validating rather than trusting req.Resources is the
	// same posture checkAuthorizeClientPolicy takes above: a programmatic
	// caller supplying a pre-resolved Client cannot skip a gate, and a
	// ceiling is a security claim — a value that reaches the "rsc" claim
	// unvalidated is one a resource server will later enforce on.
	resources, err := ValidateAuthorizeResource(req.Resources)
	if err != nil {
		return "", err
	}

	// The person's ceiling is applied again at the token endpoint; checked
	// here too so a refusal reaches the client at authorize time (RFC 6749
	// §4.1.2.1 invalid_scope) instead of burning the code. Enforce mode only:
	// shadow refuses nothing and counts once, at the mint.
	if s.credentialSvc.personGrantEnforced() {
		probe := IssueRequest{
			Identity:        &domain.Identity{AccountID: req.AccountID, ProjectID: req.ProjectID},
			GrantType:       domain.GrantTypeAuthorizationCode,
			SubjectOverride: req.UserID,
			ClientID:        req.ClientID,
			Audience:        resources,
			Scopes:          scopes,
		}
		if err := s.credentialSvc.decidePersonGrant(ctx, &probe); err != nil {
			return "", personGrantOAuthError(err, oautherror.InvalidScope)
		}
	}
	// With token.scope_rules=enforce the stricter rules decide the code's
	// scopes here, as shadow mode judges them: no default for a request that
	// named none (rule A), or invalid_scope for one that would be narrowed
	// (rule C). A no-op in any other mode.
	if scopes, err = trace.enforceScopes(scopes); err != nil {
		return "", err
	}
	trace.codeIssued(scopes)

	// Build the claim shape that decodeAuthCodeJWT reads. Use time.Now
	// as the issuance instant — mintAuthCodeJWT derives jti + exp from
	// it. Centralising the timestamp here (rather than inside the pure
	// mint helper) keeps the mint helper deterministic and testable
	// with an injectable time.
	now := time.Now()
	claims := &AuthCodeClaims{
		ExpiresAt:     now.Add(AuthCodeTTL),
		ClientID:      req.ClientID,
		CodeChallenge: req.CodeChallenge,
		RedirectURI:   req.RedirectURI,
		Scopes:        scopes,
		UserID:        req.UserID,
		OrgID:         req.OrgID,
		UserEmail:     sanitizePrincipalAttribute(req.UserEmail, MaxPrincipalUserEmailLength),
		UserName:      sanitizePrincipalAttribute(req.UserName, MaxPrincipalUserNameLength),
		AccountID:     req.AccountID,
		ProjectID:     req.ProjectID,
		Resources:     resources,
	}

	signed, err := mintAuthCodeJWT(claims, s.hmacSecret, s.authCodeIssuer, now)
	if err != nil {
		// Reach here only when mintAuthCodeJWT's defensive checks
		// trip — should not happen given the gates above. Surface as
		// 500 (server-side misconfiguration) rather than 400.
		return "", oauthServerError("failed to mint authorization code", err)
	}

	return signed, nil
}

// redirectURIAllowed reports whether candidate matches one of the client's
// registered redirect URIs. Used by IssueAuthCode at /oauth2/authorize time.
//
// Non-loopback URIs must match exactly (after normalizeLoopback's 127.0.0.1 ↔
// localhost equivalence). LOOPBACK URIs are matched with the PORT IGNORED:
// RFC 8252 §7.3 requires the authorization server to "allow any port to be
// specified at the time of the request for loopback IP redirect URIs", because
// a native / CLI app binds an ephemeral, OS-assigned port for its callback
// listener and cannot reserve a fixed one in advance. So for a loopback
// candidate we accept it when some registered loopback URI shares the same
// scheme, host (treating 127.0.0.1, localhost and ::1 as equivalent), path and
// query — only the port floats; userinfo and fragments are rejected.
//
// This is safe: the loopback interface is reachable only from the same host, so
// no remote attacker can stand up a listener to intercept the redirect, and
// PKCE binds the code to the verifier regardless. Without it, the embedded
// the ramparts Guardian (which listens on an ephemeral loopback port)
// is rejected here even though its redirect is a legitimate loopback callback.
func redirectURIAllowed(candidate string, registered []string) bool {
	normCand := normalizeLoopback(candidate)

	cu, cerr := url.Parse(candidate)
	candLoopback := cerr == nil && isLoopbackHost(cu.Hostname())

	for _, r := range registered {
		if normalizeLoopback(r) == normCand {
			return true
		}

		if !candLoopback {
			continue
		}

		ru, rerr := url.Parse(r)
		if rerr != nil || !isLoopbackHost(ru.Hostname()) {
			continue
		}

		// Loopback: match everything but the port. Reject userinfo /
		// fragments — registered redirect URIs carry neither, and the old
		// Studio-side regex anchored them out too.
		if cu.User == nil && cu.Fragment == "" &&
			cu.Scheme == ru.Scheme && cu.Path == ru.Path && cu.RawQuery == ru.RawQuery {
			return true
		}
	}

	return false
}

// isLoopbackHost reports whether host is one of the canonical loopback forms a
// native/CLI redirect URI uses, for RFC 8252 §7.3 port-agnostic matching. We
// treat 127.0.0.1, localhost and ::1 as equivalent (the seed config registers
// the 127.0.0.1 and localhost variants). Anything else — including a
// look-alike like "127.0.0.1.evil.com" — is not loopback and falls through to
// exact matching.
func isLoopbackHost(host string) bool {
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

// authorizationCode handles the PKCE authorization code grant (RFC 6749 section 4.1).
// Auth codes are HS256 JWTs containing all tenant context.
// Token behaviour is derived from the client's registered grant_types:
//   - Clients with "refresh_token" grant: short-lived (1h) access token + rotating refresh token.
//   - Clients without: long-lived (90-day) access token, no refresh token.
//
// Each auth code is single-use per RFC 6749 §4.1.2. On first exchange, the code
// is atomically marked as consumed. Replays are rejected with invalid_grant and
// all tokens issued from the original exchange are revoked.
func (s *OAuthService) authorizationCode(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if req.Code == "" || req.CodeVerifier == "" || req.ClientID == "" || req.RedirectURI == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "code, code_verifier, client_id, and redirect_uri are required")
	}

	if s.hmacSecret == "" {
		return nil, oauthServerError("authorization_code grant requires HMAC secret to be configured", nil)
	}

	// Decode the auth code first — tenant context (account_id, project_id) lives
	// inside the signed JWT, not in caller-supplied headers.
	authCode, err := decodeAuthCodeJWT(req.Code, s.hmacSecret, s.authCodeIssuer)
	if err != nil {
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "invalid authorization code", err)
	}

	if authCode.ClientID != req.ClientID {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "client_id mismatch")
	}

	// Look up the client — this is the authoritative check. Registry first
	// with CIMD fallback (one shared policy, see resolveClientRegistryOrCIMD).
	// A registry row may be public OR confidential (an authorization_code
	// client may be either), so the only gate here is IsActive; a CIMD client
	// re-resolves from its metadata document (cached from the
	// /oauth2/authorize call moments earlier) and is always active + public.
	// Registry-first mirrors IssueAuthCode so both halves of the flow resolve
	// the same client for a given client_id.
	oauthClient, viaCIMD, err := s.resolveClientRegistryOrCIMD(ctx, req.ClientID)
	switch {
	case err == nil:
		if !viaCIMD && !oauthClient.IsActive {
			return nil, oauthUnauthorized("unknown or inactive client_id", nil)
		}
	case viaCIMD:
		return nil, cimdOAuthError(err)
	case errors.Is(err, ErrOAuthClientNotFound):
		return nil, oauthUnauthorized("unknown or inactive client_id", err)
	default:
		// Operational error — fail closed rather than treat as "no row" (which
		// would let CIMD resolution resurrect a client under a DB outage).
		return nil, oauthServerError("failed to resolve client for authorization_code grant", err)
	}

	// RFC 6749 §2.3/§10.4: a confidential client MUST authenticate with its
	// client_secret even on the PKCE authorization_code path — PKCE proves
	// possession of the code, the secret proves the client's identity (defense
	// in depth). Public PKCE clients carry no secret and pass through unchanged.
	if err := s.verifyConfidentialClientAuth(ctx, oauthClient, req.ClientID, req.ClientSecret, req.ClientAssertion, req.ClientAssertionType); err != nil {
		return nil, err
	}

	// Verify the client is authorised to use the authorization_code grant.
	grantAllowed := slices.Contains(oauthClient.GrantTypes, string(domain.GrantTypeAuthorizationCode))
	if !grantAllowed {
		return nil, oauthBadRequest(oautherror.UnauthorizedClient, "client is not authorized for authorization_code grant")
	}

	if normalizeLoopback(authCode.RedirectURI) != normalizeLoopback(req.RedirectURI) {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "redirect_uri mismatch")
	}

	if !verifyCodeChallenge(req.CodeVerifier, authCode.CodeChallenge) {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "PKCE verification failed")
	}

	// The code's scopes are what this redemption asks for. Whether the
	// authorization request named any was judged when the code was issued.
	trace := scopeTraceFrom(ctx)
	trace.setClient(oauthClient)
	trace.setTenant(authCode.AccountID, authCode.ProjectID)
	trace.ask(authCode.Scopes, false)

	// Resolve the RFC 8707 binding against the ceiling the code recorded
	// BEFORE the code is consumed.
	//
	// Three shapes, all correct after this:
	//   - ceiling present, request omits `resource` → binds to the ceiling.
	//     This is the row that used to return a silently UNBOUND token: a
	//     client following RFC 8707 §2 alone sends `resource` at the
	//     authorization request only, and nothing carried it to the mint.
	//   - ceiling present, request names a subset → binds to the selection.
	//   - no ceiling → binds to whatever the request names.
	//
	// Anything outside the ceiling is invalid_target. The client selects; it
	// can never add.
	//
	// Ordered above Consume for the reason the comment below gives about PKCE:
	// this is a REQUEST-PARAMETER check, so failing it must not burn the code.
	// Otherwise a client that named the wrong resource would have its code
	// consumed, and its corrected retry would get invalid_grant ("already
	// used") plus revokeAuthCodeTokens — forcing the whole browser leg again
	// over a fixable typo. Both inputs are available here with no extra I/O:
	// the ceiling came out of the signed code above, and req.Resource was
	// validated in Token() before dispatch. The refresh path guards the
	// equivalent case on a non-consuming peek for the same reason.
	boundResources, err := narrowToCeiling(authCode.Resources, req.Resource)
	if err != nil {
		return nil, err
	}

	// The person's ceiling, also before Consume: a refusal leaves the code
	// redeemable within its lifetime once the role is restored. invalid_grant,
	// as on refresh: the grant's authority changed after consent. The
	// decision is handed to the mint below.
	probe := IssueRequest{
		Identity:        &domain.Identity{AccountID: authCode.AccountID, ProjectID: authCode.ProjectID},
		GrantType:       domain.GrantTypeAuthorizationCode,
		SubjectOverride: authCode.UserID,
		ClientID:        authCode.ClientID,
		Audience:        boundResources,
		Scopes:          authCode.Scopes,
	}
	if err := s.credentialSvc.decidePersonGrant(ctx, &probe); err != nil {
		return nil, personGrantOAuthError(err, oautherror.InvalidGrant)
	}

	// ── Single-use enforcement (RFC 6749 §4.1.2) ────────────────────────
	// Placed after all validation (client, redirect_uri, PKCE) so an
	// attacker who intercepts a code but doesn't know the verifier cannot
	// burn it by sending a request with a wrong verifier.
	//
	// Consume → IssueCredential → IssueRefreshToken → UpdateTokenInfo is
	// not transactional. A replay arriving between Consume and
	// UpdateTokenInfo is still rejected (the critical correctness
	// property), but revokeAuthCodeTokens may find CredentialJTI unset and
	// leave the in-flight exchange's tokens valid. RFC 6749 §4.1.2 says
	// "SHOULD revoke" — best-effort revocation is acceptable here.
	consumed, err := s.authCodeRepo.Consume(ctx, &domain.AuthCode{
		JTI:       authCode.JTI,
		ClientID:  authCode.ClientID,
		AccountID: authCode.AccountID,
		ProjectID: authCode.ProjectID,
		ExpiresAt: authCode.ExpiresAt,
	})
	if err != nil {
		return nil, oauthServerError("failed to check authorization code usage", err)
	}
	if !consumed {
		s.revokeAuthCodeTokens(ctx, authCode.JTI)
		return nil, oauthBadRequest(oautherror.InvalidGrant, "authorization code has already been used")
	}

	// Determine access token TTL: the client's own configuration, else the
	// short user-subject default (D14).
	hasRefreshGrant := slices.Contains(oauthClient.GrantTypes, string(domain.GrantTypeRefreshToken))

	ttl := oauthClient.AccessTokenTTL
	if ttl <= 0 {
		ttl = defaultUserAccessTokenTTL
	}

	// Resolve the carrier identity. The default is a synthetic stub (this
	// is a human session — sub will be authCode.UserID, no identity row to
	// gate on). When the OAuth client is explicitly bound to an agent
	// identity via oauthClient.IdentityID, look that identity up and gate
	// on its status + expires_at the same way jwt_bearer and api_key paths
	// do. The link is then forwarded into RefreshTokenParams.IdentityID so
	// the refresh path inherits the same gate without re-discovering it.
	identity := &domain.Identity{
		AccountID: authCode.AccountID,
		ProjectID: authCode.ProjectID,
		Status:    domain.IdentityStatusActive,
	}
	// identityPolicyID is non-empty only when the OAuth client is bound to
	// an agent identity — synthetic-carrier human sessions have no
	// identity row and therefore no policy to resolve.
	var identityPolicyID string
	if oauthClient.IdentityID != nil && *oauthClient.IdentityID != "" {
		linked, err := s.identitySvc.repo.GetByID(ctx, *oauthClient.IdentityID, authCode.AccountID, authCode.ProjectID)
		if err != nil {
			return nil, oauthBadRequestCause(oautherror.InvalidGrant, "oauth client linked to unknown identity", err)
		}
		if !linked.Status.IsUsable() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
		}
		if linked.IsExpired() {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
		}
		identity = linked
		policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, linked)
		if err != nil {
			return nil, oauthServerError("failed to resolve identity credential policy", err)
		}
		identityPolicyID = policy.ID
	}

	// A resource-bound exchange IS now issued a refresh token, carrying
	// its resource ceiling.
	//
	// It previously was not, and that was the fail-closed answer at the time:
	// the refresh path re-mints from state carried on the refresh-token row,
	// the RFC 8707 binding lived only in CustomClaims, and rotation did not
	// carry it — so a rotated token came back silently UNBOUND. Bind to server
	// X, refresh, use anywhere, with resource-binding enforcement gone quiet because
	// its discriminator claim had simply vanished.
	//
	// The binding is now carried (resourceCeiling below → the refresh row →
	// every successor row on rotation), so suppression is no longer buying the
	// safety it was there for — and it had a real cost: a desktop MCP client
	// that bound correctly was sent to a browser every hour, which made NOT
	// binding the path of least resistance. That is the likeliest way this
	// invariant fails in practice, and it is not an attack.
	//
	// The ceiling stored is the CODE's ceiling where there is one, and
	// otherwise whatever the token request bound to. The second case matters:
	// a client using the token-only resource binding has no code ceiling, and
	// storing nothing there would reintroduce exactly the silent unbinding
	// above on its first rotation.
	resourceCeiling := authCode.Resources
	if len(resourceCeiling) == 0 {
		resourceCeiling = boundResources
	}

	// A refresh family may only carry a SINGLE-VALUED ceiling.
	//
	// The authorize leg caps the consented ceiling at one
	// (maxAuthorizeResourceIndicators), but the fallback above can seed a
	// family from a token-only binding, and THAT came through the token
	// endpoint's cap of eight. Storing a multi-valued ceiling breaks the model
	// in two ways:
	//
	//   - It makes multi-audience access tokens durable. A refresh naming both
	//     values re-mints a token valid at both resources for the family's
	//     whole life — exactly RFC 8707 §3's lateral-movement shape, and the
	//     thing the cap of one exists to make unrepresentable.
	//   - It makes re-targeting expressible: the client can alternate which
	//     value it selects on each rotation. The blanket `resource`-on-refresh
	//     rejection was retired on the explicit grounds that a single-valued
	//     ceiling leaves nothing to re-target between. That reasoning has to
	//     actually hold.
	//
	// So a multi-resource token-only binding gets no refresh token, which is
	// precisely what it got before the resource ceiling — no regression, just no new
	// capability for the one shape that cannot carry it safely. The access
	// token is still bound to every resource requested; only the long-lived
	// half is withheld.
	// Deliberately a separate flag rather than clearing hasRefreshGrant, which
	// states a property of the CLIENT (registered for the grant) and should not
	// be overwritten to mean "we declined to issue one for this exchange".
	issueRefresh := hasRefreshGrant
	if len(resourceCeiling) > 1 {
		log.Info().
			Str("client_id", req.ClientID).
			Strs("resource", resourceCeiling).
			Msg("multi-resource binding: refresh token suppressed (a refresh family carries a single-valued ceiling only)")

		// Clearing resourceCeiling is a dead store today — the only read of it
		// is inside the `if issueRefresh` block below, which the next line
		// disables. Kept deliberately so the two cannot drift: if a later edit
		// ever reads the ceiling outside that block, it must not find a
		// multi-valued one here.
		resourceCeiling = nil
		issueRefresh = false
	}

	// The refresh family's id is fixed BEFORE the access token is minted so the
	// access token carries it (issued_credentials.refresh_family_id): revoking
	// the family — refresh-token reuse, or this code being replayed — then
	// revokes this access token as well, not just the refresh tokens.
	var refreshFamilyID string
	if issueRefresh && s.refreshTokenSvc != nil {
		refreshFamilyID = NewRefreshFamilyID()
	}

	issue := IssueRequest{
		Identity:         identity,
		IdentityPolicyID: identityPolicyID,
		// Bounded by the user's consent and the client's registered scopes, so a
		// linked identity's user-grant ceiling applies, not its own (D10).
		UserGrantBounded: true,
		GrantType:        domain.GrantTypeAuthorizationCode,
		SubjectOverride:  authCode.UserID,
		// Display attributes the resolver vouched for at authorize time,
		// carried in the signed code. Empty on codes minted without them.
		UserEmail:         authCode.UserEmail,
		UserName:          authCode.UserName,
		ApplicationID:     authCode.ClientID,
		ClientID:          authCode.ClientID,
		TTL:               ttl,
		Scopes:            authCode.Scopes,
		DPoPKeyThumbprint: req.DPoPKeyThumbprint,
		RefreshFamilyID:   refreshFamilyID,
		personGrant:       probe.personGrant,
	}

	bindResourceOnIssue(&issue, boundResources)

	accessToken, cred, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		return nil, personGrantOAuthError(err, oautherror.InvalidGrant)
	}

	accessToken.AccountID = authCode.AccountID
	accessToken.ProjectID = authCode.ProjectID
	accessToken.UserID = authCode.UserID

	// Issue refresh token when the client is registered for the refresh_token grant.
	if issueRefresh && s.refreshTokenSvc != nil {
		rtResult, rtErr := s.refreshTokenSvc.IssueRefreshToken(ctx, &RefreshTokenParams{
			ClientID:          req.ClientID,
			AccountID:         authCode.AccountID,
			ProjectID:         authCode.ProjectID,
			UserID:            authCode.UserID,
			IdentityID:        oauthClient.IdentityID,
			Scopes:            strings.Join(authCode.Scopes, " "),
			TTL:               oauthClient.RefreshTokenTTL,
			DPoPKeyThumbprint: req.DPoPKeyThumbprint,
			// Seed the family with the access token's mission so every later
			// rotation (and the access token each one mints) stays inside the
			// same delegation tree (issue #81).
			MissionID: cred.MissionID,
			// Seed the family with the resource ceiling so every rotation
			// re-stamps the same binding. Copied forward onto each
			// successor row, like MissionID.
			Resources: resourceCeiling,
			// Seed the family with the principal's issuer, so it is revoked
			// by the RFC 9493 (issuer, subject) pair and every rotation keeps
			// the same principal. Copied forward like MissionID.
			PrincipalIss: cred.PrincipalIss,
			// Seed the family with the user's display attributes, so a refresh
			// re-stamps user_email / user_name instead of dropping them. Copied
			// forward like MissionID.
			UserEmail: authCode.UserEmail,
			UserName:  authCode.UserName,
			// The id already stamped on the access token above.
			FamilyID: refreshFamilyID,
		})
		if rtErr != nil {
			log.Error().Err(rtErr).Msg("Failed to issue refresh token — returning access token only")
			// No family exists, so there is nothing for replay detection to
			// revoke by it; the access token is still revoked by its JTI.
			refreshFamilyID = ""
		} else {
			accessToken.RefreshToken = rtResult.RawToken
		}
	}

	// Store token info so replay detection can revoke these tokens later.
	if updateErr := s.authCodeRepo.UpdateTokenInfo(ctx, authCode.JTI, accessToken.JTI, refreshFamilyID); updateErr != nil {
		log.Error().Err(updateErr).Str("auth_code_jti", authCode.JTI).Msg("Failed to store auth code token info for replay revocation")
	}

	logAuthorizationCodeRedeemed(authCodeRedemption{
		requestID:               chimiddleware.GetReqID(ctx),
		clientID:                req.ClientID,
		cimd:                    viaCIMD,
		clientAuth:              clientAuthRequired(oauthClient),
		sentAuthorizationHeader: req.AuthorizationHeaderSent,
		sentClientSecret:        req.ClientSecret != "",
		sentClientAssertion:     clientAssertionPresented(req.ClientAssertion, req.ClientAssertionType),
		accountID:               authCode.AccountID,
		projectID:               authCode.ProjectID,
		userID:                  authCode.UserID,
		jti:                     accessToken.JTI,
	})

	return accessToken, nil
}

// revokeAuthCodeTokens revokes the access token and refresh token family that
// were issued when the auth code was first exchanged. Per RFC 6749 §4.1.2:
// "the authorization server [...] SHOULD revoke all tokens previously issued
// based on that authorization code."
func (s *OAuthService) revokeAuthCodeTokens(ctx context.Context, codeJTI string) {
	record, err := s.authCodeRepo.GetByJTI(ctx, codeJTI)
	if err != nil {
		log.Warn().Err(err).Str("auth_code_jti", codeJTI).Msg("Auth code replay: could not look up original exchange for revocation")
		return
	}

	if record.CredentialJTI != nil && *record.CredentialJTI != "" {
		// Whether the token is active does not matter here: it is revoked
		// either way. IntrospectToken returns the row even when the tree read
		// behind its answer fails, so a failure there must not leave the
		// original access token live (fail closed).
		cred, _, introspectErr := s.credentialSvc.IntrospectToken(ctx, *record.CredentialJTI)
		if introspectErr != nil {
			log.Error().Err(introspectErr).Str("credential_jti", *record.CredentialJTI).Msg("Auth code replay: could not check the access token's identity chain; revoking it anyway")
		}
		if cred != nil {
			if revokeErr := s.credentialSvc.RevokeCredential(ctx, cred.ID, cred.AccountID, cred.ProjectID, "auth_code_replay"); revokeErr != nil {
				log.Error().Err(revokeErr).Str("credential_jti", *record.CredentialJTI).Msg("Auth code replay: failed to revoke access token")
			} else {
				log.Warn().Str("credential_jti", *record.CredentialJTI).Msg("Auth code replay: revoked access token from original exchange")
			}
		}
	}

	if record.RefreshFamilyID != nil && *record.RefreshFamilyID != "" && s.refreshTokenSvc != nil {
		count, revokeErr := s.refreshTokenSvc.RevokeFamily(ctx, *record.RefreshFamilyID, "auth_code_replay")
		if revokeErr != nil {
			log.Error().Err(revokeErr).Str("family_id", *record.RefreshFamilyID).Msg("Auth code replay: failed to revoke refresh token family")
		} else if count > 0 {
			log.Warn().Str("family_id", *record.RefreshFamilyID).Int64("count", count).Msg("Auth code replay: revoked refresh token family from original exchange")
		}
		// And every access token minted under that family — the exchange's own
		// and each one a refresh produced since — not just the one recorded on
		// the code.
		s.revokeRefreshFamilyAccessTokens(ctx, *record.RefreshFamilyID, "auth_code_replay")
	}
}

// revokeRefreshFamilyAccessTokens revokes the active access tokens issued
// under a refresh-token family (with their delegated descendants). Best
// effort: the family's refresh tokens are already revoked by the caller, and a
// failure here is logged rather than changing the response.
func (s *OAuthService) revokeRefreshFamilyAccessTokens(ctx context.Context, familyID, reason string) {
	if familyID == "" || s.credentialSvc == nil {
		return
	}
	n, err := s.credentialSvc.RevokeByRefreshFamily(ctx, familyID, reason)
	if err != nil {
		log.Error().Err(err).Str("family_id", familyID).Str("reason", reason).Msg("Failed to revoke access tokens issued under refresh token family")
		return
	}
	if n > 0 {
		log.Warn().Str("family_id", familyID).Int("count", n).Str("reason", reason).Msg("Revoked access tokens issued under refresh token family")
	}
}

// refreshToken handles the refresh_token grant (RFC 6749 section 6).
// Implements single-use rotation with family-based reuse detection.
func (s *OAuthService) refreshToken(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if req.RefreshTokenStr == "" || req.ClientID == "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "refresh_token and client_id are required")
	}

	if s.refreshTokenSvc == nil {
		return nil, oauthServerError("refresh tokens not configured", nil)
	}

	// Audience-profile refresh tokens (issued by the external-principal exchange
	// for a profiled audience like "codeoid") have NO registered OAuth client —
	// the audience name is their client_id binding, and possession of the
	// rotating token plus family reuse-detection is the security boundary. Detect
	// them with a NON-CONSUMING peek that reads REGARDLESS OF STATE (including
	// revoked): a replayed / already-rotated audience token MUST still route down
	// the audience path so RotateRefreshToken's claim step fires the correct
	// reuse detection. An active-only peek would miss the revoked row, fall
	// through to the OAuth-client path, and 401 on the (non-existent) "codeoid"
	// client BEFORE reuse detection ran. Reading the Audience/ClientID binding
	// off a revoked row is safe: it is metadata for ROUTING only — the rotation
	// claim below remains the authorization gate. A genuinely unknown token
	// matches nothing here and falls through to the OAuth-client path.
	var audienceRefreshToken *domain.RefreshToken
	if peeked, peekErr := s.refreshTokenSvc.PeekRefreshTokenIncludingRevoked(ctx, req.RefreshTokenStr); peekErr == nil && peeked.Audience != "" {
		audienceRefreshToken = peeked
	}

	// `audience` and `resource` are mutually exclusive, and on this grant the
	// audience arrives from the STORED FAMILY rather than from the request — so
	// checkResourceAudienceExclusive, which compares two request parameters,
	// cannot see the conflict and lets it through.
	//
	// That was unreachable while the refresh grant rejected `resource` outright.
	// Removing the blanket rejection opened it, and the
	// consequence is not benign: bindResourceOnIssue sets issue.Audience, so a
	// resource-bound refresh of an audience-profile family would OVERWRITE the
	// profile `aud` that rotation exists to preserve — the harness daemon
	// validates `aud` on every message, so the client would break its own
	// session — while also producing the profiled-audience-plus-resource-binding
	// token that resource binding says can never exist.
	//
	// Checked here, against a non-consuming peek and before any rotation, so a
	// rejected request never burns the token. invalid_request (not
	// invalid_target) to match checkResourceAudienceExclusive: the request is
	// structurally incoherent, not naming an unacceptable resource.
	if audienceRefreshToken != nil && len(req.Resource) > 0 {
		return nil, oauthBadRequest(oautherror.InvalidRequest,
			"audience and resource are mutually exclusive: this refresh token was issued for an "+
				"audience profile, so it cannot be rotated into a resource-bound token")
	}

	// A refresh repeats its family's grant (RFC 6749 §6), so the family's
	// scopes are what it asks for. An audience-profile family's scopes are
	// the server's profile, every one listed; any other family's client
	// lists its scopes when the deployer's trusted path created it.
	trace := scopeTraceFrom(ctx)
	var accessTTL, refreshTokenTTL int
	// refreshingCIMDClient is set when the client resolved from its metadata
	// document; its account's admission policy is checked on the peek below.
	var refreshingCIMDClient, cimdAdmissionChecked, refreshPeeked bool
	if audienceRefreshToken != nil {
		// Client-less audience-profile token. The refreshed access token is
		// re-issued short-lived (same 15-minute TTL as the original external
		// principal exchange); the refresh token keeps its configured lifetime.
		// client_id binding (RFC 6749 §10.4) is the audience name; verified on
		// the peek here so a mismatch does not consume the token.
		if audienceRefreshToken.ClientID != req.ClientID {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "client_id mismatch")
		}
		trace.setClientID(req.ClientID)
		trace.listAll()
		accessTTL = externalPrincipalAccessTokenTTL
		refreshTokenTTL = s.externalPrincipalRefreshTokenTTL
		if refreshTokenTTL <= 0 {
			refreshTokenTTL = defaultExternalPrincipalRefreshTokenTTL
		}
	} else if oauthClient, viaCIMD, err := s.resolveClientRegistryOrCIMD(ctx, req.ClientID); err == nil && !viaCIMD {
		// Registry client: per-client TTL settings AND client authentication. A
		// confidential client MUST present its client_secret on the
		// refresh_token grant (RFC 6749 §6/§10.4); a public client proves
		// possession with the refresh-token string alone and carries no secret.
		//
		// The registry row is returned active or not, and
		// verifyConfidentialClientAuth is a no-op for public clients — so
		// without this guard a deactivated PUBLIC client could keep rotating
		// refresh tokens indefinitely. Same gate as the authorization_code path.
		if !oauthClient.IsActive {
			return nil, oauthUnauthorized("unknown or inactive client_id", nil)
		}
		accessTTL = oauthClient.AccessTokenTTL
		refreshTokenTTL = oauthClient.RefreshTokenTTL
		if err := s.verifyConfidentialClientAuth(ctx, oauthClient, req.ClientID, req.ClientSecret, req.ClientAssertion, req.ClientAssertionType); err != nil {
			return nil, err
		}
		trace.setClient(oauthClient)
	} else if err == nil {
		// CIMD client, re-resolved from its metadata document (served from
		// cache in steady state). CIMD clients are public PKCE clients —
		// possession of the refresh-token string plus the peeked row's
		// client_id binding below is the client authentication; there is no
		// secret to verify. TTLs stay 0 → server defaults (synthesized clients
		// carry none). The CURRENT document's grant_types govern: a client that
		// republishes without refresh_token (or unpublishes entirely — the
		// resolution-failure branch below) can no longer rotate; that document
		// edit is CIMD's revocation lever.
		if !slices.Contains(oauthClient.GrantTypes, string(domain.GrantTypeRefreshToken)) {
			return nil, oauthBadRequest(oautherror.UnauthorizedClient,
				"client metadata document no longer permits the refresh_token grant")
		}
		refreshingCIMDClient = true
		trace.setClient(oauthClient)
	} else if viaCIMD {
		// Resolution failure fails closed WITHOUT consuming the token (we're
		// before rotation).
		return nil, cimdOAuthError(err)
	} else {
		// The named client_id (required by the entry guard above) can't be
		// resolved. Fail closed: proceeding here would skip
		// verifyConfidentialClientAuth entirely, letting a confidential client
		// refresh with no secret after its registration is gone. A genuine
		// "unknown client" is invalid_client (401, matching the
		// authorization_code path); an operational lookup error is a server
		// fault, not the client's.
		if errors.Is(err, ErrOAuthClientNotFound) {
			return nil, oauthUnauthorized("client_id does not resolve to a registered client", nil)
		}
		return nil, oauthServerError("failed to resolve client for refresh grant", err)
	}

	if accessTTL <= 0 {
		accessTTL = defaultUserAccessTokenTTL
	}

	// Pre-rotation validation (HIGH — session-bricking fix). The gates that can
	// reject a request for an OTHERWISE-VALID token (client_id binding, identity
	// status/expiry, policy resolution) now run AGAINST A NON-CONSUMING PEEK of
	// the token, BEFORE RotateRefreshToken commits the claim. If a gate fails
	// the token stays active, so the client can retry once the transient
	// condition clears — a wrong client_id, a temporarily suspended identity, or
	// a DB blip during policy resolution no longer revokes the family
	// permanently (RFC 6749 §10.4). Previously these ran AFTER rotation: the
	// successor was discarded on error, the client retried with the now-revoked
	// old token, and reuse detection nuked the whole session.
	//
	// A failed peek means the token is NOT active (expired, revoked, or
	// unknown). We deliberately DO NOT reject here — instead we fall through to
	// RotateRefreshToken, whose claim path recognises an already-rotated token
	// and either refuses it as a concurrent retry (within the reuse grace
	// window, family still live) or revokes its family (RFC 9700 §4.14.2).
	// Short-circuiting on the peek
	// would silence reuse detection.
	var (
		identity         *domain.Identity
		identityPolicyID string
		personGrant      *personGrantDecision
	)
	if peeked, peekErr := s.refreshTokenSvc.PeekRefreshToken(ctx, req.RefreshTokenStr); peekErr == nil {
		// client_id binding check (RFC 6749 §10.4) — done on the peek so a
		// mismatch does not consume the token.
		if peeked.ClientID != req.ClientID {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "client_id mismatch")
		}
		refreshPeeked = true

		// The family's account must still admit this CIMD client. Checked on
		// the peek, so a refusal does not consume the token: an account that
		// admits the client again makes the same token usable again.
		// draft-ietf-oauth-client-id-metadata-document-03 §6.1 answers a
		// client rejected on trust grounds with invalid_client at the token
		// endpoint; it allows, but does not require, revoking its tokens.
		if refreshingCIMDClient {
			if err := s.checkCIMDRefreshAdmission(ctx, peeked.AccountID, req.ClientID); err != nil {
				return nil, err
			}
			cimdAdmissionChecked = true
		}

		// Resource selection is validated HERE, on the peek, for the same
		// session-bricking reason every other gate in this block is.
		// A request naming a resource outside the family's
		// ceiling is a bad request against an otherwise-valid token — if it
		// were checked after RotateRefreshToken committed, an invalid_target
		// would consume the client's refresh token and its retry would trip
		// reuse detection and revoke the whole family. The result is recomputed
		// against the authoritative claimed row below; this call is the gate,
		// not the source of the binding.
		if _, err := resolveRefreshResources(peeked.Resources, req.Resource); err != nil {
			return nil, err
		}

		// The audience/resource exclusivity backstop, hoisted here from just
		// before issuance. The primary check (near the top of this function)
		// keys off PeekRefreshTokenIncludingRevoked; if THAT peek fails
		// transiently the primary check is skipped, and the only remaining
		// guard used to sit after RotateRefreshToken — where failing closed
		// burns the client's refresh token and its retry trips reuse detection,
		// revoking the whole family. Both inputs are available here, on a
		// non-consuming peek, so there is no reason to check it any later.
		if peeked.Audience != "" && len(req.Resource) > 0 {
			return nil, oauthBadRequest(oautherror.InvalidRequest,
				"audience and resource are mutually exclusive: this refresh token was issued "+
					"for an audience profile, so it cannot be rotated into a resource-bound token")
		}

		// Identity gate. The link came from the OAuth client at
		// authorization_code time and was persisted on the refresh_token row.
		// When present, the linked identity's status + expires_at gate
		// refresh-grant issuance the same way they gate every other grant.
		// Resolved here (before rotation) so a suspended/expired identity
		// rejects the request without burning the token.
		if peeked.IdentityID != nil && *peeked.IdentityID != "" {
			linked, err := s.identitySvc.repo.GetByID(ctx, *peeked.IdentityID, peeked.AccountID, peeked.ProjectID)
			if err != nil {
				return nil, oauthBadRequestCause(oautherror.InvalidGrant, "refresh token references unknown identity", err)
			}
			if !linked.Status.IsUsable() {
				return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
			}
			if linked.IsExpired() {
				return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
			}
			identity = linked
			policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, linked)
			if err != nil {
				return nil, oauthServerError("failed to resolve identity credential policy", err)
			}
			identityPolicyID = policy.ID
		}

		trace.setTenant(peeked.AccountID, peeked.ProjectID)
		trace.setIdentity(identity)
		trace.ask(parseScopeString(peeked.Scopes), false)

		// The person's current ceiling, on the peek like every other gate, so
		// a demoted user's refresh is refused without burning the token and
		// works again once the role is restored. The decision is handed to
		// the mint below.
		probe := IssueRequest{
			Identity:        &domain.Identity{AccountID: peeked.AccountID, ProjectID: peeked.ProjectID},
			GrantType:       domain.GrantTypeRefreshToken,
			SubjectOverride: peeked.UserID,
			PrincipalIss:    peeked.PrincipalIss,
			ClientID:        peeked.ClientID,
			Audience:        refreshAudienceOf(peeked),
			Scopes:          parseScopeString(peeked.Scopes),
		}
		if err := s.credentialSvc.decidePersonGrant(ctx, &probe); err != nil {
			return nil, personGrantOAuthError(err, oautherror.InvalidGrant)
		}
		personGrant = probe.personGrant
	}

	// Pre-rotation gates passed (or the token was already inactive — in which
	// case rotation's claim path returns the right error / fires reuse
	// detection). NOW consume the token and mint the successor. If a post-claim
	// step fails, the deferred RestoreRotation below puts the presented token
	// back, so the client's retry rotates instead of tripping reuse detection.
	oldToken, newRT, err := s.refreshTokenSvc.RotateRefreshToken(ctx, req.RefreshTokenStr, refreshTokenTTL, req.DPoPKeyThumbprint)
	if err != nil {
		// A DPoP binding mismatch is a proof failure, not an invalid refresh
		// token. The token row is untouched (the rotation transaction rolled
		// back) so the legitimate caller's next request still works. RFC 9449
		// §5 carriage: the AS rejects the request without revoking the token.
		if errors.Is(err, ErrDPoPBindingMismatch) {
			return nil, oauthBadRequest(oautherror.InvalidDPoPProof, "refresh token is DPoP-bound; the presented proof does not match the original key")
		}
		// An already-rotated token was presented outside the reuse grace
		// window, or one whose family was already revoked (RFC 9700
		// §4.14.2). (A rotated-out token within the window comes back as
		// ErrRefreshTokenAlreadyRotated instead: refused below, nothing
		// revoked.) Rotation
		// has revoked the family's refresh tokens; revoke the access tokens
		// minted under it too. The response is the same invalid_grant as any
		// other unusable refresh token, so it does not reveal the detection.
		var reuse *RefreshTokenReuseError
		if errors.As(err, &reuse) {
			s.revokeRefreshFamilyAccessTokens(ctx, reuse.FamilyID, "refresh_token_reuse")
		}
		return nil, oauthBadRequestCause(oautherror.InvalidGrant, "invalid or expired refresh token", err)
	}

	// From here the presented token is consumed and its successor stored, but
	// the client has not been given the successor. If anything below fails,
	// put the presented token back: the client will retry with it, and without
	// the restore that retry would be indistinguishable from reuse and would
	// revoke the family over a server-side failure.
	issued := false
	defer func() {
		if issued {
			return
		}
		// Detached from the request context: a client that disconnected is
		// exactly the one that will come back and retry.
		restoreCtx := context.WithoutCancel(ctx)
		if _, restoreErr := s.refreshTokenSvc.RestoreRotation(restoreCtx, oldToken, newRT); restoreErr != nil {
			log.Error().Err(restoreErr).Str("family_id", oldToken.FamilyID).
				Msg("Failed to restore refresh token after a failed refresh; the client's retry will be treated as reuse")
		}
	}()

	// If the peek missed (a transient read error, or a row that activated
	// between peek and claim), the client_id binding was never checked, and
	// everything below issues for oldToken.ClientID. Check it now against the
	// claimed row; a mismatch returns before issuance, so the deferred
	// restore puts the presented token back.
	if !refreshPeeked && oldToken.ClientID != req.ClientID {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "client_id mismatch")
	}

	// The admission check is never skipped. If the peek missed, run it now
	// against the claimed row, whose client is req.ClientID (checked above);
	// a refusal here returns before issuance, so the deferred restore puts
	// the presented token back.
	if refreshingCIMDClient && !cimdAdmissionChecked {
		if err := s.checkCIMDRefreshAdmission(ctx, oldToken.AccountID, req.ClientID); err != nil {
			return nil, err
		}
	}

	// The peek-time identity resolution is the authoritative one. If the peek
	// missed (rare: a benign race where the row activated between peek and
	// claim) re-run the identity gate against the freshly claimed row so the
	// gate is never skipped — the post-claim failure window here is acceptable
	// because it only triggers on that race, and a gate failure here restores
	// the presented token (see the deferred RestoreRotation) rather than
	// leaving the client to trip reuse detection. A human session (no IdentityID) falls
	// through to a synthetic carrier with no policy to resolve.
	if identity == nil {
		identity = &domain.Identity{
			AccountID: oldToken.AccountID,
			ProjectID: oldToken.ProjectID,
			Status:    domain.IdentityStatusActive,
		}
		if oldToken.IdentityID != nil && *oldToken.IdentityID != "" {
			linked, err := s.identitySvc.repo.GetByID(ctx, *oldToken.IdentityID, oldToken.AccountID, oldToken.ProjectID)
			if err != nil {
				return nil, oauthBadRequestCause(oautherror.InvalidGrant, "refresh token references unknown identity", err)
			}
			if !linked.Status.IsUsable() {
				return nil, oauthBadRequest(oautherror.InvalidGrant, "identity is suspended or deactivated")
			}
			if linked.IsExpired() {
				return nil, oauthBadRequest(oautherror.InvalidGrant, "identity_expired")
			}
			identity = linked
			policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, linked)
			if err != nil {
				return nil, oauthServerError("failed to resolve identity credential policy", err)
			}
			identityPolicyID = policy.ID
		}
	}

	// Re-stamp the audience profile on rotation. An audience-profile refresh
	// token (external-principal exchange, e.g. codeoid) MUST re-issue with the
	// SAME `aud` claim so the harness daemon — which validates `aud` on every
	// message — accepts the refreshed token. The audience name is bound to the
	// family (copied across every rotation); empty for a normal refresh token,
	// leaving issuance unchanged. ApplicationID is cleared for audience tokens:
	// they carry a synthetic principal (no application row), mirroring the
	// original external-principal exchange rather than stamping the audience
	// name (the client_id binding) as a bogus application claim.
	var refreshAudience []string
	applicationID := oldToken.ClientID
	if oldToken.Audience != "" {
		refreshAudience = []string{oldToken.Audience}
		applicationID = ""
	}

	// Re-stamp the RFC 8707 binding on rotation. Computed against
	// the authoritative CLAIMED row rather than the earlier peek — the peek was
	// the gate, this is the value. Re-running it cannot newly fail in practice
	// (the ceiling is copied verbatim across rotation, so claimed and peeked
	// agree), but deriving the binding from the row we actually consumed is the
	// arrangement in which they cannot disagree.
	refreshResources, err := resolveRefreshResources(oldToken.Resources, req.Resource)
	if err != nil {
		return nil, err
	}

	// The claimed row is authoritative, as for the binding above; it carries
	// the scopes the peek did.
	trace.ask(parseScopeString(oldToken.Scopes), false)

	// Inherit scopes from the original refresh token. Without this the
	// refreshed access token would be issued with no scopes (or default
	// scopes), breaking the contract that refresh preserves the original
	// grant's authority.
	refreshIssue := IssueRequest{
		Identity:         identity,
		IdentityPolicyID: identityPolicyID,
		GrantType:        domain.GrantTypeRefreshToken,
		// A refresh continues its family's root. An authorization_code family
		// is bounded by consent (D10's split ceiling applies); a trusted-broker
		// audience-profile family is bounded only by the broker's request, so
		// it keeps allowed_scopes, as its root did.
		UserGrantBounded: oldToken.Audience == "",
		SubjectOverride:  oldToken.UserID,
		ApplicationID:    applicationID,
		// oldToken.ClientID, not req.ClientID — the same source `applicationID`
		// above already uses. A refresh is continuity of an existing grant, so
		// the client the token is attributed to must come from the stored grant
		// rather than from the request that is redeeming it.
		//
		// The two are equal in practice: a cross-client refresh is rejected
		// (verified — it answers invalid_grant). But the only client_id check I
		// could locate is inside the `audienceRefreshToken != nil` branch, so
		// for an ordinary refresh token the equality is upheld somewhere I
		// could not point at. Deriving an attribution claim from a request
		// field whose validation I cannot locate is the wrong trade: this way
		// `client_id` and `application_id` are provably the same value, and
		// neither depends on that check holding.
		ClientID:          oldToken.ClientID,
		Audience:          refreshAudience,
		TTL:               accessTTL,
		Scopes:            parseScopeString(oldToken.Scopes),
		DPoPKeyThumbprint: req.DPoPKeyThumbprint,
		// Inherit the mission from the refresh family rather than re-rooting
		// it (issue #81). A refresh is continuity of an existing grant, not a
		// new delegation tree. Empty when the family predates this column —
		// IssueCredential then falls back to defaulting mission_id to the new
		// credential's own JTI (the pre-fix behavior).
		MissionID: oldToken.MissionID,
		// Keep the principal's issuer across rotation, so a user a federated
		// IdP vouched for is not re-attributed to ZeroID's own issuer. Empty
		// on a family minted before migration 048: the chokepoint then derives
		// it as for any other user subject.
		PrincipalIss: oldToken.PrincipalIss,
		// Re-stamp the user's display attributes recorded on the family, so
		// a refreshed token names the same email and display name as the one
		// it replaces. Empty on a family minted before migration 058, or for a
		// grant that carried none: the refreshed token then has no claim,
		// exactly as before.
		UserEmail: oldToken.UserEmail,
		UserName:  oldToken.UserName,
		// Tie the access token to the family, so revoking the family (reuse
		// detection, authorization-code replay) revokes it as well.
		RefreshFamilyID: oldToken.FamilyID,
		// Reused by the chokepoint only while the scopes are the ones decided.
		personGrant: personGrant,
	}
	// Applied after the literal so the binding goes through the one function
	// that sets both `aud` and the reserved `resource` claim together. A
	// no-op for an unbound family, so ordinary refresh issuance is unchanged.
	//
	// The guard is defence in depth, not the primary control: the peek-time
	// check near the top of this function already refuses `resource` against an
	// audience-profile family. But bindResourceOnIssue OVERWRITES
	// issue.Audience, so if that check is ever bypassed — a transient peek
	// failure, or a future edit that reorders it — the failure mode is a
	// silently re-audienced token rather than an error. Fail closed instead:
	// the two are mutually exclusive by contract, so their
	// coexistence here is a server bug, not a client one.
	if len(refreshAudience) > 0 && len(refreshResources) > 0 {
		return nil, oauthServerError(
			"refresh family carries both an audience profile and a resource binding", nil)
	}
	bindResourceOnIssue(&refreshIssue, refreshResources)

	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, refreshIssue)
	if err != nil {
		return nil, personGrantOAuthError(err, oautherror.InvalidGrant)
	}
	issued = true

	// Close the race with a concurrent presentation of the same token. The
	// loser of the rotation claim revokes the family's refresh tokens and then
	// the family's access tokens — but this access token may have been
	// inserted after that sweep ran. Checking the successor now covers it:
	// if the family was revoked before this check, revoke the family's access
	// tokens again (this one included); if it was revoked after, this access
	// token was already committed and the loser's sweep sees it. Either way no
	// access token from a revoked family survives. The response is still the
	// successful one — this request won the rotation — but what it carries is
	// already revoked, as RFC 9700 §4.14.2 requires.
	if active, checkErr := s.refreshTokenSvc.IsRefreshTokenActive(ctx, newRT.RawToken); checkErr != nil {
		log.Error().Err(checkErr).Str("family_id", oldToken.FamilyID).
			Msg("Failed to re-check refresh token family after rotation")
	} else if !active {
		s.revokeRefreshFamilyAccessTokens(ctx, oldToken.FamilyID, "refresh_token_reuse")
	}

	accessToken.AccountID = oldToken.AccountID
	accessToken.ProjectID = oldToken.ProjectID
	accessToken.UserID = oldToken.UserID
	accessToken.RefreshToken = newRT.RawToken

	return accessToken, nil
}

// Introspect implements RFC 7662 token introspection.
// Returns {active:false} for any invalid/expired/revoked/unknown token — never an error.
func (s *OAuthService) Introspect(ctx context.Context, tokenStr string) (map[string]any, error) {
	inactive := map[string]any{"active": false}

	parsed, err := s.parseToken(tokenStr, true)
	if err != nil {
		return inactive, nil // malformed, expired, or invalid — return active:false, no error
	}

	jti, _ := parsed.JwtID()
	if jti == "" {
		return inactive, nil
	}

	cred, active, err := s.credentialSvc.IntrospectToken(ctx, jti)
	if err != nil || cred == nil {
		return inactive, nil
	}
	if !active {
		return inactive, nil
	}

	scopes := cred.Scopes

	// jwx v4: every accessor returns (value, present). Capture once and unix
	// only the timestamp pair; missing iat/exp falls through as zero, which
	// is acceptable because parseToken(validate=true) already enforced exp.
	sub, _ := parsed.Subject()
	iss, _ := parsed.Issuer()
	iat, _ := parsed.IssuedAt()
	exp, _ := parsed.Expiration()
	result := map[string]any{
		"active":     true,
		"sub":        sub,
		"iss":        iss,
		"jti":        jti,
		"iat":        iat.Unix(),
		"exp":        exp.Unix(),
		"scope":      strings.Join(scopes, " "),
		"account_id": cred.AccountID,
		"project_id": cred.ProjectID,
	}

	// Custom claims via the v4 generic accessor. jwt.Get[any] survives both
	// string and structured shapes (e.g. act and cnf are nested objects).
	// cnf is surfaced so resource servers see the RFC 9449 jkt binding and
	// can validate the caller's DPoP proof against the expected thumbprint.
	// authorization_details is surfaced per RFC 9396 §7 so resource servers
	// can read the typed RAR grant via introspection without parsing the JWT.
	//
	// client_id is an RFC 7662 §2.2 response member. mission_id, owner_user_id
	// and user_id were in the token but not here (D2), so a resource server
	// that introspects instead of verifying locally could not see the delegation
	// tree or the accountable human, and the TypeScript SDK's introspection type
	// declared owner_user_id and user_id fields that were always undefined.
	for _, claim := range []string{
		"agent_id", "trust_level", "identity_type", "external_id", "delegation_depth", "act", "cnf", "authorization_details",
		"client_id", "mission_id", "owner_user_id", "user_id", domain.ClaimExchangeOnly,
		// RFC 9068 §2.2.3.1 groups: what a resource server decides by group on.
		"groups",
	} {
		if v, err := jwt.Get[any](parsed, claim); err == nil {
			result[claim] = v
		}
	}
	// aud is an RFC 7662 §2.2 response member, so a resource server can check
	// a token was meant for it without parsing the JWT.
	if aud, ok := parsed.Audience(); ok && len(aud) > 0 {
		result["aud"] = aud
	}
	// The principal comes from the credential row, not the token: legacy
	// tokens do not carry principal_type, but every credential since migration
	// 048 records it, so introspection reports it for every tenant. The
	// principal's identifier is reported beside it because under the legacy
	// profile an exchanged token's sub is the actor, not the principal, and a
	// principal_type of user next to an agent's sub would misname the agent as
	// the person.
	if cred.PrincipalType != "" {
		result["principal_type"] = string(cred.PrincipalType)
		if cred.PrincipalSub != "" {
			result["principal_sub"] = cred.PrincipalSub
		}
		if cred.PrincipalIss != "" {
			result["principal_iss"] = cred.PrincipalIss
		}
	}

	return result, nil
}

// Revoke implements RFC 7009 token revocation for an anonymous caller: the
// token alone, no client identified. See RevokeToken.
func (s *OAuthService) Revoke(ctx context.Context, tokenStr string) error {
	return s.RevokeToken(ctx, tokenStr, "", "")
}

// RevokeToken implements RFC 7009 token revocation for both token types this
// server issues: access tokens (JWTs) and refresh tokens (opaque). RFC 7009 §2
// requires refresh-token revocation; access-token revocation is the SHOULD.
//
// clientID is the client the request identified, already verified by the
// caller (client authentication, or a public client's client_id), or "" for a
// caller that identified no client. When it is set, a refresh token is revoked
// only if it was issued to that client (RFC 7009 §2.1: the server "verifies
// whether the token was issued to the client making the revocation request").
// When it is empty, possession of the token is the authorization — the same
// rule this endpoint has always applied to access tokens. Access tokens are
// not checked against clientID here; a public client's revocation, which must
// confine access tokens too, goes through RevokeForClient instead.
//
// Revoking a refresh token revokes its whole family — the grant — together
// with the access tokens issued from that family, which RFC 7009 §2.1 says the
// server SHOULD do when it can revoke access tokens.
//
// tokenTypeHint ("access_token" / "refresh_token") only orders the lookups;
// both token types are always tried (RFC 7009 §2.1: if the token is not found
// using the hint, the server MUST extend its search). Unknown hint values are
// ignored (§2.2).
//
// Returns nil when the token was revoked AND when there was nothing to do —
// unknown, malformed, already revoked or expired, or issued to a different
// client — so the endpoint answers 200 for all of them alike (§2.2), without
// telling the caller which tokens exist or whose they are. Returns an error
// only when the server failed to look up or revoke a token, so the endpoint
// does not report a revocation it did not carry out.
func (s *OAuthService) RevokeToken(ctx context.Context, tokenStr, tokenTypeHint, clientID string) error {
	return s.revokeToken(ctx, tokenStr, tokenTypeHint, revocationScope{clientID: clientID})
}

// revocationScope says whose tokens a revocation may reach.
//
//   - clientID set: a refresh token is revoked only if it was issued to that
//     client (row.ClientID). Empty: any refresh token the caller presents.
//   - ownAccessTokensOnly: an access token is revoked only if its verified
//     `client_id` claim names clientID, too. Off, possession of an access
//     token authorizes its revocation. RevokeForClient turns this on for a
//     public client, whose client_id anyone can send, and for every CIMD
//     client, whose identity is self-published. With clientID empty, nothing
//     matches and no access token is revoked (fail closed).
//   - allowNoClient: with ownAccessTokensOnly, an access token that has no
//     `client_id` claim may be revoked too. Set for a registered public client.
//     An exchanged token that has the claim stays out of reach, although it
//     names an actor and not a client (tokenIssuedToClient).
//   - requireDPoP: a DPoP-bound token needs proofThumbprint to return its key
//     (checkProof). Set for a public and an anonymous caller, unless the legacy
//     setting is on. Kept apart from proofThumbprint so that a missing func
//     refuses instead of skipping the check.
type revocationScope struct {
	clientID            string
	ownAccessTokensOnly bool
	allowNoClient       bool
	requireDPoP         bool
	proofThumbprint     func(context.Context) (string, error)
}

// revokeToken is RevokeToken with an explicit revocationScope. See RevokeToken
// for the lookup order and the error contract; checkProof's refusal is an error
// here too.
func (s *OAuthService) revokeToken(ctx context.Context, tokenStr, tokenTypeHint string, scope revocationScope) error {
	if tokenStr == "" {
		return nil
	}
	for _, kind := range revocationLookupOrder(tokenTypeHint) {
		revoke := s.revokeAccessToken
		if kind == revocationKindRefresh {
			revoke = s.revokeRefreshToken
		}
		found, err := revoke(ctx, tokenStr, scope)
		if err != nil {
			return err
		}
		if found {
			return nil
		}
	}
	return nil
}

type revocationKind int

const (
	revocationKindAccess revocationKind = iota
	revocationKindRefresh
)

// revocationLookupOrder returns the token types to try, hinted type first.
// Every type is always included: RFC 7009 §2.1 requires the search to extend
// past the hint, and §2.2 says an unknown hint value is ignored.
func revocationLookupOrder(tokenTypeHint string) []revocationKind {
	if tokenTypeHint == "refresh_token" {
		return []revocationKind{revocationKindRefresh, revocationKindAccess}
	}
	return []revocationKind{revocationKindAccess, revocationKindRefresh}
}

// revokeAccessToken revokes tokenStr if it is an access token this server
// issued. found reports whether it was one — revoked now, already revoked or
// expired, or out of scope — so the refresh-token lookup is skipped.
//
// Unless scope.ownAccessTokensOnly is set, the client is not checked here:
// access-token revocation keeps the rule this endpoint has always had
// (possession of the token authorizes its revocation). When it is set, a
// token whose verified `client_id` claim does not name scope.clientID (and is
// not one allowNoClient admits) is left alone and reported as found, so the
// response is the same 200 as for the caller's own token.
func (s *OAuthService) revokeAccessToken(ctx context.Context, tokenStr string, scope revocationScope) (bool, error) {
	// Parse without full validation — token may already be expired but still revocable.
	parsed, err := s.parseToken(tokenStr, false)
	if err != nil {
		return false, nil // not a JWT this server signed — maybe a refresh token
	}
	noClient := scope.allowNoClient && !parsed.Has("client_id")
	if scope.ownAccessTokensOnly && !noClient && !tokenIssuedToClient(parsed, scope.clientID) {
		log.Debug().Str("client_id", scope.clientID).
			Msg("oauth2 revocation: access token not issued to the requesting client; nothing revoked")
		return true, nil
	}
	return true, s.revokeParsed(ctx, parsed, scope)
}

// revokeParsed revokes the credential behind an already signature-verified
// access token. Unknown, already-revoked and expired tokens are success (RFC
// 7009 §2.2); an error means checkProof refused, or the lookup or the
// revocation failed server-side.
func (s *OAuthService) revokeParsed(ctx context.Context, parsed jwt.Token, scope revocationScope) error {
	jti, _ := parsed.JwtID()
	if jti == "" {
		return nil // signed by us but not a revocable credential
	}

	cred, err := s.credentialSvc.repo.GetByJTI(ctx, jti)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // unknown — success per RFC 7009 §2.2
		}
		return fmt.Errorf("revocation: look up access token: %w", err)
	}

	// Already revoked or expired — success per RFC 7009.
	if cred.IsRevoked || time.Now().After(cred.ExpiresAt) {
		return nil
	}

	if err := scope.checkProof(ctx, tokenThumbprint(parsed)); err != nil {
		return err
	}

	// Tenant is taken from the credential record — not caller-supplied headers.
	err = s.credentialSvc.RevokeCredential(ctx, cred.ID, cred.AccountID, cred.ProjectID, "oauth2_revocation")
	if err != nil && !errors.Is(err, ErrCredentialNotFound) { // not found ⇒ revoked concurrently
		return fmt.Errorf("revocation: revoke access token: %w", err)
	}
	return nil
}

// revokeRefreshToken revokes tokenStr if it is a refresh token this server
// issued, by revoking its family and the access tokens issued from it. found
// reports whether it was one.
//
// A token issued to a client other than scope.clientID (when that is set) is
// left alone and reported as found, so the response is the same 200 as for a
// token the caller owns.
//
// Once checkProof passes, the family is revoked whatever state the presented
// row is in. A rotated-out or already-revoked token still names the grant the
// client asked to end, and revoking an already-revoked family is a no-op.
func (s *OAuthService) revokeRefreshToken(ctx context.Context, tokenStr string, scope revocationScope) (bool, error) {
	if s.refreshTokenSvc == nil {
		return false, nil
	}
	row, err := s.refreshTokenSvc.PeekRefreshTokenIncludingRevoked(ctx, tokenStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("revocation: look up refresh token: %w", err)
	}
	if scope.clientID != "" && row.ClientID != scope.clientID {
		log.Debug().Str("family_id", row.FamilyID).
			Msg("oauth2 revocation: refresh token not issued to the requesting client; nothing revoked")
		return true, nil
	}
	// Liveness only softens a refusal. With the proof, always go on to revoke:
	// RevokeFamily waits for a refresh in flight, whose new token
	// refreshFamilyLive cannot see yet.
	if proofErr := scope.checkProof(ctx, row.DPoPKeyThumbprint); proofErr != nil {
		live, err := s.refreshFamilyLive(ctx, row.FamilyID)
		if err != nil {
			return true, fmt.Errorf("revocation: check refresh token family: %w", err)
		}
		if live {
			return true, proofErr
		}
		return true, nil // nothing left to revoke — success per RFC 7009 §2.2
	}

	if _, err := s.refreshTokenSvc.RevokeFamily(ctx, row.FamilyID, "oauth2_revocation"); err != nil {
		return true, fmt.Errorf("revocation: revoke refresh token family: %w", err)
	}
	if s.credentialSvc != nil {
		if _, err := s.credentialSvc.RevokeByRefreshFamily(ctx, row.FamilyID, "oauth2_revocation"); err != nil {
			return true, fmt.Errorf("revocation: revoke access tokens of refresh token family: %w", err)
		}
	}
	return true, nil
}

// refreshFamilyLive reports whether revoking the family would still end
// anything: a refresh token that can be used, or an access token issued from
// it. Both count, so a revocation that failed between the two is not taken for
// a finished one.
func (s *OAuthService) refreshFamilyLive(ctx context.Context, familyID string) (bool, error) {
	usable, err := s.refreshTokenSvc.repo.FamilyHasUsableToken(ctx, familyID)
	if err != nil || usable || s.credentialSvc == nil {
		return usable, err
	}
	access, err := s.credentialSvc.repo.ListActiveByRefreshFamily(ctx, familyID)
	return len(access) > 0, err
}

// parseToken verifies a JWT against the JWKS keyset. The library matches
// the token's kid + alg headers to the correct key automatically.
// If validate is true, expiry/nbf checks are enforced; if false, only signature is checked.
func (s *OAuthService) parseToken(tokenStr string, validate bool) (jwt.Token, error) {
	// Belt-and-braces. WithKeySet trusts the key's own alg, so this isn't
	// exploitable today — but if the bundle ever ships a key without alg,
	// the verifier's fallback widens. Cheaper to gate up-front.
	if err := jwtalg.ValidateWithMLDSA(tokenStr); err != nil {
		return nil, err
	}
	return jwt.Parse([]byte(tokenStr),
		jwt.WithKeySet(s.jwksSvc.VerificationKeySet()),
		jwt.WithValidate(validate),
	)
}

// parseWIMSEURI extracts the account_id and project_id embedded in a WIMSE URI.
// Expected format: spiffe://{domain}/{account_id}/{project_id}/{identity_type}/{external_id}
func (s *OAuthService) parseWIMSEURI(wimseURI string) (accountID, projectID string, err error) {
	prefix := "spiffe://" + s.wimseDomain + "/"
	if !strings.HasPrefix(wimseURI, prefix) {
		return "", "", fmt.Errorf("WIMSE URI must start with %s", prefix)
	}
	// Parts after the prefix: [account_id, project_id, identity_type, external_id]
	parts := strings.SplitN(strings.TrimPrefix(wimseURI, prefix), "/", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("malformed WIMSE URI: expected spiffe://%s/{account}/{project}/{identity_type}/{id}", s.wimseDomain)
	}
	return parts[0], parts[1], nil
}

// implementedClientAuthMethods are the token-endpoint client authentication
// methods this server can actually ENFORCE.
//
// The empty string is included deliberately: it means "unset", which is what a
// row predating the column carries. Registration never writes it (it defaults
// to none or client_secret_basic), so an empty value is legacy data and must
// keep behaving exactly as it did.
//
// private_key_jwt is present as of zeroid#206: verifyClientAssertion implements
// RFC 7523 §2.2 against the client's registered jwks/jwks_uri, and
// enforceRegisteredClientAuthMethod makes it binding, so such a client is now
// genuinely authenticated rather than waved through.
//
// client_secret_jwt and tls_client_auth remain ABSENT because nothing here
// validates them: client_secret_jwt is dropped in OAuth 2.1 and will not be
// added; tls_client_auth (RFC 8705) is deferred pending an mTLS termination
// story. A client registered for either still fails closed here.
var implementedClientAuthMethods = map[string]bool{
	"":                            true,
	"none":                        true,
	"client_secret_post":          true,
	"client_secret_basic":         true,
	clientAuthMethodPrivateKeyJWT: true,
	// A seeded service client's platform-signed token, verified by
	// verifyWorkloadTokenClient. Registrable only by seeding.
	ClientAuthMethodWorkloadToken: true,
}

// rejectUnimplementedClientAuth refuses a client whose REGISTERED
// token_endpoint_auth_method this server cannot enforce.
//
// This closes a silent downgrade, not a missing feature. Registration accepts
// `token_endpoint_auth_method: private_key_jwt` and stores the client's key
// material, but sets client_type from the separate `confidential` flag — so a
// key-based client lands as client_type=public with an empty secret hash, which
// is precisely the shape verifyConfidentialClientAuth waves through. The result
// is that a client registered for key-based authentication authenticates with
// NOTHING on authorization_code, refresh_token, CIBA redemption, introspection
// and revocation.
//
// The asymmetry is what makes it worth refusing rather than leaving to the
// eventual implementation: a deployer who chose private_key_jwt specifically to
// avoid shared secrets ends up with WEAKER authentication than one who chose a
// secret, with no error on any surface to say so. Failing loudly is strictly
// better than proceeding unauthenticated, and it cannot regress a working
// deployment because no such client can be authenticating correctly today —
// there is no code path that would have checked its key.
//
// invalid_client (401) rather than invalid_request: the client is well-formed
// and known, it simply cannot be authenticated as registered. RFC 6749 §5.2
// assigns invalid_client to failed or absent client authentication.
//
// Interim hardening for zeroid#206 scope item 2, deliberately landed ahead of
// the RFC 7523 §2.2 client-assertion work it is bundled with there: it has no
// dependency on that work, and leaving the downgrade open while it is built
// would be the wrong order.
func rejectUnimplementedClientAuth(client *domain.OAuthClient) error {
	if client == nil || implementedClientAuthMethods[client.TokenEndpointAuthMethod] {
		return nil
	}
	return oauthUnauthorized(fmt.Sprintf(
		"client is registered for token_endpoint_auth_method %q, which this authorization "+
			"server does not implement; it cannot be authenticated",
		client.TokenEndpointAuthMethod), nil)
}

// verifyConfidentialClientAuth enforces RFC 6749 §2.3 / §10.4 client
// authentication for an already-resolved OAuth client. When the client is
// CONFIDENTIAL it MUST present and prove its client_secret before any grant
// proceeds; a missing or wrong secret is rejected with invalid_client (HTTP
// 401). PUBLIC clients carry no secret and pass through unchanged — they prove
// possession by other means (PKCE on authorization_code, the refresh-token
// string itself on refresh_token).
//
// VerifyClientSecret re-fetches the client by client_id and bcrypt-compares the
// secret; the caller passes the already-resolved client purely to read its
// ClientType. The re-fetch is intentional — VerifyClientSecret owns the
// constant-time comparison and the active-client gate.
func (s *OAuthService) verifyConfidentialClientAuth(ctx context.Context, client *domain.OAuthClient, clientID, clientSecret, assertion, assertionType string) error {
	if client == nil {
		return nil
	}
	// Refuse a client registered for an authentication method this server does
	// not implement, BEFORE the public-client pass-through below.
	if err := rejectUnimplementedClientAuth(client); err != nil {
		return err
	}
	if err := s.enforceRegisteredClientAuthMethod(ctx, client, clientID, clientSecret, assertion, assertionType); err != nil {
		return err
	}
	// private_key_jwt and workload_token are fully authenticated by the
	// assertion — the secret paths below do not apply to them.
	if authenticatedByAssertion(client) {
		return nil
	}
	// Credential-less (public PKCE) clients pass through — they prove
	// possession by other means: PKCE on authorization_code, the refresh-token
	// string itself on refresh_token. The predicate derives this from the
	// registered method, with the old client_type/secret test surviving inside
	// it as the fallback for rows predating that column. Same question the CIBA
	// bc-authorize/redeem paths ask.
	if !client.RequiresClientAuthentication() {
		return nil
	}
	if clientSecret == "" {
		return oauthUnauthorized("client_secret is required for confidential clients", nil)
	}
	if _, err := s.oauthClientSvc.VerifyClientSecret(ctx, clientID, clientSecret); err != nil {
		if errors.Is(err, ErrOAuthClientNotFound) || errors.Is(err, ErrInvalidClientSecret) {
			return oauthUnauthorized("invalid client credentials", err)
		}
		// An unexpected (operational) error is a server fault, not a client
		// authentication failure — don't mislead the client with a 401.
		return oauthServerError("client verification failed", err)
	}
	return nil
}

// VerifyPresentedClientAuth implements the "accept-and-verify" client-auth
// posture for the introspection (RFC 7662) and revocation (RFC 7009)
// endpoints, which sit on the unauthenticated public group in this standalone
// server. When a caller presents client credentials (client_id +
// client_secret) they are VERIFIED and a bad secret is rejected with
// invalid_client (HTTP 401). When NO client credentials are presented the call
// is left to the existing internal/network-isolated path (tenant-header access,
// service-to-service) — ZeroID does not hard-reject unauthenticated callers
// here because that would break the standalone deployment model and the
// established tenant-header access pattern.
//
// Returns nil when no credentials were presented, when a registered PUBLIC
// client presents just its client_id, or when a confidential client's
// client_id + client_secret verify. Returns an *OAuthError (invalid_client /
// 401) when a presented secret does not verify, when only a client_secret is
// supplied without a client_id, or when a client_id without a secret does not
// resolve to a public client. Operational failures surface as 500.
//
// On success it also reports which kind of caller authenticated
// (ClientAuthResult), so each endpoint can decide what that caller may do:
// a public client's client_id is a name, not a proof, and the two endpoints
// treat it differently (see IntrospectForCaller and RevokeForClient).
func (s *OAuthService) VerifyPresentedClientAuth(ctx context.Context, clientID, clientSecret, assertion, assertionType string) (ClientAuthResult, error) {
	if err := s.verifyPresentedClientAuth(ctx, clientID, clientSecret, assertion, assertionType); err != nil {
		return ClientAuthResult{}, err
	}
	return classifyVerifiedClient(clientID, clientSecret, assertion, assertionType), nil
}

// verifyPresentedClientAuth is VerifyPresentedClientAuth's verification step.
func (s *OAuthService) verifyPresentedClientAuth(ctx context.Context, clientID, clientSecret, assertion, assertionType string) error {
	// An RFC 7523 §2.2 client assertion, when presented, IS the authentication —
	// handled before the secret-shaped branches below so a key-based client is
	// never asked for a secret it does not have.
	//
	// Resolution is registry-only (GetClient), matching the no-secret branch's
	// deliberate exclusion of CIMD clients: introspection has no redirect_uri
	// binding to protect it, so a self-published metadata document must not be
	// able to satisfy this gate and turn introspection into a token oracle.
	// That holds even for a VALID assertion from a CIMD client: it proves only
	// control of the document URL, which anyone can have. (Revocation accepts
	// such a client in RevokeForClient, where the action is confined to the
	// client's own tokens; introspection has no such confinement.)
	if clientAssertionPresented(assertion, assertionType) {
		if clientSecret != "" {
			return oauthUnauthorized(
				"client presented both a client_secret and a client_assertion; exactly one authentication method is permitted", nil)
		}
		if clientID == "" {
			if fromAssertion, ok := ClientIDFromAssertion(assertion); ok {
				clientID = fromAssertion
			}
		}
		if clientID == "" {
			return oauthUnauthorized("client_assertion is missing an iss claim identifying the client", nil)
		}
		client, err := s.oauthClientSvc.GetClientByClientID(ctx, clientID)
		if err != nil {
			if errors.Is(err, ErrOAuthClientNotFound) {
				return oauthUnauthorized("client authentication required", nil)
			}
			// Operational failure (DB outage) — a 500, never a 401. Reading it
			// as "unregistered" would let a transient store failure decide an
			// authentication outcome.
			return oauthServerError("client verification failed", err)
		}
		// GetClientByClientID deliberately does NOT gate on IsActive (its CIMD
		// callers need the distinction), so the check belongs here: a
		// deactivated client must not be able to authenticate with a key that
		// is still perfectly valid. The secret path gets this for free —
		// VerifyClientSecret applies its own active-client gate.
		if !client.IsActive {
			return oauthUnauthorized("client authentication required", nil)
		}
		if err := rejectUnimplementedClientAuth(client); err != nil {
			return err
		}
		switch client.TokenEndpointAuthMethod {
		case clientAuthMethodPrivateKeyJWT:
			return s.verifyClientAssertion(ctx, client, clientID, assertion, assertionType)
		case ClientAuthMethodWorkloadToken:
			return s.verifyWorkloadTokenClient(ctx, client, clientID, assertion, assertionType)
		}
		return oauthUnauthorized(
			"client is not registered for private_key_jwt or workload_token and cannot authenticate with a client_assertion", nil)
	}

	// Anonymous call — no credential of any kind presented.
	if clientID == "" && clientSecret == "" {
		// Strict mode (RFC 7662 §2.1 / RFC 7009 §2.1): the endpoint MUST
		// require some form of authorization — reject the anonymous caller.
		// Enabled by default in production (config gate). When disabled, the
		// existing internal/network-isolated path is preserved (anonymous
		// allowed); ZeroID clients are global (not tenant-scoped), so a
		// tenant cross-check against the caller is not expressible via client
		// auth alone — gating access is the surface this closes.
		if s.requireTokenInspectionAuth.Load() {
			return oauthUnauthorized("client authentication is required for this endpoint", nil)
		}
		return nil
	}
	// A client_secret with no client_id is a malformed attempt — there is no
	// client to authenticate. Reject rather than treat it as anonymous.
	if clientID == "" {
		return oauthUnauthorized("client_id is required when a client_secret is supplied", nil)
	}
	// client_id with no secret: valid only for a REGISTERED public client.
	// RFC 7009 §2.1 / RFC 7662 §2.1 — public clients have no secret, and
	// standard OAuth libraries attach client_id to revocation/introspection
	// requests. A confidential client (or an unknown client_id) must present a
	// secret, so this neither widens access nor lets a confidential client
	// skip authentication.
	//
	// CIMD client_ids are deliberately NOT accepted here, unlike the token
	// flows: a CIMD "registration" is a self-published HTTPS document, so
	// honoring it would let any party on the internet satisfy this gate and
	// use introspection as a token oracle (and trigger outbound document
	// fetches) with zero registration. Token issuance to a CIMD client is
	// safe because redirect_uri binding protects the flow; token INSPECTION
	// has no equivalent binding, so it stays registry-only.
	//
	// Revocation does accept CIMD clients, but not through here:
	// RevokeForClient handles them BEFORE calling this function, and only
	// revokes a token issued to that same client_id. Do not widen this
	// function to cover them — it would reach introspection too.
	if clientSecret == "" {
		publicClient, err := s.oauthClientSvc.GetPublicClient(ctx, clientID)
		if err != nil {
			if errors.Is(err, ErrOAuthClientNotFound) {
				return oauthUnauthorized("client authentication required", nil)
			}
			return oauthServerError("client verification failed", err)
		}
		// Same downgrade as the grant paths: a client registered for an
		// unimplementable method lands as public with no secret, so without this
		// it satisfies the no-secret branch and gets introspection/revocation
		// with no authentication at all. The secret branch below needs no
		// equivalent check — such a client has no stored hash, so
		// VerifyClientSecret fails closed.
		if err := rejectUnimplementedClientAuth(publicClient); err != nil {
			return err
		}
		// A private_key_jwt client USED TO land client_type=public with no secret
		// (registration derived client_type from the separate `confidential`
		// flag), so it reached this branch too — and rejectUnimplementedClientAuth
		// no longer stops it, because the method became implemented. Without this
		// check, making private_key_jwt work would silently REOPEN the exact
		// introspection downgrade #346 closed: the client would authenticate by
		// presenting its client_id and nothing else.
		//
		// NOT DEAD CODE, though coverage tooling will now suggest otherwise.
		// Since zeroid#348 a key-based client registers as
		// client_type=confidential, and GetPublicClient filters
		// client_type='public' in SQL — so this branch is unreachable for any
		// client registered after that change. It stays reachable, and
		// load-bearing, for rows written BEFORE it. Those were deliberately not
		// migrated: the #206 census found no key-based rows in dev1 or prod, so
		// there was nothing to backfill, but that census cannot speak for other
		// deployments. Deleting this re-opens #346's downgrade for exactly the
		// installs whose rows predate the convergence.
		//
		// Key-based clients authenticate here through the client_assertion branch
		// at the top of this function, never through this one.
		if authenticatedByAssertion(publicClient) {
			return oauthUnauthorized(
				"client is registered for "+publicClient.TokenEndpointAuthMethod+" and must authenticate with a client_assertion", nil)
		}
		return nil
	}
	if _, err := s.oauthClientSvc.VerifyClientSecret(ctx, clientID, clientSecret); err != nil {
		if errors.Is(err, ErrOAuthClientNotFound) || errors.Is(err, ErrInvalidClientSecret) {
			return oauthUnauthorized("invalid client credentials", err)
		}
		// Operational failure — server fault, not a client auth failure.
		return oauthServerError("client verification failed", err)
	}
	return nil
}

// parseScopeString splits a space-delimited scope string into a slice.
func parseScopeString(scope string) []string {
	if scope == "" {
		return nil
	}
	return strings.Fields(scope)
}

// identityScopeCeilings returns an identity's two scope ceilings: its
// credential policy's allowed_scopes and the identity's own allowed_scopes,
// its absolute ceiling (RFC 7591 §2 client `scope`; docs/scope-ceilings.md).
// Both bind — they are layers, not alternatives. Treating the identity's list
// as a fallback read only when the policy is open contradicted
// IssueCredential, which enforces it unconditionally: an identity narrower
// than its policy computed a policy scope as grantable here and was then
// refused outright there. Letting the policy supersede it instead would widen
// authority, since the identity's list is set per identity and the policy is
// often a shared tenant default.
//
// Either may be nil (no restriction from that layer). Pass both to
// grantScopes as separate ceilings rather than pre-intersecting them: a
// disjoint pair intersects to an empty list, which every scope helper reads
// as "unrestricted". For the same reason an identity whose own empty list
// restricts it to nothing (domain.Identity.ListsNoScope) cannot be expressed
// through rowScopes: grantIdentityScopes and the token exchange check it
// separately.
func identityScopeCeilings(policy *domain.CredentialPolicy, identity *domain.Identity) (policyScopes, rowScopes []string) {
	if policy != nil {
		policyScopes = policy.AllowedScopes
	}
	if identity != nil {
		rowScopes = identity.AllowedScopes
	}
	return policyScopes, rowScopes
}

// grantScopes resolves a self-mint grant's scopes: the caller's request
// narrowed by every ceiling, narrowest wins. An empty ceiling places no
// restriction. An omitted request (RFC 6749 §3.3) defaults to the first
// restricting ceiling, narrowed by the rest.
//
// The default is taken once, at the first restricting ceiling. It is never
// re-taken on an intermediate result that became empty because an earlier
// ceiling excluded everything; that would reinterpret a real denial as
// "nothing was asked" and reset to a wider ceiling. Chained intersectScopes
// calls do exactly that.
//
// When any ceiling restricts and nothing survives, the grant is refused with
// invalid_scope whether or not the caller named a scope. Minting anyway would
// produce a token with no `scopes` claim, because IssueCredential omits the
// claim and skips its own scope checks when the set is empty, so a request
// whose ceilings excluded everything would succeed as if it had asked for
// nothing. Only an identity with no ceiling anywhere still gets the legacy
// scopeless token on an omitted request.
func grantScopes(requestedRaw string, ceilings ...[]string) ([]string, error) {
	scopes := parseScopeString(requestedRaw)
	seeded := len(scopes) > 0
	restricted := false
	for _, ceiling := range ceilings {
		if len(ceiling) == 0 {
			continue
		}
		restricted = true
		if !seeded {
			scopes = append([]string(nil), ceiling...)
			seeded = true
			continue
		}
		scopes = narrowScopes(scopes, ceiling)
	}
	if restricted && len(scopes) == 0 {
		return nil, oauthBadRequest(oautherror.InvalidScope, "requested scopes are not permitted for this identity")
	}
	return scopes, nil
}

// grantIdentityScopes is grantScopes for a grant to identity, whose own
// allowed_scopes is one of the ceilings. An identity registered by another
// identity whose allowed_scopes is empty lists no scope
// (domain.Identity.ListsNoScope), which no []string ceiling can say, since an
// empty one places no restriction. For it, a request that names a scope is
// refused exactly as grantScopes refuses one that every ceiling excluded, and
// an omitted request gets no scopes: the token carries no scopes claim, which
// is what the identity holds. Any other identity is grantScopes unchanged.
func grantIdentityScopes(requestedRaw string, identity *domain.Identity, ceilings ...[]string) ([]string, error) {
	if !identity.ListsNoScope() {
		return grantScopes(requestedRaw, ceilings...)
	}
	if len(parseScopeString(requestedRaw)) > 0 {
		return nil, oauthBadRequest(oautherror.InvalidScope, "requested scopes are not permitted for this identity")
	}
	return nil, nil
}

// requireGrantableScope closes the gap between intersectScopes' silent
// narrowing and IssueCredential's "if len(req.Scopes) > 0" claim-omission
// (credential.go): when a caller explicitly names a scope and every named
// scope gets intersected away, minting anyway produces a token with no
// `scopes` claim at all — indistinguishable to a resource server from a
// legacy token that predates the scopes feature, and a request that named a
// scope it does not hold would succeed instead of being refused.
//
// Mirrors tokenExchange's existing "len(scopes) == 0 -> invalid_scope"
// safety net (this file, tokenExchange). Used by IssueAuthCode's single
// client ceiling; the self-mint grants compose several ceilings through
// grantScopes, which applies a stricter form of this rule.
// A caller that asks for nothing is unaffected: intersectScopes' RFC 6749
// §3.3 default (empty request grants the full ceiling) still applies, and so
// does an identity/client with a genuinely empty ceiling and no explicit
// ask.
//
// requestedRaw is tested via parseScopeString rather than `== ""` so a
// whitespace-only value (e.g. "scope=\" \"") is treated identically to an
// omitted one everywhere a caller's "did they actually ask for something"
// decision is made — narrowScopes/intersectScopes selection above and this
// check must agree, or a malformed-but-technically-non-empty scope string
// gets a different answer depending on which one happens to run.
func requireGrantableScope(requestedRaw string, granted []string) error {
	if len(parseScopeString(requestedRaw)) == 0 || len(granted) > 0 {
		return nil
	}
	return oauthBadRequest(oautherror.InvalidScope, "requested scopes are not permitted for this identity")
}

// delegationScopeDenial explains WHICH term of the three-way delegation
// intersection came out empty:
//
//	requested ∩ the subject token's own scopes ∩ the actor's ceiling
//
// One message used to serve all three causes, and they need OPPOSITE repairs:
// name the scopes, widen the DELEGATOR, or widen the SUB-AGENT. A caller who
// guesses wrong widens the party that was never the constraint.
//
// All three sets are already in hand at the call site, so naming the empty
// term costs no extra lookup.
//
// The error code stays invalid_scope and the original sentence stays as a
// prefix, so neither the wire contract nor an existing log grep changes.
//
// subjectHolds is the subject token's granted scopes as a set. actorPolicy
// and actorRow are the actor's two ceilings (see identityScopeCeilings); empty
// means "no restriction from this layer", so an unrestricted layer is never
// blamed. They are kept apart because widening a credential policy and
// widening a registration are different repairs — naming the wrong one is the
// mistake this whole function exists to prevent. actorRowNone says the actor's
// empty allowed_scopes lists no scope (domain.Identity.ListsNoScope), so it
// excludes every scope rather than none. userGrant says actorPolicy is
// the policy's user_grant_scopes, the ceiling on what the actor may hold for a
// person (D10), so the denial names that field rather than allowed_scopes.
func delegationScopeDenial(requested []string, subjectHolds map[string]bool, actorPolicy, actorRow []string, actorRowNone, userGrant bool) error {
	const base = "requested scopes are not available for delegation"

	// token_exchange is the one grant with no RFC 6749 §3.3 default, so an
	// omitted scope is a hard failure rather than "grant the full ceiling".
	// Say so, because every other grant taught the caller the opposite.
	if len(requested) == 0 {
		return oauthBadRequest(oautherror.InvalidScope, base+
			": no scopes were requested, and this grant has no default — name the scopes to delegate")
	}

	excludes := func(ceiling []string, s string) bool {
		return len(ceiling) > 0 && !slices.Contains(ceiling, s)
	}

	// Each scope is blamed once, on the first term that excludes it. A scope
	// the subject cannot delegate is the subject's problem even when the actor
	// also lacks it, and a scope the policy excludes is the policy's even when
	// the registration also lacks it — reporting it under two terms would read
	// as two separate repairs.
	var notHeld, notPermitted, notRegistered []string
	for _, s := range requested {
		switch {
		case !subjectHolds[s]:
			notHeld = append(notHeld, s)
		case excludes(actorPolicy, s):
			notPermitted = append(notPermitted, s)
		case actorRowNone || excludes(actorRow, s):
			notRegistered = append(notRegistered, s)
		}
	}

	var reasons []string
	if len(notHeld) > 0 {
		reasons = append(reasons, "the subject token does not hold ["+strings.Join(notHeld, " ")+"]")
	}
	if len(notPermitted) > 0 {
		policyTerm := "the actor's credential policy does not permit ["
		if userGrant {
			policyTerm = "the actor's credential policy's user_grant_scopes does not permit ["
		}
		reasons = append(reasons, policyTerm+strings.Join(notPermitted, " ")+"]")
	}
	if len(notRegistered) > 0 {
		reasons = append(reasons, "the actor identity is not registered for ["+strings.Join(notRegistered, " ")+"]")
	}
	if len(reasons) == 0 {
		// Unreachable by construction: the caller only invokes this when the
		// grant is empty, which means every requested scope failed a term.
		// Kept so a future change to the intersection cannot produce a
		// dangling colon.
		return oauthBadRequest(oautherror.InvalidScope, base)
	}

	return oauthBadRequest(oautherror.InvalidScope, base+": "+strings.Join(reasons, "; "))
}

// narrowScopes filters `granted` — a scope set already known to reflect a
// real, explicit caller request, never "caller asked for nothing" — against
// one ceiling. Unlike intersectScopes, an empty `granted` stays empty: it
// never reinterprets that as an omitted request and falls back to `ceiling`.
//
// This is what a chain of ceilings needs and intersectScopes alone cannot
// provide: composing plain intersectScopes calls treats an empty
// *intermediate* result — a real denial from an earlier ceiling in the
// chain — as "nothing was asked" and resets to the next ceiling's full set,
// silently undoing that denial (see grantScopes, which chains up to five).
// narrowScopes has no such special case, so a denial anywhere in the chain
// propagates to the end instead of being reset by the next step.
//
// An empty ceiling means "no restriction from this layer," same as
// intersectScopes.
func narrowScopes(granted, ceiling []string) []string {
	if len(ceiling) == 0 {
		return granted
	}
	set := make(map[string]bool, len(ceiling))
	for _, s := range ceiling {
		set[s] = true
	}
	var kept []string
	for _, s := range granted {
		if set[s] {
			kept = append(kept, s)
		}
	}
	return kept
}

// intersectScopes returns the subset of requested scopes that are in the allowed set.
//
// Two special cases follow RFC 6749 section 3.3:
//   - If allowed is empty the identity has no scope restriction; return requested as-is.
//   - If requested is empty the client omitted the scope parameter; grant all allowed
//     scopes as the pre-defined default (RFC 6749 section 3.3 requires a default or failure).
func intersectScopes(requested, allowed []string) []string {
	if len(allowed) == 0 {
		return requested
	}
	if len(requested) == 0 {
		return allowed
	}
	set := make(map[string]bool, len(allowed))
	for _, s := range allowed {
		set[s] = true
	}
	var result []string
	for _, s := range requested {
		if set[s] {
			result = append(result, s)
		}
	}
	return result
}

// refreshAudienceOf is the audience a refresh of rt is minted for: its
// audience profile, else its resource ceiling.
func refreshAudienceOf(rt *domain.RefreshToken) []string {
	if rt.Audience != "" {
		return []string{rt.Audience}
	}
	return rt.Resources
}
