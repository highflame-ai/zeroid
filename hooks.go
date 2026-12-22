package zeroid

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth/personserver"
	"github.com/highflame-ai/zeroid/internal/service"
)

// ClaimsEnricher is called during JWT issuance to add custom claims.
// The claims map already contains standard ZeroID claims; the enricher may add or override entries.
//
// Deprecated: issuance has never invoked registered enrichers; Server.OnClaimsIssue
// stores them and nothing reads them. A person's roles and scope ceiling are
// supplied through Server.SetPersonGrantResolver.
type ClaimsEnricher func(claims map[string]any, identity *domain.Identity, grantType domain.GrantType)

// GrantHandler implements a custom OAuth2 grant type.
// The handler receives the full token request and returns an access token.
// Returning an error causes a 400 response.
type GrantHandler func(ctx context.Context, req GrantRequest) (*domain.AccessToken, error)

// GrantRequest holds the parsed token endpoint fields passed to custom grant handlers.
type GrantRequest struct {
	GrantType        string
	AccountID        string
	ProjectID        string
	ClientID         string
	Scope            string
	UserID           string
	UserEmail        string
	UserName         string
	ApplicationID    string
	AdditionalClaims map[string]any
	// Role and PrivilegeScope are authorization claims
	// minted into the `role` (string) and `privilege_scope` (array) JWT claims.
	// They are honoured ONLY on the trusted-service external-principal exchange
	// path (Server.ExternalPrincipalExchange, gated by TrustedServiceValidator)
	// and can never be injected via AdditionalClaims (both names are reserved).
	Role           string
	PrivilegeScope []string
	// Audience is an OPTIONAL, server-recognized audience-profile name (e.g.
	// "codeoid"). On the trusted external-principal exchange
	// (Server.ExternalPrincipalExchange) a recognized value stamps the issued
	// token's `aud` claim and adds that profile's fixed, server-defined scope
	// set to the `scopes` claim. Callers never supply scopes through this
	// field — the name maps to a hard-coded profile inside zeroid. An empty
	// value leaves issuance unchanged; a non-empty value that names no known
	// profile is rejected with `invalid_target` (RFC 8693) rather than
	// silently downgraded to a default token.
	Audience string
	// IssueRefreshToken requests that the external-principal exchange ALSO mint a
	// rotating refresh token (returned as `refresh_token` in the token response)
	// so the external principal can keep its session alive by self-rotating at
	// /oauth2/token — no broker re-mint on a timer. Honoured ONLY on
	// Server.ExternalPrincipalExchange AND ONLY for a profiled Audience; ignored
	// otherwise. The principal presents the Audience name as `client_id` when
	// rotating; every rotation re-stamps the same `aud`/scope profile.
	IssueRefreshToken bool
	// ClientAssertion and ClientAssertionType are the request's RFC 7523 §2.2
	// private_key_jwt client authentication, unverified. ClientID is the
	// client the request names. Server.ExternalPrincipalExchange verifies
	// them when ClientID is a session broker (ServiceTokensConfig); a handler
	// must not treat them as authenticated on its own.
	ClientAssertion     string
	ClientAssertionType string
	// Resource is the validated RFC 8707 resource list, on a grant registered
	// with Server.RegisterGrantAcceptingResource. Always empty otherwise.
	Resource []string
}

// Principal is the resolved caller at /oauth2/authorize — the tenant +
// user binding that gets baked into the issued authorization code JWT.
// Re-exported from internal/service so deployer code stays at the
// top-level zeroid public surface; both names refer to the same type.
//
// See internal/service/principal.go for the canonical doc comment.
type Principal = service.Principal

// AuthorizeRequest is the typed, read-only snapshot of the parsed
// /oauth2/authorize request handed to every PrincipalResolver. Resolvers
// see this — never net/http types — so the extensibility hook stays
// consistent with zeroid's other typed-struct boundaries.
//
// See internal/service/principal.go for the canonical doc comment.
type AuthorizeRequest = service.AuthorizeRequest

// PrincipalResolver authenticates the caller at /oauth2/authorize.
// Registered via Server.RegisterPrincipalResolver and tried in
// registration order; the first resolver to return a non-nil Principal
// wins. Return ErrPrincipalNotApplicable to defer to the next resolver,
// ErrPrincipalInteractionRequired to start a login, or
// ErrPrincipalAccessDenied to report that the resource owner declined;
// any other error fails the request with 401 invalid_client.
//
// See internal/service/principal.go for the canonical doc comment.
type PrincipalResolver = service.PrincipalResolver

// ErrPrincipalNotApplicable is the sentinel returned by a
// PrincipalResolver that does not apply to the current request. zeroid
// moves to the next registered resolver; when every resolver returns
// this sentinel, the request fails with 401 invalid_client.
var ErrPrincipalNotApplicable = service.ErrPrincipalNotApplicable

// ErrPrincipalInteractionRequired is the sentinel a PrincipalResolver returns
// when the request could be satisfied by a human logging in, but nobody is
// authenticated yet. zeroid stops the chain and redirects the user agent to the
// target set via Server.SetInteractiveLoginURL, appending return_to so the flow
// can resume.
//
// This is how a resolver starts a login without being able to redirect itself:
// its signature returns (*Principal, error), so it has no ResponseWriter. See
// SetInteractiveLoginURL for the contract, including that it only applies on GET
// and degrades to access_denied when no target is configured.
var ErrPrincipalInteractionRequired = service.ErrPrincipalInteractionRequired

// ErrPrincipalAccessDenied is the sentinel a PrincipalResolver returns after
// authenticating a request whose resource owner declined it (a "Deny" on a
// consent screen). zeroid stops the chain and redirects to the client's
// validated redirect_uri with error=access_denied, state and iss, per RFC 6749
// §4.1.2.1 — on POST as well as GET, so a login/consent front end that posts
// the outcome server-to-server receives a Location it can hand to the browser.
// Wrapping is allowed (errors.Is).
//
// See internal/service/principal.go for the canonical doc comment, including
// when zeroid answers with JSON instead.
var ErrPrincipalAccessDenied = service.ErrPrincipalAccessDenied

// ErrNoResolversRegistered is the sentinel surfaced by zeroid when
// /oauth2/authorize is reached but no PrincipalResolver has been
// registered via Server.RegisterPrincipalResolver. The handler maps
// this to 503 Service Unavailable so the deployer sees a clear
// "you forgot to wire this up" signal rather than an ambiguous 401.
//
// Deployers don't typically observe this sentinel directly — it's
// emitted by zeroid's chain walker and consumed by the handler. The
// re-export exists so deployer tests can match on it via errors.Is.
var ErrNoResolversRegistered = service.ErrNoResolversRegistered

// APIKeyResolution is the public projection returned by
// Server.ResolveAPIKey. Narrow + stable — does not leak zeroid
// internals (*domain.Identity, *domain.APIKey row, credential-policy
// records). Consumers map this onto whatever shape their layer needs
// (typically zeroid.Principal in a PrincipalResolver implementation).
//
// See internal/service/oauth.go (APIKeyResolution definition) for the
// canonical doc comment + field-level semantics.
type APIKeyResolution = service.APIKeyResolution

// PersonGrantRequest describes one token about to be minted for a person:
// by authorization_code, refresh_token, a root CIBA grant, ID-JAG, ID-token
// exchange or the trusted external-principal exchange. Token exchange and a
// CIBA step-up into an existing chain are not person mints and never reach
// the resolver.
//
// See internal/service/person_grant.go for the field docs.
type PersonGrantRequest = service.PersonGrantRequest

// PersonGrantRequest.GrantType values. Compare against these rather than raw
// strings.
const (
	PersonGrantAuthorizationCode = service.PersonGrantAuthorizationCode
	PersonGrantRefreshToken      = service.PersonGrantRefreshToken
	PersonGrantCIBA              = service.PersonGrantCIBA
	PersonGrantIDJAG             = service.PersonGrantIDJAG
	PersonGrantExternalPrincipal = service.PersonGrantExternalPrincipal
	PersonGrantExternalIDToken   = service.PersonGrantExternalIDToken
)

// PersonGrant is a PersonGrantResolver's answer: the person's scope ceiling
// and the roles stamped as the RFC 9068 §2.2.3.1 `roles` claim. An empty
// Scopes grants nothing.
type PersonGrant = service.PersonGrant

// PersonGrantResolver supplies a person's scope ceiling and roles, so ZeroID
// can bound a person's tokens by a role model it does not know. Install with
// Server.SetPersonGrantResolver. The issued scope is the request (or its
// default) ∩ Scopes; a request that leaves nothing is refused. Returning an
// error, or panicking, fails the grant closed in enforce mode. See
// docs/scope-ceilings.md, "A person's ceiling".
type PersonGrantResolver = service.PersonGrantResolver

// PersonGrantMode is off, shadow (resolve and count, never narrow or refuse)
// or enforce.
type PersonGrantMode = service.PersonGrantMode

const (
	PersonGrantModeOff     = service.PersonGrantModeOff
	PersonGrantModeShadow  = service.PersonGrantModeShadow
	PersonGrantModeEnforce = service.PersonGrantModeEnforce
)

// ErrPersonScopeDenied is the cause when a person's ceiling leaves none of the
// requested scopes. The token endpoint answers invalid_scope (invalid_grant on
// authorization_code and refresh) and /oauth2/authorize answers invalid_scope.
var ErrPersonScopeDenied = service.ErrPersonScopeDenied

// ScopeRulesMode is what the stricter scope issuance rules do: off (default);
// shadow, which evaluates them on every grant and records each request whose
// outcome they would change, without changing any token or response; or
// enforce, which applies the outcome that same evaluation gives and records
// each request it changes.
// Set it with token.scope_rules or Server.SetScopeRulesMode. See
// docs/scope-ceilings.md, "Stricter scope rules".
type ScopeRulesMode = service.ScopeRulesMode

const (
	ScopeRulesModeOff     = service.ScopeRulesModeOff
	ScopeRulesModeShadow  = service.ScopeRulesModeShadow
	ScopeRulesModeEnforce = service.ScopeRulesModeEnforce
)

// FederatedPersonRequest names the person in a verified IdP token (ID-JAG or
// ID-token exchange) for a FederatedPersonResolver. See
// internal/service/person_federation.go for the field docs.
type FederatedPersonRequest = service.FederatedPersonRequest

// FederatedPersonResolver maps the person in an IdP token to the deployer's
// user id, which becomes the minted token's sub; the IdP subject is carried
// in the reserved user_idp_iss and user_idp_sub claims, and user_id_iss becomes
// ZeroID's issuer, since it names sub's issuer. Install with
// Server.SetFederatedPersonResolver. Return ErrPersonNotMember for a person
// who is not a member of the account (invalid_grant); any other error, an
// empty id or a panic fails the grant with server_error. Required when
// trusted issuers are account rows (federation.issuer_store=db).
type FederatedPersonResolver = service.FederatedPersonResolver

// ErrPersonNotMember is a FederatedPersonResolver's answer for a person who
// is not a member of the account.
var ErrPersonNotMember = service.ErrPersonNotMember

// AdminAuthMiddleware is an optional middleware applied to the admin API router.
// When set, every request to the admin port passes through this middleware before
// reaching any handler. Use this to add authentication (Bearer JWT, mTLS, API key,
// or any custom scheme) when embedding ZeroID as a library.
//
// When nil (the default), the admin API has no authentication — protect it at the
// network layer (VPN, service mesh, localhost-only binding, firewall rules).
type AdminAuthMiddleware func(next http.Handler) http.Handler

// OAuthClientConfig holds all fields for registering an OAuth2 client (RFC 7591).
// Used by EnsureClient for startup seeding and by deployers for programmatic registration.
type OAuthClientConfig struct {
	ClientID                string
	Name                    string
	Description             string
	Confidential            bool
	TokenEndpointAuthMethod string
	GrantTypes              []string
	Scopes                  []string
	RedirectURIs            []string
	AccessTokenTTL          int
	RefreshTokenTTL         int
	JWKSURI                 string
	JWKS                    json.RawMessage
	SoftwareID              string
	SoftwareVersion         string
	Contacts                []string
	Metadata                json.RawMessage
	// ClientNotificationEndpoint is the HTTPS callback CIBA ping mode posts to.
	// Empty for clients that only use polling mode.
	ClientNotificationEndpoint string
	// BackchannelTokenDeliveryMode declares which CIBA delivery mode the client
	// supports: "poll" (default), "ping", or "push". ping/push require a
	// non-empty ClientNotificationEndpoint.
	BackchannelTokenDeliveryMode string
	// IdentityID links the client to an identity (its UUID), as the admin
	// API's identity_id does: client_credentials then mints for that identity
	// and in its tenant only. Set it for a service's own client (see
	// Server.EnsureServiceIdentity). EnsureClient then adopts an existing row
	// only when EnsureClient registered it and it is linked to this identity,
	// and refuses any other with ErrClientNotOwned. Empty keeps an unlinked
	// client, as before.
	IdentityID string
}

// TrustedServiceValidator checks whether the current request comes from a trusted
// internal service. Implementations read from context (set by deployer-provided
// global middleware) and return the service name on success, or an error to
// reject. A trusted caller may:
//
//   - perform the external principal token exchange (RFC 8693);
//   - send a requesting_token on POST /oauth2/bc-authorize from a public CIBA
//     client, binding the request (and the token later issued for it) to that
//     token's chain. Without a trusted caller, requesting_token is accepted
//     only from a client that authenticated.
//
// Set via Server.TrustedServiceValidator() after NewServer.
type TrustedServiceValidator func(ctx context.Context) (serviceName string, err error)

// BackchannelNotification is the payload handed to a BackchannelNotifier when
// a new CIBA authentication request is created. The notifier is responsible
// for delivering an approval prompt to the user out-of-band — push, email,
// SMS, voice, anything — and must not block the request-creation response
// (the service invokes the notifier in a goroutine).
//
// Fields mirror the OpenID CIBA spec's request shape so deployers can pass
// the payload directly to their notification provider without re-mapping.
type BackchannelNotification struct {
	AuthReqID string
	AccountID string
	ProjectID string
	ClientID  string
	LoginHint string
	// GroupHint is the CIBA extension parameter for role/group-targeted
	// approval. zeroid treats the value as opaque; deployers choose
	// their own namespace convention (e.g. "highflame:role:finance_lead",
	// "pd:schedule:P12345"). At least one of {LoginHint, GroupHint} is
	// guaranteed non-empty when this notifier fires — the server-side
	// validator enforces it at bc-authorize time. Empty when the client
	// supplied LoginHint only (the canonical CIBA per-user case).
	GroupHint      string
	Scope          string
	BindingMessage string
	ExpiresAt      time.Time
	// AuthorizationDetails carries the RFC 9396 RAR payload parsed at
	// bc-authorize time. Empty when the client did not supply
	// authorization_details (legacy CIBA flow), or when the payload was
	// rejected by a registered per-type validator (in which case the
	// request was never created and this notifier is not invoked).
	// Notifiers should render typed approval prompts from this field when
	// non-empty; scope and binding_message remain the fallback for clients
	// that have not adopted RAR.
	AuthorizationDetails domain.AuthorizationDetails
	// FourEyes and RequesterOwner echo the bc-authorize extension
	// parameters: with FourEyes set, the user named by RequesterOwner may not
	// approve or deny the request, so a notifier can leave them out.
	FourEyes       bool
	RequesterOwner string
	// RequesterSub and RequesterActor describe the requesting chain when
	// bc-authorize carried a requesting_token: on whose behalf the request
	// was made (the token's sub) and who made it (its act.sub, else its
	// client_id, else its sub). Empty otherwise.
	RequesterSub   string
	RequesterActor string
}

// AAuthConsentPrompt is what an AAuthConsentNotifier is told when a request
// to the AAuth Person Server waits on a person. The product prompts
// PersonUserID, shows the request (Justification is the agent's own words,
// unverified), and posts the decision to
// POST /aauth/person-server/pending/{PendingID}/decision.
type AAuthConsentPrompt = personserver.Prompt

// AAuthConsentNotifier prompts a person out of band (email, chat, push, the
// product) to decide a request waiting on them. It runs off the request,
// under a 30-second timeout; an error is logged and the request still waits.
type AAuthConsentNotifier = personserver.Notifier

// BackchannelNotifier delivers a CIBA approval prompt to the end user via an
// out-of-band channel selected by the deployer (push, email, SMS, etc.).
//
// ZeroID ships with no built-in notifier. Set one via Server.SetBackchannelNotifier.
// Returning an error records last_notify_error on the request row for
// debuggability but does not block request creation — the user may approve
// through another channel.
type BackchannelNotifier func(ctx context.Context, n BackchannelNotification) error

// AuthorizationDetailValidator is the deployer-supplied per-type validator
// for RFC 9396 RAR `authorization_details` entries. Registered against a
// specific `type` discriminator via Server.RegisterAuthorizationDetailValidator;
// invoked at bc-authorize time for every element whose `type` field matches.
//
// The validator receives the original JSON bytes of the element (preserving
// key order and any deployer-specific fields beyond `type`). It MUST return
// nil to accept or a descriptive error to reject — a rejection fails the
// entire bc-authorize request with OAuth error `invalid_authorization_details`
// (RFC 9396 §5.4).
//
// The registry is strictly per-`type`: unregistered `type` values pass
// outer-shape validation and are forwarded to the BackchannelNotifier
// with no extra checks. A type-allowlist that REJECTS unknown types is
// not expressible via this hook in the current release — there is no
// catch-all / fallback registration, and the BackchannelNotifier fires
// after the bc-authorize response is sent (an error there records
// `last_notify_error` on the row but does not surface as a 400 to the
// client). Deployers that need strict allow-listing today must front
// zeroid with a thin shim that screens `authorization_details` before
// forwarding. A future release may add a fallback validator hook.
//
// Validators run synchronously on the bc-authorize request path; keep them
// fast (no network I/O, no DB queries beyond in-process caches).
type AuthorizationDetailValidator func(raw json.RawMessage) error

// RevocationEvent is the payload handed to a RevocationNotifier after a
// token or credential has been revoked and the revocation has committed to
// the database. Exactly one event is emitted per revoked JTI — a cascade
// that revokes N credentials (e.g. an identity deactivation that walks the
// delegation tree) fires N events, one per affected credential.
//
// zeroid ships no built-in fan-out for these events: it does not own a
// Redis channel, a message bus, or any deny-set. The embedding application
// sets a RevocationNotifier via
// Server.SetRevocationNotifier and is responsible for whatever propagation
// it needs — publishing to its own Redis channel, writing to a shared
// deny-set, emitting a webhook, etc. This keeps zeroid Redis-agnostic by
// design.
//
// Fields:
//   - JTI is the revoked credential's `jti` claim — the deny-set key the
//     subscriber should block. For refresh-token reuse revocation (which
//     concerns opaque, hashed refresh tokens that carry no JWT id), JTI
//     carries the refresh-token row's UUID instead, so the value is still a
//     stable, unique handle for the revoked artifact.
//   - IdentityID is the owning identity's UUID. Empty when the revoked
//     credential was not tied to a stored identity row (e.g. a synthetic
//     external-principal carrier) or, for refresh tokens, when no identity
//     was linked.
//   - AccountID / ProjectID scope the revocation to a tenant. Subscribers
//     MUST key their deny-set by (account_id, project_id, jti) to preserve
//     multi-tenant isolation.
//   - ExpiresAt is the revoked artifact's own expiry. Subscribers can size
//     their deny-set entry's TTL to this instant: once the token would have
//     expired anyway, the deny-set entry can be dropped because verification
//     fails on `exp` regardless.
//   - Reason mirrors the revoke reason recorded on the row
//     (e.g. "oauth2_revocation", "identity_deactivated",
//     "auto-revoked by CAE signal …", "refresh_token_reuse").
//   - RevokedAt is the wall-clock instant the revocation was applied.
type RevocationEvent struct {
	JTI        string    `json:"jti"`
	IdentityID string    `json:"identity_id"`
	AccountID  string    `json:"account_id"`
	ProjectID  string    `json:"project_id"`
	ExpiresAt  time.Time `json:"exp"`
	Reason     string    `json:"reason"`
	RevokedAt  time.Time `json:"revoked_at"`
}

// RevocationNotifier observes every token/credential revocation so the
// embedding application can fan it out to its own infrastructure (a Redis
// deny-set channel, a webhook, an audit pipeline). zeroid ships with no
// built-in notifier; set one via Server.SetRevocationNotifier.
//
// The notifier fires AFTER the revocation has committed to the database, on
// a detached goroutine, so its latency never blocks the request that caused
// the revocation (RFC 7009 revoke, CAE signal ingest, refresh-token reuse
// detection, identity deactivation). It is invoked exactly once per revoked
// JTI: a cascade revoking N credentials fires N times.
//
// Returning an error is logged (zerolog, warn level) but is NOT propagated
// to the caller — a failed fan-out must never roll back or fail the
// revocation itself, which has already committed. The notifier MUST be
// safe for concurrent invocation and MUST NOT block indefinitely; it runs
// under a bounded-timeout context derived from the server's lifecycle
// context (cancelled on Server.Shutdown).
//
// When no notifier is set (the default), revocation behaviour is unchanged
// — there is no new required configuration and no behavioural difference for
// existing deployers.
type RevocationNotifier func(ctx context.Context, e RevocationEvent) error

// PrincipalSubject is an RFC 9493 `iss_sub` subject identifier: the shape a
// CAEP `session-revoked` Security Event Token names its subject with. Format
// is always "iss_sub", so the value marshals straight into a SET.
type PrincipalSubject = service.PrincipalSubject

// PrincipalRevocationEvent reports that every chain acting for one person has
// been revoked, naming the person rather than the tokens.
type PrincipalRevocationEvent struct {
	AccountID string           `json:"account_id"`
	Subject   PrincipalSubject `json:"sub_id"`
	Reason    string           `json:"reason"`
	RevokedAt time.Time        `json:"revoked_at"`
	// CredentialsRevoked and RefreshFamiliesRevoked say how much the call
	// killed. Zero for either is normal and is not an error: a person with no
	// live sessions still produces an event, so an offboarding is auditable as
	// having run rather than having been skipped.
	CredentialsRevoked     int `json:"credentials_revoked"`
	RefreshFamiliesRevoked int `json:"refresh_families_revoked"`
}

// PrincipalRevocationNotifier observes per-person revocation, so the embedding
// application can emit a CAEP `session-revoked` SET to its receivers. zeroid
// ships no transport; set one via Server.SetPrincipalRevocationNotifier.
//
// This is NOT a replacement for RevocationNotifier, and both fire. A
// subscriber maintaining a JTI deny-set wants the per-JTI stream, which fires
// once per revoked credential. A subscriber speaking CAEP wants this one,
// because a `session-revoked` SET names a subject, not a list of token
// identifiers. A deployer that wants both sets both.
//
// It fires AFTER the revocation has committed, exactly once per person per
// call, and it fires even when nothing was revoked — a person with no live
// sessions still produces an event, so an offboarding run is auditable.
//
// It does NOT fire when the revocation only partly succeeded. Saying a
// person's sessions are gone while their refresh families still live is a
// false statement that a receiver acts on, so the event waits for the
// idempotent retry to complete the revocation.
//
// Unlike RevocationNotifier this runs inline, under a bounded timeout, rather
// than on a detached goroutine: it fires once per call so it cannot burst.
// Returning an error is logged at warn level and never propagated — a failed
// fan-out must not roll back a revocation that has already committed.
type PrincipalRevocationNotifier func(ctx context.Context, e PrincipalRevocationEvent) error

// ApproverAuth says how the user resolving a CIBA request was authenticated:
// ApproverAuthSession (their own session or ID token) or
// ApproverAuthChannelAttested (an approval channel vouched for them).
//
// See internal/service/backchannel_approver.go for the canonical definitions.
type ApproverAuth = service.ApproverAuth

const (
	ApproverAuthSession         = service.ApproverAuthSession
	ApproverAuthChannelAttested = service.ApproverAuthChannelAttested
)

// ApproverIdentity is the authenticated user resolving a CIBA request. The
// deployer's authentication layer sets it on the approve/deny request context
// with WithApproverIdentity. When backchannel.require_approver_identity is
// true it is the only source of the approver; otherwise it takes precedence
// over the request body's subject_id, which must match it when both are sent.
type ApproverIdentity = service.ApproverIdentity

// ApprovalRequestView is the read-only view of a pending CIBA request handed
// to an ApproverAuthorizer.
type ApprovalRequestView = service.ApprovalRequestView

// ApproverDecision is an ApproverAuthorizer's verdict. Reason is returned to
// the caller on refusal and should name what is required (e.g. "approval
// requires role admin"). SatisfiedHint is "login_hint", "group_hint" or "".
type ApproverDecision = service.ApproverDecision

// ApproverAuthorizer decides whether an approver may resolve a CIBA request
// carrying a group_hint. Install with Server.SetApproverAuthorizer. Returning
// an error (or panicking) fails the check closed.
type ApproverAuthorizer = service.ApproverAuthorizer

// WithApproverIdentity returns ctx carrying the authenticated approver for the
// CIBA approve/deny endpoints.
func WithApproverIdentity(ctx context.Context, a ApproverIdentity) context.Context {
	return service.WithApproverIdentity(ctx, a)
}

// ApproverIdentityFromContext returns the approver set by WithApproverIdentity.
func ApproverIdentityFromContext(ctx context.Context) (ApproverIdentity, bool) {
	return service.ApproverIdentityFromContext(ctx)
}

// WithTrustedApprovalChannelWrite returns ctx marked as coming from a caller
// the deployer trusts to create and manage CIBA approval channels. Without
// the mark, admin writes that set sub_type approval_channel are refused with
// 403, as are writes that issue a credential for an approval channel (an
// identity whose sub_type is approval_channel): API keys, key rotation,
// public keys, OAuth clients bound to or named after it, and secret rotation
// for a client registered with the mark, admin credential issue and rotate,
// and deleting or revoking a client or API key registered with the mark. It
// is also required to change or delete a credential policy that a live
// approval channel depends on (the one it names, one its active API key
// names, or the tenant default when it names none). No scope makes an
// identity an approval channel, and no scope needs the mark.
// Set it in the AdminAuth layer for the most trusted caller class only.
func WithTrustedApprovalChannelWrite(ctx context.Context) context.Context {
	return service.WithTrustedApprovalChannelWrite(ctx)
}

// TrustedApprovalChannelWrite reports whether ctx carries the mark set by
// WithTrustedApprovalChannelWrite.
func TrustedApprovalChannelWrite(ctx context.Context) bool {
	return service.TrustedApprovalChannelWrite(ctx)
}

// ReservedScopeGrant and ReservedScopeAuthorizer: see Server.SetReservedScopes.
type (
	ReservedScopeGrant      = service.ReservedScopeGrant
	ReservedScopeAuthorizer = service.ReservedScopeAuthorizer
)

// ErrReservedScopeDenied is what a ReservedScopeAuthorizer wraps to refuse.
var ErrReservedScopeDenied = service.ErrReservedScopeDenied

// WithReservedScopeWrite returns ctx marked as the deployer's trusted path,
// which may write reserved scopes (Server.SetReservedScopes) onto an API key.
// Without it, a create-key request listing one is refused with 403. Set it in
// the AdminAuth layer for the most trusted caller class only.
func WithReservedScopeWrite(ctx context.Context) context.Context {
	return service.WithReservedScopeWrite(ctx)
}

// ReservedScopeWrite reports whether ctx carries WithReservedScopeWrite.
func ReservedScopeWrite(ctx context.Context) bool {
	return service.ReservedScopeWrite(ctx)
}

// CallerIdentity names the registered identity an admin request was
// authenticated as, when the caller is that identity acting as itself, and
// what the token it presented holds. See WithCallerIdentity.
//
// See internal/service/identity_tree.go for the canonical doc comment.
type CallerIdentity = service.CallerIdentity

// WithCallerIdentity returns ctx marked as an admin request made by the given
// registered identity, acting as itself. An identity registered by such a
// request (POST /identities, POST /agents/register) becomes the caller's
// child: it records the caller as parent_identity_id, takes the caller's
// owner, takes what the caller and its token hold where the request names no
// allowed_scopes or credential policy, may hold no scope, policy, trust level
// or lifetime beyond the caller's and its token's, and is deactivated whenever
// the caller is. Any other write such a request makes on the identity and
// agent registry routes is refused unless its target is the caller's own
// child, is held to the same bound, can lower but never raise that child's
// status, and can change no identity's owner or identity_type. The routes
// that manage API keys, credentials, credential policies and attestations do
// not consult the mark: do not let an identity's own token reach them. See
// docs/identity-tree.md.
//
// Set it in the AdminAuth layer, from an access token that layer verified,
// and only when the token is the identity's own, issued to it for itself (no
// act claim, not held for a person). Fill the fields from the verified
// claims: WIMSEURI from sub (or IdentityID), Scopes from scopes, and APIKeyID
// from api_key_id when present. Never derive any of them from a header or
// body field the client controls. The identity must belong to the account and
// project the request is made in; a caller from another tenant, or one that is
// not active, is refused with 403. Without the mark, registration is unchanged.
//
// Never mark a token from the service tenant (service_tokens.account_id): a
// service's token can come from a workload token good for minutes, and a child
// registered with a key would outlive it.
func WithCallerIdentity(ctx context.Context, c CallerIdentity) context.Context {
	return service.WithCallerIdentity(ctx, c)
}

// WithTrustedOwnerWrite returns ctx marked as the deployer's trusted path,
// which may change the owner_user_id of an identity registered by another
// identity. Without it, such a change is refused with 403. A request marked
// with WithCallerIdentity can change no identity's owner, with or without
// this mark. Set it in the AdminAuth layer for the most trusted caller class
// only.
func WithTrustedOwnerWrite(ctx context.Context) context.Context {
	return service.WithTrustedOwnerWrite(ctx)
}

// TrustedOwnerWrite reports whether ctx carries WithTrustedOwnerWrite.
func TrustedOwnerWrite(ctx context.Context) bool {
	return service.TrustedOwnerWrite(ctx)
}

// CallerIdentityFromContext returns the identity set by WithCallerIdentity.
func CallerIdentityFromContext(ctx context.Context) (CallerIdentity, bool) {
	return service.CallerIdentityFromContext(ctx)
}
