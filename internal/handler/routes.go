// Package handler provides HTTP handlers for the ZeroID service.
// Huma v2 is used for all standard request-response endpoints, providing automatic
// OpenAPI spec generation, RFC 9457 error responses, and declarative input validation.
// SSE streaming endpoints remain on raw chi.
package handler

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	gojson "github.com/goccy/go-json"
	"github.com/uptrace/bun"

	"sync/atomic"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth/personserver"
	"github.com/highflame-ai/zeroid/internal/attestation"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/signing"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// API holds all service dependencies and exposes Huma-compatible handler methods.
type API struct {
	// personServer backs the AAuth Person Server's decision API when it is
	// on. Set with SetPersonServer.
	personServer         *personserver.Server
	identitySvc          *service.IdentityService
	credSvc              *service.CredentialService
	credentialPolicySvc  *service.CredentialPolicyService
	attestationSvc       *service.AttestationService
	attestationPolicySvc *attestation.PolicyService
	proofSvc             *service.ProofService
	oauthSvc             *service.OAuthService
	oauthClientSvc       *service.OAuthClientService
	signalSvc            *service.SignalService
	apiKeySvc            *service.APIKeyService
	agentSvc             *service.AgentService
	auditSvc             *service.AuditService
	backchannelSvc       *service.BackchannelService
	dpopVerifier         *dpop.Verifier
	delegationSvc        *service.DelegationService
	jwksSvc              *signing.JWKSService
	signingCredSvc       *service.SigningCredentialService
	// tenantSettingsSvc backs the per-tenant settings routes (the token
	// profile). Set with SetTenantSettingsService; the routes are registered
	// only when it is non-nil.
	tenantSettingsSvc *service.TenantSettingsService
	// ssfReceiver backs the SSF push route. Set with SetSSFReceiver; the route
	// is registered only when it is non-nil, so a deployment that trusts no
	// external person issuers exposes no receiver at all.
	ssfReceiver *service.SSFReceiver
	// statusListSvc backs the OAuth Token Status List. Set with
	// SetStatusListService; the route is registered only when it is non-nil, so
	// a deployment that publishes no list answers nothing at its URL.
	statusListSvc *service.StatusListService
	// externalIssuerSvc backs /external-issuers. Set with
	// SetExternalIssuerService; the routes are registered only when non-nil.
	externalIssuerSvc *service.ExternalIssuerService
	// cimdAdmissionSvc backs /cimd-admission and the per-account check that
	// /oauth2/authorize runs after sign-in for a CIMD client. Set with
	// SetCIMDAdmissionService; the routes are registered only when non-nil,
	// and a nil service admits every client.
	cimdAdmissionSvc *service.CIMDAdmissionService
	// cimdDeploymentRestricted reports whether cimd.allowed_domains names any
	// host. Shown beside the account's policy; enforcement is CIMDService's.
	cimdDeploymentRestricted bool
	db                       *bun.DB
	issuer                   string
	startTime                time.Time

	// cimdEnabled advertises CIMD support in the OAuth 2.0 Authorization Server
	// Metadata document (client_id_metadata_document_supported). Set via
	// SetCIMDEnabled after construction; defaults false so a build that doesn't
	// wire CIMD doesn't advertise it.
	cimdEnabled bool

	// dpopRequired makes a valid DPoP proof mandatory on every /oauth2/token
	// issuance (token.require_dpop). Atomic because tests toggle it while the
	// server is handling requests; defaults false (Bearer fallback stands).
	dpopRequired atomic.Bool

	// registrationEndpoint, when non-nil and non-empty, replaces
	// {issuer}/oauth2/register as the advertised registration_endpoint in AS
	// metadata (token.registration_endpoint). Validated by the caller; atomic
	// for the same reason as dpopRequired.
	registrationEndpoint atomic.Pointer[string]
	// authorizationCodeAvailable reports whether /oauth2/authorize can
	// actually serve a request — i.e. whether the deployer registered any
	// PrincipalResolver. A PREDICATE, not a snapshot: resolvers may be
	// registered after NewServer and before Start, so a bool captured at
	// construction time would be wrong. Nil means "assume available"
	// (embedders that never call the setter keep the old behaviour).
	authorizationCodeAvailable func() bool

	// interactiveLoginURL returns where to send a user agent when a resolver
	// reports ErrPrincipalInteractionRequired. Nil means the deployment has no
	// login surface, in which case that sentinel degrades to access_denied — a
	// resolver cannot conjure a surface that does not exist.
	//
	// A func rather than a string so the target can vary per request (tenant,
	// client, locale) without the resolver having to construct redirects itself.
	interactiveLoginURL func(*service.AuthorizeRequest) string

	// interactiveLoginPassthrough returns the embedder's allowlist of extra
	// authorize query parameters copied verbatim into return_to (see
	// interactive_passthrough.go). Nil, or an empty list, copies nothing. A
	// func so the server can change the list after construction.
	interactiveLoginPassthrough func() []string

	// resolvePrincipal walks the PrincipalResolver chain registered on
	// the top-level Server. Wired unconditionally by Server.NewServer via
	// SetPrincipalResolverFunc, which passes a BOUND METHOD — so this is
	// never nil, even with an empty registry. An empty chain surfaces as
	// ErrNoResolversRegistered from the call, which the /oauth2/authorize
	// handler maps to 503.
	//
	// It therefore cannot be used to test whether the deployment has any
	// resolvers; that is what authorizationCodeAvailable is for.
	resolvePrincipal PrincipalResolverFunc
}

// PrincipalResolverFunc is the chain-walker function the /oauth2/authorize
// handler calls to resolve the caller's tenant + user context. Returns
// the resolved principal, the name of the resolver that produced it
// (for log attribution), and any error.
//
// The function lives here (handler package) rather than in service or
// the top-level zeroid package so handler can hold it as a field without
// pulling in the resolver-registry mutex. Server constructs an instance
// bound to its own registry and hands it to API at construction time.
type PrincipalResolverFunc func(ctx context.Context, req *service.AuthorizeRequest) (*service.Principal, string, error)

// NewAPI creates a new API with all service dependencies.
func NewAPI(
	identitySvc *service.IdentityService,
	credSvc *service.CredentialService,
	credentialPolicySvc *service.CredentialPolicyService,
	attestationSvc *service.AttestationService,
	attestationPolicySvc *attestation.PolicyService,
	proofSvc *service.ProofService,
	oauthSvc *service.OAuthService,
	oauthClientSvc *service.OAuthClientService,
	signalSvc *service.SignalService,
	apiKeySvc *service.APIKeyService,
	agentSvc *service.AgentService,
	auditSvc *service.AuditService,
	backchannelSvc *service.BackchannelService,
	dpopVerifier *dpop.Verifier,
	delegationSvc *service.DelegationService,
	jwksSvc *signing.JWKSService,
	signingCredSvc *service.SigningCredentialService,
	db *bun.DB,
	issuer string,
) *API {
	return &API{
		identitySvc:          identitySvc,
		credSvc:              credSvc,
		credentialPolicySvc:  credentialPolicySvc,
		attestationSvc:       attestationSvc,
		attestationPolicySvc: attestationPolicySvc,
		proofSvc:             proofSvc,
		oauthSvc:             oauthSvc,
		oauthClientSvc:       oauthClientSvc,
		signalSvc:            signalSvc,
		apiKeySvc:            apiKeySvc,
		agentSvc:             agentSvc,
		auditSvc:             auditSvc,
		backchannelSvc:       backchannelSvc,
		dpopVerifier:         dpopVerifier,
		delegationSvc:        delegationSvc,
		jwksSvc:              jwksSvc,
		signingCredSvc:       signingCredSvc,
		db:                   db,
		issuer:               issuer,
		startTime:            time.Now(),
	}
}

// NewHumaAPI creates a Huma API on the given chi router with goccy/go-json codec.
func NewHumaAPI(router chi.Router) huma.API {
	return humachi.New(router, zeroidHumaConfig())
}

// NewHumaAPISpecless creates a huma API that does NOT register the OpenAPI /
// docs / schemas routes. Use it for a secondary route group mounted on a router
// that already serves the canonical spec (e.g. the public agent self-service
// group sits on the same root router as RegisterPublic). Without this, the
// secondary instance's /openapi.json would shadow the canonical one
// (chi last-registration wins), dropping the public OAuth paths from the spec.
// Routes registered here are documented via the service contract + capability
// spec rather than this instance's (absent) spec.
func NewHumaAPISpecless(router chi.Router) huma.API {
	config := zeroidHumaConfig()
	config.OpenAPIPath = ""
	config.DocsPath = ""
	config.SchemasPath = ""
	// DefaultConfig installs the $schema link transformer via a create hook
	// keyed to SchemasPath; with no schemas route those links would 404 in
	// every response body. Drop the hook so specless responses carry no
	// $schema field at all.
	config.CreateHooks = nil
	return humachi.New(router, config)
}

// NewHumaAPIAdmin creates the admin group's huma API with its spec, docs and
// schemas under /admin/* (relative to wherever the group is mounted). The
// admin group shares the router root with the public API by default, so it
// cannot reuse the canonical /openapi.json — chi last-registration wins and
// the shadow would drop the public OAuth paths from the served spec. Distinct
// paths keep the ~70 admin operations documented (GET /admin/openapi.json,
// /admin/docs) and keep response $schema links resolvable (/admin/schemas/*),
// in both root-mounted and prefixed deployments.
func NewHumaAPIAdmin(router chi.Router) huma.API {
	config := zeroidHumaConfig()
	config.OpenAPIPath = "/admin/openapi"
	config.DocsPath = "/admin/docs"
	config.SchemasPath = "/admin/schemas"
	return humachi.New(router, config)
}

func zeroidHumaConfig() huma.Config {
	config := huma.DefaultConfig("ZeroID", "1.0.0")
	config.Info.Description = "Non-Human Identity (NHI) management — agent authentication, credential lifecycle, and delegation."

	// Override JSON format with goccy/go-json for 2-3x faster serialization.
	config.Formats["application/json"] = huma.Format{
		Marshal: func(w io.Writer, v any) error {
			return gojson.NewEncoder(w).Encode(v)
		},
		Unmarshal: func(data []byte, v any) error {
			return gojson.Unmarshal(data, v)
		},
	}

	// Huma's schema validator echoes the offending request body back in
	// ErrorDetail.Value on every failure path (unexpected property, missing
	// required field, etc.) — see danielgtaylor/huma/v2 validate.go, the
	// res.Add(path, m, ...) calls pass the whole parent object, not just the
	// field in question. On the credential-bearing OAuth endpoints that
	// reflects the caller's token/secret straight into the response (and
	// anything downstream that logs it). Redact it there; leave it intact
	// elsewhere, where echoing the bad value back is legitimate debugging aid.
	config.Transformers = append(config.Transformers, redactErrorValues(
		"/oauth2/token",
		"/oauth2/token/introspect",
		"/oauth2/token/revoke",
		"/oauth2/bc-authorize",
		"/external-issuers/{id}/verify-id-token",       // the body carries a person's ID token
		"/external-issuers/{id}/verify-workload-token", // the body carries a workload token
	))

	return config
}

// redactErrorValues returns a huma.Transformer that blanks every
// huma.ErrorDetail.Value on responses to the given paths, so validation
// failures never echo submitted credential material back to the caller (or
// into anything that logs the response body).
func redactErrorValues(paths ...string) huma.Transformer {
	redact := make(map[string]bool, len(paths))
	for _, p := range paths {
		redact[p] = true
	}
	return func(ctx huma.Context, status string, v any) (any, error) {
		if !redact[ctx.Operation().Path] {
			return v, nil
		}
		if em, ok := v.(*huma.ErrorModel); ok {
			for _, detail := range em.Errors {
				if detail != nil && detail.Value != nil {
					detail.Value = "[redacted]"
				}
			}
		}
		return v, nil
	}
}

// prmURL returns the absolute URL of this server's RFC 9728 Protected
// Resource Metadata document. Centralized so the value emitted in
// WWW-Authenticate breadcrumbs (RFC 9728 §5.1) stays in lockstep with the
// PRM endpoint's registered path.
func (a *API) prmURL() string {
	return a.issuer + "/.well-known/oauth-protected-resource"
}

// RegisterPublic registers endpoints that require no authentication:
// health, well-known, OAuth2 endpoints (token, revoke), and forward-auth verify.
// The /oauth2/register endpoints (RFC 7591/7592) live here too — they enforce
// their own intrinsic auth (initial-access-token or registration_access_token)
// per request, so they are not gated by the admin middleware.
func (a *API) RegisterPublic(api huma.API, router chi.Router) {
	a.registerHealthRoutes(api)
	a.registerWellKnownRoutes(api)
	a.registerSigningJWKSRoute(api)
	a.registerOAuthRoutes(api)
	a.registerDynamicRegistrationRoutes(api)
	a.registerAuthVerifyRoute(router)
	a.registerAuthorizeRoute(router)
	a.registerSSFRoute(api)
	a.registerStatusListRoute(router)
}

// registerSSFRoute registers the RFC 8935 push endpoint, and only when a
// receiver is installed. A deployment that trusts no external person issuers
// exposes nothing.
func (a *API) registerSSFRoute(api huma.API) {
	if a.ssfReceiver == nil {
		return
	}

	huma.Register(api, huma.Operation{
		OperationID:   "ssf-push",
		Method:        http.MethodPost,
		Path:          "/ssf/events",
		DefaultStatus: http.StatusAccepted,
		Summary:       "Receive a Security Event Token from a trusted identity provider",
		Description: "RFC 8935 push delivery. The body is a compact-serialized Security Event Token " +
			"(application/secevent+jwt), not JSON. A CAEP session-revoked or RISC account-disabled event " +
			"revokes every chain acting for the named person, in every account whose trusted issuer row " +
			"both names this issuer and accepts this SET's audience. " +
			"Authentication is the SET's own signature, verified against the issuer row's JWKS: there is " +
			"no shared secret, because the signature is what makes the event trustworthy. " +
			"Answers 202 when accepted (including a valid SET with no event this receiver acts on), " +
			"400 when malformed, 401 when no trusted row verifies it, and 500 when the signal was good " +
			"but could not be fully applied, which the transmitter should retry: the operation is idempotent.",
		Tags: []string{"SSF"},
	}, a.ssfPushOp)
}

// SetPrincipalResolverFunc wires the PrincipalResolver chain walker
// from the top-level Server into this API. Called by Server.NewServer
// once after API construction; not part of the public deployer API
// (deployers call Server.RegisterPrincipalResolver instead, which
// updates the registry that this function reads from).
func (a *API) SetPrincipalResolverFunc(fn PrincipalResolverFunc) {
	a.resolvePrincipal = fn
}

// SetDPoPRequired toggles mandatory DPoP on /oauth2/token (token.require_dpop):
// when true, issuance without a valid proof is refused with invalid_dpop_proof
// and the AS metadata advertises dpop_bound_access_tokens_required: true.
// Safe to call at runtime.
func (a *API) SetDPoPRequired(required bool) {
	a.dpopRequired.Store(required)
}

// SetRegistrationEndpoint sets the registration_endpoint advertised in AS
// metadata. Empty restores the default, {issuer}/oauth2/register. The value is
// published verbatim; validation is the caller's job (Server does it). Safe to
// call at runtime.
func (a *API) SetRegistrationEndpoint(endpoint string) {
	a.registrationEndpoint.Store(&endpoint)
}

// advertisedRegistrationEndpoint is the registration_endpoint value for AS
// metadata: the configured override when one is set, else ZeroID's own.
func (a *API) advertisedRegistrationEndpoint() string {
	if p := a.registrationEndpoint.Load(); p != nil && *p != "" {
		return *p
	}

	return a.issuer + "/oauth2/register"
}

// SetCIMDEnabled records whether CIMD (Client ID Metadata Documents) resolution
// is active on this deployment, so the OAuth 2.0 Authorization Server Metadata
// document advertises client_id_metadata_document_supported accordingly. Called
// by Server.NewServer from cfg.CIMD.Enabled.
func (a *API) SetCIMDEnabled(enabled bool) {
	a.cimdEnabled = enabled
}

// refusesRedirectTo reports whether this deployment declines to send a user
// agent somewhere on behalf of client. The single predicate behind the §4.1.2.1
// carve-out (redirectAuthorizeError, used by failAuthorize and denyAuthorize)
// and redirectToInteractiveLogin's refusal, so they cannot drift.
//
// It used to add a second gate for self-asserted clients: a remote https
// redirect_uri was refused unless cimd.allowed_domains named the publisher.
// That inverted the meaning of an empty allow-list. Everywhere else, empty is
// the OPEN-ecosystem default — any public https host may publish, and the
// documented contract is that an operator sets a list to close the ecosystem,
// not to open it. Here alone, empty was the most restrictive setting, and
// setting a list was what unlocked the flow.
//
// The effect was a deployment where a desktop or CLI client worked and a hosted
// one could not reach the consent screen at all, failing with "interactive
// authentication required but unavailable" — an error naming the login surface
// rather than the allow-list that actually refused the hop. Loopback callbacks
// were exempt, so the shape that most CIMD clients have hid it.
//
// cimd.allowed_domains is now enforced in ONE place: document resolution. A
// host that is not listed never resolves, so a client that reached this point
// has already been admitted by whatever policy the deployer set. Gating the
// redirect again asked the same question twice and answered it differently.
//
// What this gives up, stated plainly: with an empty allow-list, an
// unauthenticated caller can make /oauth2/authorize emit a §4.1.2.1 error
// redirect to a host they chose by publishing a document that names it. That is
// the open-redirect surface an open ecosystem has. A deployer who does not want
// it sets cimd.allowed_domains, which is the lever that was always meant to
// close the ecosystem.
func (a *API) refusesRedirectTo(client *domain.OAuthClient, _ string) bool {
	// A nil client refuses. Both callers happen to check that themselves, but a
	// security predicate answering "go ahead" where there is no client to
	// reason about is the wrong default to leave lying around for the third.
	return client == nil
}

// SetAuthorizationCodeAvailable records a predicate reporting whether
// /oauth2/authorize can serve a request on this deployment.
//
// AS metadata is a promise. ZeroID previously advertised
// authorization_code and client_id_metadata_document_supported
// unconditionally while /oauth2/authorize answered 503 for every
// deployment that registered no PrincipalResolver — and an MCP client
// that believed the metadata skipped CIMD and fell back to dynamic client
// registration (#263). Discovery must not name a flow the endpoint cannot
// complete.
//
// The predicate gates the endpoint as well as the document: authorizeHandler
// answers 503 when it reports false, on both GET and POST. Editing only the
// metadata would leave a deployer who turned the flow off still serving it.
//
// A predicate rather than a bool because RegisterPrincipalResolver is
// documented as safe to call after NewServer.
func (a *API) SetAuthorizationCodeAvailable(fn func() bool) {
	a.authorizationCodeAvailable = fn
}

// canServeAuthorizationCode reports the predicate's answer, defaulting to
// true when no predicate was set.
func (a *API) canServeAuthorizationCode() bool {
	return a.authorizationCodeAvailable == nil || a.authorizationCodeAvailable()
}

// SetInteractiveLoginURL records where to send a user agent when a
// PrincipalResolver reports ErrPrincipalInteractionRequired. See
// Server.SetInteractiveLoginURL for the contract.
func (a *API) SetInteractiveLoginURL(fn func(*service.AuthorizeRequest) string) {
	a.interactiveLoginURL = fn
}

// SetInteractiveLoginPassthroughParams records the source of the allowlist of
// extra authorize parameters preserved into return_to. See
// Server.SetInteractiveLoginPassthroughParams for the contract; the names it
// returns must already have passed ValidateInteractiveLoginPassthroughParams.
func (a *API) SetInteractiveLoginPassthroughParams(fn func() []string) {
	a.interactiveLoginPassthrough = fn
}

// SetTenantSettingsService wires the per-tenant settings routes. Kept as a
// setter, like the other optional wiring here, so NewAPI's signature does not
// grow for every new admin surface.
func (a *API) SetTenantSettingsService(svc *service.TenantSettingsService) {
	a.tenantSettingsSvc = svc
}

// SetSSFReceiver installs the Shared Signals receiver. Without it, the push
// route is not registered.
func (a *API) SetSSFReceiver(r *service.SSFReceiver) {
	a.ssfReceiver = r
}

// SetStatusListService installs the OAuth Token Status List. Without it, the
// list route is not registered.
func (a *API) SetStatusListService(svc *service.StatusListService) {
	a.statusListSvc = svc
}

// RegisterAdmin registers admin/management endpoints:
// identities, credentials, policies, attestation, signals, oauth clients, proof verify.
// These run on the admin port which is protected at the network layer.
func (a *API) RegisterAdmin(api huma.API, router chi.Router) {
	a.registerIdentityRoutes(api)
	a.registerCredentialPolicyRoutes(api)
	a.registerCredentialRoutes(api)
	a.registerAttestationRoutes(api)
	a.registerAttestationPolicyRoutes(api)
	if a.tenantSettingsSvc != nil {
		a.registerTenantSettingsRoutes(api)
	}
	a.registerOAuthClientRoutes(api)
	a.registerIdentityOAuthClientRoutes(api)
	a.registerAPIKeyRoutes(api)
	a.registerAgentRoutes(api)
	a.registerSignalRoutes(api, router)
	a.registerProofVerifyRoute(api)
	a.registerAuditRoutes(api)
	a.registerBackchannelAdminRoutes(api)
	a.registerExpiringSoonRoute(api)
	a.registerSigningCredentialRoutes(api)
	a.registerDelegationRoutes(api)
	a.registerObservedResourceRoutes(api)
	if a.externalIssuerSvc != nil {
		a.registerExternalIssuerRoutes(api)
	}
	if a.personServer != nil {
		a.registerAAuthPersonServerRoutes(api)
	}
	if a.cimdAdmissionSvc != nil {
		a.registerCIMDAdmissionRoutes(api)
	}
}

// RegisterAgentAuth registers endpoints requiring agent-auth middleware (proof generation).
// These run on the admin port behind an additional agent JWT verification layer.
func (a *API) RegisterAgentAuth(api huma.API) {
	a.registerProofGenerateRoute(api)
}

// RegisterAgentSelfService registers endpoints an agent calls with its OWN
// access token (agent-auth middleware) rather than the internal service secret.
// Unlike RegisterAgentAuth (proof generation), these are meant to be mounted on
// the PUBLIC router so they are reachable on the public ingress — the deployer
// wraps them in AgentAuthMiddleware, and tenant/identity come from token claims.
func (a *API) RegisterAgentSelfService(api huma.API) {
	a.registerAgentSelfServiceRoute(api)
}
