package zeroid

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	gojson "github.com/goccy/go-json"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/dpop"

	"github.com/highflame-ai/zeroid/internal/aauth/agentprovider"
	"github.com/highflame-ai/zeroid/internal/aauth/personserver"
	"github.com/highflame-ai/zeroid/internal/attestation"
	"github.com/highflame-ai/zeroid/internal/database"
	"github.com/highflame-ai/zeroid/internal/handler"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/signing"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
	"github.com/highflame-ai/zeroid/internal/telemetry"
	"github.com/highflame-ai/zeroid/internal/worker"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

// middlewareHolder stores optional middleware in a thread-safe way.
// The middleware closure is registered at router-build time; the actual
// functions are set later (before Start) via a setter method.
//
// fns is a slice, not a single slot, so Server.Use can APPEND. A single slot
// meant a second Use call silently discarded the first — see Server.Use.
// adminAuthState still only ever holds one entry, set through fn().
type middlewareHolder struct {
	mu  sync.RWMutex
	fns []func(http.Handler) http.Handler
	// composed is fns wrapped into a single middleware, rebuilt whenever fns
	// changes. Cached rather than composed per call because chain() runs on EVERY
	// request through EVERY route: composing there cost a slice copy plus a
	// closure allocation per request, which the previous single-slot read did not.
	// nil when fns is empty, so the router closure can skip the wrap entirely.
	composed func(http.Handler) http.Handler
}

// rebuildLocked recomputes composed. Caller must hold the write lock.
//
// Wraps in reverse so fns[0] ends up OUTERMOST, matching chi and net/http:
// middleware runs in registration order, and one that annotates context has to
// run before one that reads it.
func (h *middlewareHolder) rebuildLocked() {
	if len(h.fns) == 0 {
		h.composed = nil

		return
	}

	fns := make([]func(http.Handler) http.Handler, len(h.fns))
	copy(fns, h.fns)

	h.composed = func(next http.Handler) http.Handler {
		wrapped := next
		for i := len(fns) - 1; i >= 0; i-- {
			wrapped = fns[i](wrapped)
		}

		return wrapped
	}
}

// fn returns the single registered middleware, or nil. For holders that only
// ever carry one (adminAuthState), which is set by replacing the slice.
func (h *middlewareHolder) fn() func(http.Handler) http.Handler {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if len(h.fns) == 0 {
		return nil
	}

	return h.fns[0]
}

// chain returns the registered middleware composed so the FIRST registered is
// outermost, matching chi and net/http convention. Nil when none are set.
//
// Read-only and allocation-free: it hands back the cached composition. Use is
// documented as callable after NewServer, so the cache is rebuilt on mutation
// rather than assumed immutable.
func (h *middlewareHolder) chain() func(http.Handler) http.Handler {
	h.mu.RLock()
	defer h.mu.RUnlock()

	return h.composed
}

// Server is the main ZeroID server.
//
// Single port, two route groups:
//   - Public routes (/oauth2/*, /.well-known/*, /health, /ready): No authentication.
//     These are the token endpoints agents and SDKs call directly.
//   - Admin routes ({AdminPathPrefix}/*): Identity management, credential policies,
//     attestation, signals. AdminPathPrefix defaults to "" (router root) for standalone
//     deployments. No built-in auth by default — protect at the network layer
//     or use the AdminAuth hook.
type Server struct {
	cfg    Config
	db     *bun.DB
	router chi.Router
	http   *http.Server

	// Services
	identitySvc         *service.IdentityService
	credentialSvc       *service.CredentialService
	reservedScopes      *service.ReservedScopes
	credentialPolicySvc *service.CredentialPolicyService
	attestationSvc      *service.AttestationService
	apiHandler          *handler.API
	proofSvc            *service.ProofService
	oauthSvc            *service.OAuthService
	oauthClientSvc      *service.OAuthClientService
	signalSvc           *service.SignalService
	apiKeySvc           *service.APIKeyService
	agentSvc            *service.AgentService
	backchannelSvc      *service.BackchannelService
	jwksSvc             *signing.JWKSService
	refreshTokenSvc     *service.RefreshTokenService

	// External OIDC IdP federation (issue #88). Holds a JWKS client per
	// configured trusted upstream issuer. Nil when no external_issuers are
	// configured.
	externalIssuerRegistry *service.ExternalIssuerRegistry

	// clientJWKSCache holds a live JWKS client per registered client `jwks_uri`
	// (RFC 7523 §2.2 private_key_jwt). Each cached entry owns a background
	// refresh goroutine, so it must be closed on shutdown or those goroutines
	// outlive the HTTP listener.
	clientJWKSCache *service.ClientJWKSCache

	// revocationDispatcher fans out RevocationEvents
	// to the deployer-supplied RevocationNotifier. Shared by credentialSvc and
	// refreshTokenSvc so SetRevocationNotifier wires every revocation path.
	revocationDispatcher *service.RevocationDispatcher

	// Cleanup
	cleanupWorker *worker.CleanupWorker
	workerCancel  context.CancelFunc
	// aauthProvider is the AAuth Agent Provider when aauth.agent_provider.enabled; Start
	// runs its person-server revocation worker.
	aauthProvider *agentprovider.Server
	personServer  *personserver.Server

	// Extensibility
	mu                 sync.RWMutex
	claimsEnrichers    []ClaimsEnricher
	principalResolvers []namedPrincipalResolver

	// authzCodeAvailable is the deployer's override for whether
	// /oauth2/authorize can complete an authorization_code flow. nil means
	// "use the built-in guess". See SetAuthorizationCodeAvailable.
	authzCodeAvailable func() bool
	// interactiveLoginURL is the deployer's login surface for resolvers that
	// report ErrPrincipalInteractionRequired. nil means "no surface", which
	// degrades that sentinel to access_denied. See SetInteractiveLoginURL.
	interactiveLoginURL func(*AuthorizeRequest) string
	// interactiveLoginPassthrough is the validated allowlist of extra
	// authorize parameters preserved into return_to. See
	// SetInteractiveLoginPassthroughParams.
	interactiveLoginPassthrough []string
	adminAuthState              *middlewareHolder
	globalMWState               *middlewareHolder
}

// namedPrincipalResolver pairs a registered PrincipalResolver with the
// deployer-supplied name used in /oauth2/authorize logs and metrics.
// Stored in registration order so the chain walk is deterministic.
type namedPrincipalResolver struct {
	name string
	fn   PrincipalResolver
}

// ServerOption configures NewServer. Provided for narrow build-time
// concerns that can't reasonably be expressed in Config (e.g. injecting a
// custom HTTP client into the external-issuer JWKS fetch path for tests).
type ServerOption func(*serverOptions)

// serverOptions is the internal accumulator behind ServerOption.
type serverOptions struct {
	externalIssuerJWKSOpts   []jwks.Option
	externalIssuerHTTPClient *http.Client
	aauthRevocationClient    *http.Client
	aauthKeySetRefetch       time.Duration
	cimdHTTPClient           *http.Client
}

// WithExternalIssuerJWKSOption forwards a pkg/jwks option to the
// external-issuer registry built inside NewServer. Intended primarily for
// tests that need to bypass TLS verification when pointing the registry at
// a fake JWKS server (httptest.NewTLSServer); production deployers should
// not need this.
func WithExternalIssuerJWKSOption(opt jwks.Option) ServerOption {
	return func(o *serverOptions) {
		o.externalIssuerJWKSOpts = append(o.externalIssuerJWKSOpts, opt)
	}
}

// WithExternalIssuerHTTPClient replaces the HTTP client used for issuer rows
// (federation.issuer_store=db): their JWKS fetches and the admin JWKS probe.
// For tests against httptest.NewTLSServer. SUPPLYING ONE REPLACES THE SSRF
// GUARD; federation.allow_private_endpoints is the supported relaxation.
func WithExternalIssuerHTTPClient(c *http.Client) ServerOption {
	return func(o *serverOptions) {
		o.externalIssuerHTTPClient = c
	}
}

// WithAAuthRevocationHTTPClient replaces the HTTP client the AAuth Agent
// Provider uses to revoke agent tokens at person servers (reading each one's
// metadata for its revocation_endpoint, then posting the revocation), whose
// URLs come from credential policies and the person servers' own metadata.
// For tests against httptest.NewTLSServer. SUPPLYING ONE REPLACES THE SSRF
// GUARD; federation.allow_private_endpoints is the supported relaxation.
func WithAAuthRevocationHTTPClient(c *http.Client) ServerOption {
	return func(o *serverOptions) {
		o.aauthRevocationClient = c
	}
}

// WithAAuthKeySetRefetchInterval lowers the least time between two fetches
// of one resource's key set at the AAuth Person Server (a minute, as AAuth
// 1.0 requires). For tests that rotate a resource's keys within seconds;
// production deployers should not need this.
func WithAAuthKeySetRefetchInterval(d time.Duration) ServerOption {
	return func(o *serverOptions) {
		o.aauthKeySetRefetch = d
	}
}

// WithCIMDHTTPClient replaces the HTTP client the CIMD metadata-document
// fetcher uses. Sibling of WithExternalIssuerJWKSOption and intended for the
// same narrow reason: a test publishing documents on httptest.NewTLSServer
// needs a client that trusts that server's self-signed cert, which no Config
// field can express. Production deployers should not need this.
//
// SUPPLYING ONE REPLACES THE SSRF GUARD, which is the whole point and also the
// hazard: the default client refuses a client_id URL resolving to a private,
// loopback, link-local, multicast, CGN or unspecified address, and CIMD fetches
// request-supplied URLs. Anything passed here is trusted to make that decision
// itself. cimd.allow_private_metadata_endpoints is the supported way to relax
// the guard without also replacing it.
func WithCIMDHTTPClient(c *http.Client) ServerOption {
	return func(o *serverOptions) {
		o.cimdHTTPClient = c
	}
}

// NewServer initializes all ZeroID subsystems: database, migrations, signing keys,
// repositories, services, handlers, and the HTTP router.
func NewServer(cfg Config, opts ...ServerOption) (*Server, error) {
	options := serverOptions{}
	for _, opt := range opts {
		opt(&options)
	}

	initLogging(cfg.Logging.Level)

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	log.Info().Msg("Initializing ZeroID server")

	if err := checkFIPS(); err != nil {
		return nil, err
	}

	// Initialize OpenTelemetry.
	if err := telemetry.Init(telemetry.Config{
		Enabled:      cfg.Telemetry.Enabled,
		ServiceName:  cfg.Telemetry.ServiceName,
		SamplingRate: cfg.Telemetry.SamplingRate,
	}); err != nil {
		log.Warn().Err(err).Msg("Failed to initialize telemetry — continuing without observability")
	}

	// Initialize database.
	db, err := initDatabase(cfg.Database.URL, cfg.Database.MaxOpenConns, cfg.Database.MaxIdleConns)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize database: %w", err)
	}

	// Run migrations unless the deployer has opted out.
	autoMigrate := cfg.Database.AutoMigrate == nil || *cfg.Database.AutoMigrate
	if autoMigrate {
		if err := database.RunMigrations(db); err != nil {
			return nil, fmt.Errorf("failed to run database migrations: %w", err)
		}
	} else {
		log.Info().Msg("Auto-migrate disabled — deployer manages schema migrations")
	}

	jwksSvc, err := newJWKSService(cfg.Keys)
	if err != nil {
		return nil, err
	}

	// Initialize repositories.
	identityRepo := postgres.NewIdentityRepository(db)
	credentialRepo := postgres.NewCredentialRepository(db)
	attestationRepo := postgres.NewAttestationRepository(db)
	attestationPolicyRepo := postgres.NewAttestationPolicyRepository(db)
	signalRepo := postgres.NewSignalRepository(db)
	proofRepo := postgres.NewProofRepository(db)
	oauthClientRepo := postgres.NewOAuthClientRepository(db)
	credentialPolicyRepo := postgres.NewCredentialPolicyRepository(db)
	apiKeyRepo := postgres.NewAPIKeyRepository(db)
	refreshTokenRepo := postgres.NewRefreshTokenRepository(db)
	authCodeRepo := postgres.NewAuthCodeRepository(db)
	auditRepo := postgres.NewAuditLogRepository(db)
	backchannelRepo := postgres.NewBackchannelRequestRepository(db)
	// Validate() already rejected a malformed value.
	if d, err := cfg.Backchannel.resolvedRetention(); err == nil {
		backchannelRepo.SetResolvedRetention(d)
	}
	signingCredRepo := postgres.NewSigningCredentialRepository(db)
	delegationRepo := postgres.NewDelegationRepository(db)
	tenantSettingsRepo := postgres.NewTenantSettingsRepository(db)

	// Build the attestation verifier registry. Real verifiers are wired
	// first (OIDC today). Dev stubs cover image_hash and TPM only — those
	// proof types have no real verifier yet, so the stub is the only way
	// to exercise demo flows that submit them. Production deployments
	// leave AllowUnsafeDevStub off and those proof types stay unimplemented.
	attestationVerifiers := attestation.NewRegistry()
	attestationVerifiers.Register(attestation.NewOIDCVerifier(nil).SetAllowPrivate(cfg.Attestation.AllowPrivateIssuerEndpoints))
	if cfg.Attestation.AllowUnsafeDevStub {
		log.Warn().Msg("ATTESTATION: AllowUnsafeDevStub is enabled — any submitted proof will verify. DO NOT enable in production.")
		attestationVerifiers.Register(attestation.NewDevStubVerifier(domain.ProofTypeImageHash))
		attestationVerifiers.Register(attestation.NewDevStubVerifier(domain.ProofTypeTPM))
	}
	log.Info().
		Interface("proof_types", attestationVerifiers.ProofTypes()).
		Msg("Attestation verifiers registered")

	// Initialize services.
	// Construction order matters because identitySvc now depends on
	// credentialSvc and signalSvc so it can sweep linked API keys, revoke
	// active credentials, and emit a retirement signal on any status
	// transition into deactivated. credentialPolicySvc has no service
	// dependencies and goes first; credentialSvc and signalSvc depend only
	// on repos; then identitySvc; then attestationSvc / apiKeySvc which
	// need identitySvc; then oauthSvc / agentSvc last. auditSvc is
	// dependency-free and sits alongside credentialPolicySvc at the top.
	auditSvc := service.NewAuditService(auditRepo)
	credentialPolicySvc := service.NewCredentialPolicyService(credentialPolicyRepo)
	tenantSettingsSvc := service.NewTenantSettingsService(tenantSettingsRepo)
	credentialSvc := service.NewCredentialService(credentialRepo, jwksSvc, credentialPolicySvc, attestationRepo, cfg.Token.Issuer, cfg.Token.DefaultTTL, cfg.Token.MaxTTL, cfg.Token.AuditRetentionDays)
	// The OAuth Token Status List: a signed bit array a resource server polls
	// instead of calling introspection on every request. Off unless configured.
	// When it is on, every access token minted afterwards names its bit
	// position in the list, and the list is published at status_list.uri.
	statusListSvc := service.NewStatusListService(
		credentialRepo,
		jwksSvc,
		cfg.Token.Issuer,
		cfg.StatusList.ResolvedURI(cfg.Token.Issuer),
		time.Duration(cfg.StatusList.TTLSeconds)*time.Second,
		cfg.StatusList.ResolvedReserve(),
	)
	if cfg.StatusList.Enabled {
		credentialSvc.SetStatusList(credentialRepo, statusListSvc.URI())
	}
	// Per-principal revocation must kill refresh families as well as access
	// tokens. Without this, revoking everything acting for a person leaves the
	// refresh families alive, the client refreshes, and the offboarding reports
	// success while the chains keep running.
	credentialSvc.SetPrincipalRefreshRevoker(refreshTokenRepo)
	// Setting the token profile revokes the long-lived user-subject tokens the
	// rfc8693 shape does not keep (D14), so the settings service needs the
	// credential service. Issuance no longer reads the profile: with the legacy
	// profile retired there is only one claim shape.
	tenantSettingsSvc.SetCredentialService(credentialSvc)
	// The stricter scope rules' mode. Validate() already rejected an unknown
	// value; empty is off.
	scopeRulesMode, err := service.ParseScopeRulesMode(cfg.Token.ScopeRules)
	if err != nil {
		return nil, fmt.Errorf("token.scope_rules: %w", err)
	}
	if err := credentialSvc.SetScopeRulesMode(scopeRulesMode); err != nil {
		return nil, fmt.Errorf("token.scope_rules: %w", err)
	}
	signalSvc := service.NewSignalService(signalRepo, credentialSvc, identityRepo)
	signingCredSvc := service.NewSigningCredentialService(
		signingCredRepo,
		cfg.SigningCreds.MaxTTLSeconds,
		cfg.SigningCreds.AuditRetentionDays,
		cfg.SigningCreds.AllowedPurposes,
		cfg.SigningCreds.JWKSPurpose,
		cfg.SigningCreds.WellKnownJWKSName,
	)
	identitySvc := service.NewIdentityService(identityRepo, credentialPolicySvc, apiKeyRepo, credentialSvc, signalSvc, cfg.WIMSEDomain)
	attestationPolicySvc := attestation.NewPolicyService(attestationPolicyRepo, attestationVerifiers).SetAllowPrivate(cfg.Attestation.AllowPrivateIssuerEndpoints)
	attestationSvc := service.NewAttestationService(attestationRepo, credentialSvc, identitySvc, attestationVerifiers, attestationPolicySvc, db, cfg.Attestation.AllowUnsafeDevStub)
	oauthClientSvc := service.NewOAuthClientService(oauthClientRepo)
	// A change of an identity's key rewrites, in the same transaction, the
	// copy of it held by the OAuth clients that authenticate with that key.
	identitySvc.SetIdentityKeyCopies(oauthClientRepo)
	identitySvc.SetCryptoProfile(jwksSvc.Profile())
	oauthClientSvc.SetCryptoProfile(jwksSvc.Profile())
	apiKeySvc := service.NewAPIKeyService(apiKeyRepo, credentialPolicySvc, identitySvc, credentialSvc)
	reservedScopes := &service.ReservedScopes{}
	apiKeySvc.SetReservedScopes(reservedScopes)
	credentialSvc.SetReservedScopes(reservedScopes)
	identitySvc.SetReservedScopes(reservedScopes)
	identitySvc.SetTreeLimits(service.TreeLimits{MaxDepth: cfg.IdentityTree.MaxDepth, MaxChildren: cfg.IdentityTree.MaxChildren})
	credentialSvc.SetIdentityTree(identityRepo)
	refreshTokenSvc := service.NewRefreshTokenService(refreshTokenRepo, db)

	// RevocationNotifier plumbing. One shared
	// dispatcher is handed to every service that performs revocation so a
	// single Server.SetRevocationNotifier wires all paths. Default: no
	// notifier installed ⇒ revocation behaviour is unchanged.
	revocationDispatcher := service.NewRevocationDispatcher()
	credentialSvc.SetRevocationDispatcher(revocationDispatcher)
	refreshTokenSvc.SetRevocationDispatcher(revocationDispatcher)

	authCodeIssuer := cfg.Token.AuthCodeIssuer
	if authCodeIssuer == "" {
		authCodeIssuer = cfg.Token.Issuer
	}
	// Merge deployer-configured audience→scope profiles over the built-in defaults
	// and validate every scope against the allowlist (fail closed at startup).
	audienceScopeProfiles, err := service.ResolveAudienceScopeProfiles(cfg.AudienceScopeProfiles)
	if err != nil {
		return nil, fmt.Errorf("audience scope profiles: %w", err)
	}
	oauthSvc := service.NewOAuthService(credentialSvc, identitySvc, oauthClientSvc, apiKeyRepo, authCodeRepo, jwksSvc, refreshTokenSvc, service.OAuthServiceConfig{
		Issuer:                           cfg.Token.Issuer,
		WIMSEDomain:                      cfg.WIMSEDomain,
		HMACSecret:                       cfg.Token.HMACSecret,
		AuthCodeIssuer:                   authCodeIssuer,
		AudienceScopeProfiles:            audienceScopeProfiles,
		ExternalPrincipalRefreshTokenTTL: cfg.Token.ExternalPrincipalRefreshTokenTTL,
	})
	// Strict client auth on introspection (RFC 7662) / revocation (RFC 7009):
	// require it whenever unauthenticated inspection is NOT allowed. Validate()
	// forces allow_unauthenticated_token_inspection=false in production, so
	// production is strict by default.
	oauthSvc.SetRequireTokenInspectionAuth(!cfg.Token.AllowUnauthenticatedTokenInspection)
	oauthSvc.SetLegacyPublicClientInspection(cfg.Token.LegacyPublicClientInspection)
	oauthSvc.SetInspectionTrustedServices(cfg.Token.InspectionTrustedServices)
	if cfg.Token.LegacyPublicClientInspection {
		log.Warn().Msg("token.legacy_public_client_inspection=true: public clients may introspect, and revoke any access token, " +
			"with their client_id alone. Move the callers that rely on it to client authentication and turn it off.")
	}
	oauthSvc.SetAllowUnverifiedExternalPrincipalSubject(cfg.Token.AllowUnverifiedExternalPrincipalSubject)
	if cfg.Token.AllowUnverifiedExternalPrincipalSubject {
		log.Warn().Msg("token.allow_unverified_external_principal_subject=true: the external-principal exchange accepts " +
			"a subject_token without verifying it. Move the trusted services that rely on it to the ID-token exchange and turn it off.")
	}

	// CIMD (Client ID Metadata Documents) — resolve https:// client_id URLs on
	// the authorization_code flow by fetching + validating their published
	// metadata documents. The document fetch reuses the same DNS-rebinding-safe
	// SSRF-guarded HTTP client as the OIDC attestation verifier and CIBA
	// dispatch, so a client_id URL can never make ZeroID reach a private /
	// loopback / metadata address (unless the deployer opts into the test/dev
	// relaxation). Enabled by default (cfg.CIMD.Enabled defaults true).
	cimdHTTPClient := options.cimdHTTPClient
	if cimdHTTPClient == nil {
		cimdHTTPClient = attestation.NewSSRFGuardedHTTPClient(cfg.CIMD.AllowPrivateMetadataEndpoints)
	}
	cimdSvc := service.NewCIMDService(service.CIMDConfig{
		Enabled:          cfg.CIMD.Enabled,
		AllowedDomains:   cfg.CIMD.AllowedDomains,
		MaxDocumentBytes: cfg.CIMD.MaxDocumentBytes,
		CacheTTL:         time.Duration(cfg.CIMD.CacheTTLSeconds) * time.Second,
		HTTPClient:       cimdHTTPClient,
		Profile:          jwksSvc.Profile(),
	})
	oauthSvc.SetCIMDService(cimdSvc)
	if cfg.CIMD.Enabled {
		// Report the EFFECTIVE allow-list, not len(cfg.CIMD.AllowedDomains).
		// NewCIMDService lower-cases and drops blank/whitespace-only entries, so
		// the raw slice and the policy actually in force disagree — and they
		// disagree in the worst direction: allowed_domains: [""] has length 1
		// and an effective count of 0, i.e. open mode reported as locked down.
		effectiveDomains := cimdSvc.AllowedDomainCount()

		log.Info().
			Int("allowed_domains", effectiveDomains).
			Bool("allow_private_endpoints", cfg.CIMD.AllowPrivateMetadataEndpoints).
			Msg("CIMD (Client ID Metadata Documents) enabled")
		// cimd.allowed_domains is documented as the primary production
		// hardening lever, and it ships off. Empty means any public HTTPS host
		// can publish a document that mints a client here — anyone who can
		// serve a path on any reachable domain, which inside an org is a low
		// bar. That is a legitimate posture for an open ecosystem and a poor
		// one for a closed deployment, and the difference is invisible unless
		// somebody says so at boot.
		if effectiveDomains == 0 {
			log.Warn().Msg("CIMD: cimd.allowed_domains is empty — any public HTTPS host may publish a client_id metadata document. " +
				"Set an allowlist to run CIMD as a closed ecosystem, or have each account set a CIMD admission policy " +
				"(PUT /cimd-admission). Until an account admits a CIMD client, an error on its remote https redirect_uri " +
				"is answered here and not redirected (RFC 6749 4.1.2.1).")
		}
	}

	// Build the external-issuer registry when the deployer has configured
	// trusted upstream IdPs. JWKS warm-up is best-effort (pkg/jwks does not
	// fail on an unreachable issuer, to survive transient IdP outages during
	// deploy); an issuer that never loads fails closed at token-exchange time.
	//
	// federation.issuer_store=db reads per-account rows live instead;
	// Validate() has already refused it alongside static entries.
	externalIssuerRepo := postgres.NewExternalIssuerRepository(db)
	issuerStore := service.IssuerStore(cfg.Federation.IssuerStore)
	if issuerStore == "" {
		issuerStore = service.IssuerStoreConfig
	}
	var externalIssuerRegistry *service.ExternalIssuerRegistry

	var ssfReceiver *service.SSFReceiver

	if issuerStore == service.IssuerStoreDB {
		jwksOpts := slices.Clone(options.externalIssuerJWKSOpts)
		if options.externalIssuerHTTPClient != nil {
			jwksOpts = append(jwksOpts, jwks.WithHTTPClient(options.externalIssuerHTTPClient))
		}
		externalIssuerRegistry = service.NewDBExternalIssuerRegistry(externalIssuerRepo, cfg.Federation.AllowPrivateEndpoints, cfg.Federation.SharedIssuers, jwksOpts...)
		oauthSvc.SetExternalIssuerRegistry(externalIssuerRegistry)
		oauthSvc.SetIssuerBindings(externalIssuerRepo)
		// First contact registers through bindings, so it exists only with
		// issuer rows; each row's first_contact switches it on.
		oauthSvc.SetFirstContact(service.NewFirstContactRegistrar(externalIssuerRepo, identitySvc, service.FirstContactConfig{
			RatePerMinute:           cfg.Federation.FirstContact.RatePerMinute,
			MaxDiscoveredPerAccount: cfg.Federation.FirstContact.MaxDiscoveredPerAccount,
		}))
		// The SSF receiver turns an IdP's session-revoked signal into
		// per-principal revocation. Database mode only, and not by choice: it
		// resolves an issuer row to its JWKS through EntryForRow, which
		// refuses a static registry. A config-mode deployment therefore
		// registers no receiver and exposes no /ssf/events route.
		ssfReceiver = service.NewSSFReceiver(externalIssuerRegistry, externalIssuerRepo, credentialSvc, cfg.Token.Issuer)

		log.Info().Bool("allow_private_endpoints", cfg.Federation.AllowPrivateEndpoints).
			Msg("Trusted issuers are per-account rows (federation.issuer_store=db)")
	} else if len(cfg.ExternalIssuers) > 0 {
		registry, err := service.NewExternalIssuerRegistry(context.Background(), cfg.ExternalIssuers, options.externalIssuerJWKSOpts...)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize external OIDC issuer registry (issue #88): %w", err)
		}
		oauthSvc.SetExternalIssuerRegistry(registry)
		externalIssuerRegistry = registry
		log.Info().Int("count", len(cfg.ExternalIssuers)).Msg("Direct OIDC IdP federation enabled")
	}

	// ID-JAG single-use replay store. Wired unconditionally — the
	// idJAGBearer path consumes the ID-JAG jti against this store as its final
	// gate, and ID-JAG redemption is only reachable when external issuers are
	// configured anyway. Wiring it always (not only when ExternalIssuers is
	// non-empty) guarantees the path can never run with a nil store and silently
	// skip replay protection. Backed by the id_jag_jti table (migration 034),
	// swept by the cleanup worker.
	oauthSvc.SetIDJAGReplayStore(postgres.NewIDJAGReplayStore(db))
	// Observed-MCP-server inventory (zeroid#259). Backed by
	// observed_idjag_resources (migration 040). Best-effort and off the critical
	// path: a failure here is logged and the token is still issued.
	oauthSvc.SetObservedIDJAGResourceStore(postgres.NewObservedIDJAGResourceStore(db))

	// RFC 7523 §2.2 private_key_jwt client authentication (zeroid#206).
	//
	// Both stores are wired UNCONDITIONALLY, for the same reason the ID-JAG
	// replay store is: verifyClientAssertion fails closed on a nil replay store,
	// so a deployment that conditionally skipped this wiring would reject every
	// key-based client rather than degrade quietly — but the better outcome is
	// simply never to be in that state.
	//
	// The jti ledger is the shared DPoP replay table; client-assertion jtis are
	// namespaced "cla:" before insertion so they cannot collide with DPoP or
	// actor-key-proof jtis living in the same table.
	oauthSvc.SetClientAssertionReplayStore(postgres.NewDPoPReplayStore(db))
	// The JWKS cache fetches from client-supplied `jwks_uri` values, which are
	// attacker-controlled input wherever registration is open. It therefore gets
	// the SAME SSRF-guarded HTTP client the external-issuer registry and the
	// attestation OIDC verifier use — without it, a registered jwks_uri is a
	// server-side request forgery primitive pointed at cloud metadata endpoints
	// and internal services.
	clientJWKSCache := service.NewClientJWKSCache(cfg.ClientAuth.JWKSCacheSize,
		jwks.WithHTTPClient(attestation.NewSSRFGuardedHTTPClient(cfg.ClientAuth.AllowPrivateJWKSEndpoints)),
	)
	oauthSvc.SetClientJWKSCache(clientJWKSCache)

	proofSvc := service.NewProofService(jwksSvc, proofRepo, cfg.Token.Issuer)
	proofSvc.GuardAudiences(credentialSvc)
	// DelegationService is read-only over credentialRepo / delegationRepo /
	// identityRepo and has no service dependencies of its own.
	// Created before AgentService so depths can be included in agent list responses.
	delegationSvc := service.NewDelegationService(credentialRepo, delegationRepo, identityRepo)

	agentSvc := service.NewAgentService(jwksSvc, identitySvc, apiKeySvc, apiKeyRepo, postgres.NewDPoPReplayStore(db), cfg.Token.Issuer, delegationSvc)

	// BackchannelService (CIBA) is constructed after oauthSvc/credentialSvc and
	// then wired back into oauthSvc.SetBackchannelService — the CIBA grant
	// dispatches from oauthSvc.Token() into BackchannelService.Redeem, which in
	// turn calls credentialSvc.IssueCredential. Two-phase wiring breaks the
	// otherwise-circular dependency cleanly.
	backchannelCfg := service.DefaultBackchannelConfig()
	backchannelCfg.AllowPrivateNotificationEndpoints = cfg.Backchannel.AllowPrivateNotificationEndpoints
	backchannelCfg.RequireApproverIdentity = cfg.Backchannel.RequireApproverIdentity
	backchannelCfg.EnforceHints = cfg.Backchannel.EnforceHints
	backchannelCfg.AllowUnauthenticatedPublicClients = cfg.Backchannel.AllowUnauthenticatedPublicClients
	if backchannelCfg.AllowUnauthenticatedPublicClients {
		log.Warn().Msg("backchannel.allow_unauthenticated_public_clients=true: public CIBA clients may start requests " +
			"without client authentication or a trusted-service caller; use only while migrating callers")
	}
	// Mirror the SSRF-guard relaxation flag onto OAuthClientService so the
	// registration-time check (in OAuthClientService.RegisterClient) and the
	// request-time check (in BackchannelService.CreateAuthRequest) agree.
	oauthClientSvc.SetAllowPrivateNotificationEndpoints(backchannelCfg.AllowPrivateNotificationEndpoints)
	// Same flag that relaxes the SSRF guard on the jwks_uri fetch also relaxes
	// the https requirement at registration — an http loopback URL would be
	// useless if the dialer refused loopback, so the two move together.
	oauthClientSvc.SetAllowPrivateJWKSEndpoints(cfg.ClientAuth.AllowPrivateJWKSEndpoints)
	oauthClientSvc.SetBcryptClientSecrets(cfg.ClientAuth.BcryptClientSecrets)
	// Client ids only the operator may register (EnsureClient). Validate()
	// already refused an empty name or prefix.
	oauthClientSvc.SetReservedClientIDs(cfg.ReservedClientIDs.Names, cfg.ReservedClientIDs.Prefixes)
	// Internal service tokens: off unless service_tokens names the service
	// tenant. Validate() already refused a half-configured block.
	oauthSvc.SetAuditLogRepository(auditRepo)
	oauthSvc.SetServiceTokens(serviceTokenSettings(cfg.ServiceTokens))
	// SetServiceTokens may start the workload issuer's JWKS refresh; a
	// failure below returns no Server to shut it down, so stop it here.
	built := false
	defer func() {
		if !built {
			oauthSvc.StopServiceTokens()
		}
	}()
	if cfg.ServiceTokens.AccountID != "" && len(cfg.ReservedClientIDs.Names)+len(cfg.ReservedClientIDs.Prefixes) == 0 {
		log.Warn().Msg("service_tokens is set but reserved_client_ids is empty: no client can use the internal service " +
			"grants until the services' client ids are reserved")
	}
	backchannelSvc := service.NewBackchannelService(backchannelRepo, oauthClientSvc, credentialSvc, identitySvc, backchannelCfg)
	oauthSvc.SetBackchannelService(backchannelSvc)

	// DPoP verifier — validates RFC 9449 proofs (and the bh extension claim)
	// against the embedded jwk, with replay prevention via the dpop_jti table.
	// Verifier logic lives in pkg/dpop (the public OSS primitive); the
	// Postgres-backed ReplayStore impl lives in internal/store/postgres so
	// pkg/dpop stays bun-free for downstream consumers that bring their own
	// storage (downstream services).
	dpopAlgs := dpop.AllowedAlgorithms()
	if p := jwksSvc.Profile(); p.PostQuantumOnly() {
		dpopAlgs = p.Algs()
	}
	dpopVerifier, err := dpop.NewVerifier(dpop.Config{
		Store: postgres.NewDPoPReplayStore(db),
	}, dpop.WithAlgorithms(dpopAlgs...))
	if err != nil {
		return nil, fmt.Errorf("dpop verifier init: %w", err)
	}

	// Create shared API handler.
	apiHandler := handler.NewAPI(
		identitySvc, credentialSvc, credentialPolicySvc,
		attestationSvc, attestationPolicySvc, proofSvc, oauthSvc, oauthClientSvc,
		signalSvc, apiKeySvc, agentSvc, auditSvc, backchannelSvc, dpopVerifier, delegationSvc, jwksSvc,
		signingCredSvc, db,
		cfg.Token.Issuer,
	)
	// Advertise CIMD support in the AS metadata document only when enabled.
	apiHandler.SetCIMDEnabled(cfg.CIMD.Enabled)
	apiHandler.SetDPoPRequired(cfg.Token.RequireDPoP)
	// Validate() already rejected a malformed value; empty keeps the default.
	apiHandler.SetRegistrationEndpoint(cfg.Token.RegistrationEndpoint)
	apiHandler.SetTenantSettingsService(tenantSettingsSvc)
	apiHandler.SetSSFReceiver(ssfReceiver)
	if cfg.StatusList.Enabled {
		apiHandler.SetStatusListService(statusListSvc)
	}
	apiHandler.SetExternalIssuerService(service.NewExternalIssuerService(externalIssuerRepo, identityRepo.GetByIDInAccounts, oauthClientSvc,
		service.ExternalIssuerServiceConfig{
			Store:                 issuerStore,
			SharedIssuers:         cfg.Federation.SharedIssuers,
			AllowPrivateEndpoints: cfg.Federation.AllowPrivateEndpoints,
			StaticIssuers:         cfg.ExternalIssuers,
			SelfIssuer:            cfg.Token.Issuer,
			ServerAliases:         []string{cfg.AAuthAgentProviderIssuer()},
			HTTPClient:            options.externalIssuerHTTPClient,
			Registry:              externalIssuerRegistry, // VerifyIDToken needs db mode; EntryForRow refuses a static registry
			CredentialPolicies:    credentialPolicyRepo,   // an adopt row's first-contact credential policy
			IdentityForShare:      identityRepo.GetByIDInAccountForShare,
			WorkloadAssertions:    oauthSvc, // a platform token proof is spent where sign-ins are
		}))
	// Per-account CIMD admission: each account decides which client_id hosts
	// its members may authorize, after the deployment allow-list above. The
	// authorize endpoint checks it once the user is known, and the
	// refresh_token grant checks it again. deployment_restricted reports the
	// EFFECTIVE allow-list count, for the same reason the startup log uses it.
	cimdAdmissionSvc := service.NewCIMDAdmissionService(postgres.NewCIMDAdmissionRepository(db))
	oauthSvc.SetCIMDAdmissionService(cimdAdmissionSvc)
	apiHandler.SetCIMDAdmissionService(cimdAdmissionSvc, cimdSvc.AllowedDomainCount() > 0)

	// Shared middleware state — closures reference these holders; the actual functions
	// are set after NewServer returns (before Start) via setter methods.
	authState := &middlewareHolder{}
	globalMW := &middlewareHolder{}

	// ── Single router, two route groups ──────────────────────────────────────
	r := chi.NewRouter()

	// Global middleware.
	r.Use(chimiddleware.RequestID)
	// chi 5.4 deprecates RealIP. Kept for now so embedders see no behaviour
	// change; replacing it with chi's ClientIP middleware is a separate change.
	r.Use(chimiddleware.RealIP) //nolint:staticcheck // SA1019, see above
	// oauthFormCompat must run before requestValidationMiddleware so that
	// RFC-mandated form-encoded bodies on /oauth2/* endpoints are rewritten
	// to JSON before the JSON-only Content-Type gate runs.
	r.Use(oauthFormCompatMiddleware)
	r.Use(requestValidationMiddleware)
	r.Use(errorRecoveryMiddleware)
	r.Use(structuredLoggingMiddleware)
	r.Use(chimiddleware.Recoverer)

	// Optional global middleware — runs on ALL routes (public + admin).
	// Set via Server.Use() after NewServer. Checked at request time.
	// Use this to annotate request context (e.g. trusted service identity from headers)
	// without blocking unauthenticated callers.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if mw := globalMW.chain(); mw != nil {
				mw(next).ServeHTTP(w, req)

				return
			}
			next.ServeHTTP(w, req)
		})
	})

	// Public routes — no auth.
	// /health, /ready, /.well-known/*, /oauth2/token, /oauth2/token/introspect, /oauth2/token/revoke, /oauth2/token/verify
	// RequestURLMiddleware records the request's effective URL on context.Context
	// so DPoP htu validation (RFC 9449 §4.3) compares against what the client
	// actually hit, not against the static config value.
	//
	// Validate (above) has already rejected an unknown or conflicting mode, so
	// the error here is unreachable; it is still checked rather than dropped,
	// because a silent fallback would pick a trust level nobody configured.
	fwdMode, err := cfg.Server.ForwardedHeadersMode()
	if err != nil {
		return nil, err
	}
	r.Use(internalMiddleware.RequestURLMiddleware(internalMiddleware.ForwardedTrust{
		Proto: fwdMode == ForwardedHeadersProto || fwdMode == ForwardedHeadersProtoHost,
		Host:  fwdMode == ForwardedHeadersProtoHost,
	}))
	humaPublic := handler.NewHumaAPI(r)
	apiHandler.RegisterPublic(humaPublic, r)

	// AAuth Agent Provider (internal/aauth/agentprovider), on the public
	// router behind RequestURLMiddleware, which records the authority a
	// signature covers.
	var aauthProvider *agentprovider.Server
	if cfg.AAuth.AgentProvider.Enabled {
		provider, err := agentprovider.New(agentprovider.Config{
			Issuer:                 cfg.AAuthAgentProviderIssuer(),
			SigningKeyPath:         cfg.AAuth.AgentProvider.SigningKeyPath,
			SigningKeyID:           cfg.AAuth.AgentProvider.SigningKeyID,
			RetiredSigningKeyPaths: cfg.AAuth.AgentProvider.RetiredSigningKeyPaths,
			AgentTokenTTL:          time.Duration(cfg.AAuth.AgentProvider.AgentTokenTTLSeconds) * time.Second,
			MaxLiveSubagents:       cfg.AAuth.AgentProvider.MaxLiveSubagents,
			RequestsPerMinute:      cfg.AAuth.AgentProvider.RequestsPerMinute,
			EnrollmentTTL:          time.Duration(cfg.AAuth.AgentProvider.EnrollmentTTLSeconds) * time.Second,
			PersonServer:           coHostedPersonServer(cfg),
			Display:                cfg.AAuth.AgentProvider.display(),
		}, agentprovider.Deps{OAuth: oauthSvc, Credentials: credentialSvc, Identities: identitySvc, DB: db,
			// Person servers are tenant-configured URLs: SSRF-guarded unless
			// the embedder supplies its own client for them.
			RevocationClient: revocationClient(options.aauthRevocationClient, cfg.Federation.AllowPrivateEndpoints)})
		if err != nil {
			return nil, err
		}
		provider.Mount(r)
		aauthProvider = provider
		log.Info().Str("issuer", cfg.AAuthAgentProviderIssuer()).Msg("AAuth Agent Provider enabled")
	}

	// AAuth Person Server (internal/aauth/personserver), beside the Agent
	// Provider on the public router. It trusts that Agent Provider and the
	// remote ones a tenant trusts (issuer rows of kind aauth_agent_provider).
	// Its decision API joins the admin routes below.
	var personSrv *personserver.Server
	if cfg.AAuth.PersonServer.Enabled {
		var ap personserver.AgentProvider // a nil *Provider must stay a nil interface
		if aauthProvider != nil {
			ap = aauthProvider
		}
		ps, err := personserver.New(personserver.Config{
			Issuer:                 cfg.AAuthPersonServerIssuer(),
			SigningKeyPath:         cfg.AAuth.PersonServer.SigningKeyPath,
			SigningKeyID:           cfg.AAuth.PersonServer.SigningKeyID,
			RetiredSigningKeyPaths: cfg.AAuth.PersonServer.RetiredSigningKeyPaths,
			SubjectSecret:          cfg.AAuth.PersonServer.SubjectSecret,
			ConsentTTL:             time.Duration(cfg.AAuth.PersonServer.ConsentTTLSeconds) * time.Second,
			InteractionURL:         cfg.AAuth.PersonServer.InteractionURL,
			RequestsPerMinute:      cfg.AAuth.PersonServer.RequestsPerMinute,
			Display:                cfg.AAuth.PersonServer.display(),
		}, ap, personserver.Deps{Credentials: credentialSvc, Identities: identitySvc, DB: db,
			Issuers: externalIssuerRegistry, OAuth: oauthSvc,
			// Resources are reached from tokens agents present: SSRF-guarded
			// unless the embedder supplies its own client for them.
			HTTPClient:         revocationClient(options.aauthRevocationClient, cfg.Federation.AllowPrivateEndpoints),
			AllowHTTPResources: cfg.Federation.AllowPrivateEndpoints,
			ResourceKeyRefetch: options.aauthKeySetRefetch})
		if err != nil {
			return nil, err
		}
		ps.Mount(r)
		apiHandler.SetPersonServer(ps)
		personSrv = ps
		log.Info().Str("issuer", cfg.AAuthPersonServerIssuer()).Msg("AAuth Person Server enabled")
	}

	// AgentAuthMiddleware config — verifies an agent's own ZeroID-issued
	// access token and sets tenant/identity from the validated claims. Shared by
	// the self-service group below (public) and the proof-generation group on the
	// admin router further down.
	agentAuthCfg := internalMiddleware.AgentAuthConfig{
		KeySet: jwksSvc.VerificationKeySet(),
		Issuer: cfg.Token.Issuer,
		// RFC 9728 §5.1 breadcrumb on 401s — points cold-start clients at the PRM
		// document so they can chain resource → PRM → AS metadata.
		ResourceMetadataURL: cfg.Token.Issuer + "/.well-known/oauth-protected-resource",
		DPoPVerifier:        dpopVerifier,
	}

	// Agent self-service group — authenticated by the agent's OWN access token
	// (NOT the admin/internal secret) and mounted on the public router so agents
	// can reach it directly on the public ingress. Tenant + identity come from the
	// validated token claims (never headers). Holds POST /agents/self/public-key.
	r.Group(func(r chi.Router) {
		r.Use(internalMiddleware.AgentAuthMiddleware(agentAuthCfg))
		// Specless: this group shares the root router with RegisterPublic, so it
		// must not register a second /openapi.json that would shadow the canonical
		// public spec.
		apiHandler.RegisterAgentSelfService(handler.NewHumaAPISpecless(r))
	})

	// Admin routes — mounted under AdminPathPrefix (default "": router root).
	// No built-in auth by default. Protected at the network layer or via AdminAuth hook.
	adminPrefix := cfg.Server.GetAdminPathPrefix()
	mountAdmin := func(r chi.Router) {
		// Optional admin auth — checked at request time so it can be set after NewServer.
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if auth := authState.fn(); auth != nil {
					auth(next).ServeHTTP(w, req)

					return
				}
				next.ServeHTTP(w, req)
			})
		})

		// Tenant context extraction from X-Account-ID / X-Project-ID headers.
		r.Use(internalMiddleware.TenantContextMiddleware)

		// The admin group's spec lives under {mount}/admin/* — it cannot reuse
		// the canonical /openapi.json when sharing the router root with the
		// public API (chi last-registration wins, and the shadow would drop
		// the public OAuth paths from the served spec).
		humaAdmin := handler.NewHumaAPIAdmin(r)
		apiHandler.RegisterAdmin(humaAdmin, r)

		// Agent-auth sub-group for proof generation (requires agent JWT). Reuses
		// the agentAuthCfg defined above for the public self-service group.
		// Specless: a spec route registered here would sit behind the 401
		// middleware and shadow whichever sibling spec shares its path.
		r.Group(func(r chi.Router) {
			r.Use(internalMiddleware.AgentAuthMiddleware(agentAuthCfg))

			humaAgentAuth := handler.NewHumaAPISpecless(r)
			apiHandler.RegisterAgentAuth(humaAgentAuth)
		})
	}

	if adminPrefix != "" {
		r.Route(adminPrefix, mountAdmin)
	} else {
		// No prefix — register admin routes at the router root.
		// Used when the deployer controls the prefix via an outer mount point.
		r.Group(mountAdmin)
	}

	// Parse timeouts.
	readTimeout := parseDurationOrDefault(cfg.Server.ReadTimeout, 15*time.Second)
	writeTimeout := parseDurationOrDefault(cfg.Server.WriteTimeout, 15*time.Second)
	idleTimeout := parseDurationOrDefault(cfg.Server.IdleTimeout, 60*time.Second)

	srv := &Server{
		aauthProvider:          aauthProvider,
		personServer:           personSrv,
		cfg:                    cfg,
		db:                     db,
		router:                 r,
		identitySvc:            identitySvc,
		credentialSvc:          credentialSvc,
		reservedScopes:         reservedScopes,
		credentialPolicySvc:    credentialPolicySvc,
		attestationSvc:         attestationSvc,
		apiHandler:             apiHandler,
		proofSvc:               proofSvc,
		oauthSvc:               oauthSvc,
		oauthClientSvc:         oauthClientSvc,
		signalSvc:              signalSvc,
		apiKeySvc:              apiKeySvc,
		agentSvc:               agentSvc,
		backchannelSvc:         backchannelSvc,
		jwksSvc:                jwksSvc,
		refreshTokenSvc:        refreshTokenSvc,
		externalIssuerRegistry: externalIssuerRegistry,
		clientJWKSCache:        clientJWKSCache,
		revocationDispatcher:   revocationDispatcher,
		cleanupWorker:          worker.NewCleanupWorker(db, backchannelRepo, time.Hour, time.Duration(cfg.Token.MaxTTL)*time.Second),
		adminAuthState:         authState,
		globalMWState:          globalMW,
		http: &http.Server{
			Addr:         ":" + cfg.Server.Port,
			Handler:      r,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
			IdleTimeout:  idleTimeout,
		},
	}

	// Wire the identity-expiry sweep into the cleanup worker. Done after
	// Server construction so the worker holds a live IdentityService whose
	// own dependencies (apiKeyRepo, credentialSvc, signalSvc) are already
	// resolved.
	srv.cleanupWorker.SetIdentityExpirer(identitySvc)
	// Refresh-token reuse grace (token.refresh_reuse_grace_seconds): the
	// service applies it, and the cleanup worker keeps rotated-out rows at
	// least that long. Validate() already rejected an out-of-range value.
	srv.SetRefreshReuseGrace(cfg.Token.RefreshReuseGrace())

	// Discovery must not promise a flow /oauth2/authorize cannot serve: with no
	// PrincipalResolver registered the endpoint 503s, so the authorization_code
	// grant (and CIMD, which only applies to that flow) stays out of the
	// metadata document. Evaluated per request, because
	// RegisterPrincipalResolver is documented as safe to call after NewServer
	// and before Start (#263).
	apiHandler.SetAuthorizationCodeAvailable(srv.canServeAuthorizationCode)
	apiHandler.SetInteractiveLoginURL(srv.resolveInteractiveLoginURL)
	apiHandler.SetInteractiveLoginPassthroughParams(srv.interactiveLoginPassthroughParams)

	// Hand the principal-resolver chain walker to the API handler. The
	// handler invokes this on every /oauth2/authorize request to walk
	// the resolvers registered via Server.RegisterPrincipalResolver.
	// Wired here (not in NewAPI) so srv exists for the method binding.
	apiHandler.SetPrincipalResolverFunc(srv.resolvePrincipal)

	built = true
	return srv, nil
}

// Start starts the HTTP server and background workers. It blocks until a
// SIGINT/SIGTERM is received and then performs graceful shutdown.
func (s *Server) Start() error {
	// Start background workers.
	workerCtx, workerCancel := context.WithCancel(context.Background())
	s.workerCancel = workerCancel
	go s.cleanupWorker.Run(workerCtx)
	if s.aauthProvider != nil {
		go s.aauthProvider.RunPersonServerRevocations(workerCtx)
	}

	// Start HTTP server.
	errCh := make(chan error, 1)
	go func() {
		prefix := s.cfg.Server.GetAdminPathPrefix()
		if prefix == "" {
			prefix = "/"
		}
		log.Info().Str("port", s.cfg.Server.Port).Msg("Starting ZeroID server")
		log.Info().Msg("  Public:  /health, /.well-known/*, /oauth2/* — except the admin CIBA endpoints /oauth2/bc-authorize/{id}/approve|deny")
		log.Info().Str("prefix", prefix).Msg("  Admin:   identities/*, agents/*, api-keys/*, credentials/*, credential-policies/*, attestation/*, signals/*, oauth/*, proof/*, oauth2/bc-authorize/{id}/approve|deny")
		// The admin plane has no built-in auth, and since the default mount
		// moved from /api/v1 to the router root (PR #318) a network rule that
		// matched /api/v1/* no longer covers it. Say so loudly on every start
		// of a root-mounted deployment that has NOT installed an AdminAuth
		// hook — embedders that mount at the root by
		// design and gate the admin group themselves, so for them the warning
		// would be noise. (Config loading materializes the default into
		// AdminPathPrefix, so test the effective value; the hook is checked
		// at Start, after embedders have had NewServer→AdminAuth to set it.)
		if s.cfg.Server.GetAdminPathPrefix() == "" && s.adminAuthState.fn() == nil {
			log.Warn().Msg("admin routes are mounted at the router root with no AdminAuth hook and no built-in auth " +
				"(default changed from /api/v1 in PR #318) — install an AdminAuth hook, or expose only " +
				"/health, /.well-known/* and /oauth2/* publicly while denying the admin CIBA endpoints " +
				"/oauth2/bc-authorize/{id}/approve|deny at the edge (see README, Admin)")
		}
		if err := s.http.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	// Wait for shutdown signal or server error.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		s.workerCancel()
		return fmt.Errorf("server error: %w", err)
	case <-sigChan:
		log.Info().Msg("Shutdown signal received, shutting down gracefully...")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.cfg.Server.ShutdownTimeoutSeconds)*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown error: %w", err)
	}

	log.Info().Msg("Server shutdown complete")
	return nil
}

// Shutdown gracefully stops the server, workers, database, and telemetry.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.workerCancel != nil {
		s.workerCancel()
	}

	if s.externalIssuerRegistry != nil {
		s.externalIssuerRegistry.Close()
	}

	// Cancel the CIBA backchannel service's lifecycle context so detached
	// notifier goroutines wind down with the server rather than leaking
	// past the HTTP listener close.
	if s.backchannelSvc != nil {
		s.backchannelSvc.Stop()
	}

	// Cancel the revocation dispatcher's lifecycle context so detached
	// RevocationNotifier goroutines wind down with the server.
	if s.revocationDispatcher != nil {
		s.revocationDispatcher.Stop()
	}

	var firstErr error
	if err := s.http.Shutdown(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	// Stop the per-client JWKS refresh goroutines (one per cached jwks_uri)
	// AFTER the listener has drained. Closing before http.Shutdown lets an
	// in-flight private_key_jwt verification repopulate the cache on its way
	// out and spawn a refresh goroutine that nothing will ever close.
	// The workload issuer's JWKS refresh (service_tokens.workload_issuer).
	s.oauthSvc.StopServiceTokens()
	if s.clientJWKSCache != nil {
		s.clientJWKSCache.Close()
	}
	if s.personServer != nil {
		s.personServer.Close()
	}
	// Once no request can start a revocation: the delayed revocation sweeps
	// must not run against a closed database.
	if s.credentialSvc != nil {
		s.credentialSvc.StopSweeps()
	}
	if err := s.db.Close(); err != nil && firstErr == nil {
		firstErr = err
	}

	telCtx, telCancel := context.WithTimeout(ctx, 5*time.Second)
	defer telCancel()
	if err := telemetry.Shutdown(telCtx); err != nil && firstErr == nil {
		firstErr = err
	}

	return firstErr
}

// RegisterGrant registers a custom OAuth2 grant type handler.
// The handler is called when the token endpoint receives a grant_type matching name.
func (s *Server) RegisterGrant(name string, handler GrantHandler) {
	s.oauthSvc.RegisterGrant(name, grantAdapter(handler))
}

// RegisterGrantAcceptingResource registers a custom grant that accepts the RFC
// 8707 resource parameter, which RegisterGrant's grants refuse with
// invalid_target. The handler receives the validated list in
// GrantRequest.Resource and must bind the token it issues to it:
// ExternalPrincipalExchange does, so a handler that passes its GrantRequest
// through needs nothing more. A handler that drops it issues an unbound token
// to a caller that asked for a bound one.
func (s *Server) RegisterGrantAcceptingResource(name string, handler GrantHandler) {
	s.oauthSvc.RegisterGrantAcceptingResource(name, grantAdapter(handler))
}

// grantAdapter presents a token request to a deployer's grant handler.
func grantAdapter(handler GrantHandler) service.CustomGrantHandler {
	return func(ctx context.Context, req service.TokenRequest) (*domain.AccessToken, error) {
		return handler(ctx, GrantRequest{
			GrantType:           req.GrantType,
			AccountID:           req.AccountID,
			ProjectID:           req.ProjectID,
			ClientID:            req.ClientID,
			ClientAssertion:     req.ClientAssertion,
			ClientAssertionType: req.ClientAssertionType,
			UserID:              req.UserID,
			UserEmail:           req.UserEmail,
			UserName:            req.UserName,
			ApplicationID:       req.ApplicationID,
			Scope:               req.Scope,
			AdditionalClaims:    req.AdditionalClaims,
			Role:                req.Role,
			PrivilegeScope:      req.PrivilegeScope,
			Audience:            req.Audience,
			IssueRefreshToken:   req.IssueRefreshToken,
			Resource:            slices.Clone(req.Resource),
		})
	}
}

// ResolveAPIKey looks up a zid_sk_* API key and returns the resolved
// tenant + user context. Public wrapper over the internal
// OAuthService.ResolveAPIKey — exposed at Server level so deployer-
// supplied PrincipalResolvers (and any other consumer that needs to
// authenticate an API key out-of-band from the /oauth2/token endpoint)
// can call into zeroid's canonical resolution path without
// reimplementing the hash + lookup + identity-status checks themselves.
//
// Returns:
//   - (*APIKeyResolution, nil) on a valid, active, non-expired key
//     whose linked identity (if any) is also usable.
//   - (nil, error) when the key is unknown, deactivated, or linked to
//     a suspended/expired identity. The error is shaped for direct
//     surfacing from an OAuth-style handler (RFC 6749 §5.2 envelope
//     via extractOAuthError).
//
// Same gates as apiKeyGrant runs at /oauth2/token time — a key whose
// identity is suspended must not even authenticate at /oauth2/authorize,
// let alone mint a token. The shared core (resolveAPIKeyContext) is
// the single source of truth.
//
// Typical usage from a PrincipalResolver. As with the example on
// RegisterPrincipalResolver, req.Form is POST-only — read a header or
// cookie instead if the resolver must serve the browser GET leg.
//
//	srv.RegisterPrincipalResolver("api_key", func(ctx context.Context, req *zeroid.AuthorizeRequest) (*zeroid.Principal, error) {
//	    key := req.Form("api_key")
//	    if key == "" {
//	        return nil, zeroid.ErrPrincipalNotApplicable
//	    }
//	    res, err := srv.ResolveAPIKey(ctx, key)
//	    if err != nil {
//	        return nil, err
//	    }
//	    return &zeroid.Principal{
//	        AccountID: res.AccountID,
//	        ProjectID: res.ProjectID,
//	        UserID:    res.UserID,
//	        Scopes:    res.Scopes,
//	    }, nil
//	})
func (s *Server) ResolveAPIKey(ctx context.Context, apiKey string) (*APIKeyResolution, error) {
	return s.oauthSvc.ResolveAPIKey(ctx, apiKey)
}

// ExternalPrincipalExchange issues a token for an externally-authenticated user.
// The caller (a trusted internal service) has already verified the user's identity and
// resolved tenant context. ZeroID trusts the caller and issues a token with the provided claims.
// This is the building block for custom grant types like "user_session".
func (s *Server) ExternalPrincipalExchange(ctx context.Context, req GrantRequest) (*domain.AccessToken, error) {
	return s.oauthSvc.ExternalPrincipalExchange(ctx, service.TokenRequest{
		GrantType:           req.GrantType,
		AccountID:           req.AccountID,
		ProjectID:           req.ProjectID,
		ClientID:            req.ClientID,
		ClientAssertion:     req.ClientAssertion,
		ClientAssertionType: req.ClientAssertionType,
		UserID:              req.UserID,
		UserEmail:           req.UserEmail,
		UserName:            req.UserName,
		ApplicationID:       req.ApplicationID,
		Scope:               req.Scope,
		AdditionalClaims:    req.AdditionalClaims,
		Role:                req.Role,
		PrivilegeScope:      req.PrivilegeScope,
		Audience:            req.Audience,
		IssueRefreshToken:   req.IssueRefreshToken,
		Resource:            slices.Clone(req.Resource),
		TrustedService:      true,
	})
}

// SetServiceTokens replaces the internal service token settings
// (Config.ServiceTokens) on a running server, for embedders that build them
// in code and for tests. It does not validate; build the value with
// Config.Validate's rules (account_id and project_id together, or neither).
func (s *Server) SetServiceTokens(cfg ServiceTokensConfig) {
	s.oauthSvc.SetServiceTokens(serviceTokenSettings(cfg))
}

// serviceTokenSettings converts the config block to the service's settings.
func serviceTokenSettings(cfg ServiceTokensConfig) service.ServiceTokenSettings {
	st := service.ServiceTokenSettings{
		AccountID:             cfg.AccountID,
		ProjectID:             cfg.ProjectID,
		AssertedTenantClients: cfg.AssertedTenantClients,
		SessionBrokerClients:  cfg.SessionBrokerClients,
		ServedResources:       cfg.ServedResources,
		ExchangeOnlyResources: cfg.ExchangeOnlyResources,
		WorkloadClients:       cfg.WorkloadClients,
	}
	if wi := cfg.WorkloadIssuer; wi.Issuer != "" {
		st.WorkloadIssuer = &service.ServiceWorkloadIssuer{
			Issuer:                wi.Issuer,
			JWKSURI:               wi.JWKSURI,
			AllowPrivateEndpoints: wi.AllowPrivateEndpoints,
			MaxTokenAge:           time.Duration(wi.MaxTokenAgeSeconds) * time.Second,
		}
	}
	return st
}

// ClientAuthMethodWorkloadToken is the token_endpoint_auth_method for a client
// seeded with EnsureClient that authenticates with its platform's workload
// token (service_tokens.workload_issuer and workload_clients), not a key.
const ClientAuthMethodWorkloadToken = service.ClientAuthMethodWorkloadToken

// OnClaimsIssue registers a claims enricher.
//
// Deprecated: enrichers are stored but never invoked. See ClaimsEnricher.
func (s *Server) OnClaimsIssue(enricher ClaimsEnricher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claimsEnrichers = append(s.claimsEnrichers, enricher)
}

// RegisterPrincipalResolver registers a PrincipalResolver against the
// /oauth2/authorize endpoint. Resolvers are tried in registration order;
// the first to return a non-nil Principal wins. name is used for
// log/metric attribution and must be non-empty.
//
// Typical usage from a deployer that owns api_key resolution. NOTE this
// shape serves POST ONLY: req.Form is bound to the POST body, so it
// returns ErrPrincipalNotApplicable on every browser GET. A GET-capable
// resolver must read req.Header(...) or req.Cookie(...) instead — and if
// ALL your resolvers are form-based, call
// Server.SetAuthorizationCodeAvailable(func() bool { return false }) so
// AS metadata stops advertising a flow that will 401.
//
//	srv.RegisterPrincipalResolver("api_key", func(ctx context.Context, req *zeroid.AuthorizeRequest) (*zeroid.Principal, error) {
//	    key := req.Form("api_key")
//	    if key == "" {
//	        return nil, zeroid.ErrPrincipalNotApplicable
//	    }
//	    res, err := srv.ResolveAPIKey(ctx, key)
//	    if err != nil {
//	        return nil, err
//	    }
//	    return &zeroid.Principal{
//	        AccountID: res.AccountID,
//	        ProjectID: res.ProjectID,
//	        UserID:    res.UserID,
//	        Scopes:    res.Scopes,
//	    }, nil
//	})
//
// Safe to call after NewServer and before Start. Multiple resolvers are
// supported — register the most-specific first (e.g. session cookie
// before api_key fallback) because order determines precedence on
// overlapping requests.
//
// # Writing a cookie-based resolver
//
// /oauth2/authorize serves GET (RFC 6749 §3.1), so a resolver that
// authenticates from a cookie is reachable by top-level navigation from
// any site — SameSite=Lax still sends the cookie on a cross-site GET.
// Combined with CIMD, which accepts any attacker-published client_id and
// its own redirect_uri, a bare redirect would hand the attacker a code
// for the victim's principal.
//
// A cookie resolver therefore MUST NOT be sufficient on its own. Code
// issuance has to sit behind an explicit user interaction — a consent
// screen carrying a CSRF token — the way a real authorization server does.
//
// A PrincipalResolver cannot render that screen itself: its signature
// returns (*Principal, error), so it has no ResponseWriter. It CAN start
// the interaction, though — return ErrPrincipalInteractionRequired and
// zeroid redirects the user agent to the surface registered with
// Server.SetInteractiveLoginURL, appending return_to so the flow resumes
// once your surface has authenticated them. Your resolver then only has
// to recognise the session that established. That keeps redirects out of
// resolver code, which is the point of the split.
//
// Rendering and CSRF-protecting the consent screen itself remains yours.
// Server.Use middleware is the other option if you want to own the whole
// interaction, including the 302, before the handler runs; it chains, so
// it composes with whatever you already registered. See docs/cimd.md for a
// worked example.
//
// Header-based resolvers (api_key, mTLS, a signed assertion) do not have
// this exposure: a browser cannot set a custom header on a top-level
// navigation, which is also why the handler binds AuthorizeRequest.Form
// to the POST body only.
func (s *Server) RegisterPrincipalResolver(name string, r PrincipalResolver) {
	if name == "" || r == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.principalResolvers = append(s.principalResolvers, namedPrincipalResolver{name: name, fn: r})
}

// resolvePrincipal walks the registered PrincipalResolver chain in
// registration order, returning the first non-nil Principal. The
// matchedName return is the resolver name that produced the Principal —
// used by the /oauth2/authorize handler for log attribution.
//
// Errors:
//   - No resolvers registered → returns
//     (nil, "", ErrNoResolversRegistered). Handler maps this to 503
//     so the deployer sees a clear "you forgot to wire this up"
//     signal, distinct from the 401 "credential didn't match" case.
//     AS metadata omits the authorization_code grant in that state, so
//     discovery never promises a flow the endpoint cannot serve.
//   - All registered resolvers returning ErrPrincipalNotApplicable →
//     returns (nil, "", nil). The handler reports access_denied: on a GET
//     that is a 302 back to the client's redirect_uri per RFC 6749
//     §4.1.2.1, on a POST a 401 invalid_client JSON body.
//   - A resolver returning ErrPrincipalInteractionRequired → returns
//     (nil, resolverName, err) and STOPS the chain, like any other
//     non-sentinel error. On a GET the handler redirects the user agent
//     to Server.SetInteractiveLoginURL's target instead of refusing; with
//     no target set, or on a POST, it degrades to access_denied. A
//     resolver that wants the chain to continue must return
//     ErrPrincipalNotApplicable instead.
//   - A resolver returning ErrPrincipalAccessDenied (or wrapping it) →
//     returns (nil, resolverName, err) and STOPS the chain — even when the
//     error also matches ErrPrincipalNotApplicable. The handler
//     redirects to the client's validated redirect_uri with
//     error=access_denied on GET and POST alike; see
//     ErrPrincipalAccessDenied.
//   - Any other resolver error → returns (nil, resolverName, err). The
//     chain stops at the first such error; the handler reports it the
//     same way as the no-match case (access_denied / 401), without
//     revealing which resolver matched.
func (s *Server) resolvePrincipal(ctx context.Context, req *AuthorizeRequest) (*Principal, string, error) {
	s.mu.RLock()
	resolvers := make([]namedPrincipalResolver, len(s.principalResolvers))
	copy(resolvers, s.principalResolvers)
	s.mu.RUnlock()

	if len(resolvers) == 0 {
		return nil, "", ErrNoResolversRegistered
	}

	for _, r := range resolvers {
		p, err := r.fn(ctx, req)
		if err != nil {
			// A denial is terminal and outranks "not applicable": an error
			// matching both (errors.Join, or a %w of each) must not hand the
			// request to a later resolver that could authenticate it and issue
			// the code the resource owner just declined.
			if errors.Is(err, ErrPrincipalNotApplicable) && !errors.Is(err, ErrPrincipalAccessDenied) {
				continue
			}
			return nil, r.name, err
		}
		if p != nil {
			return p, r.name, nil
		}
		// nil principal + nil error: defensive — treat as "not applicable"
		// rather than returning a nil Principal that downstream would
		// have to nil-check anyway.
	}

	return nil, "", nil
}

// AdminAuth sets an optional authentication middleware for admin routes.
// Can be called after NewServer and before Start — the middleware is checked at
// request time. When nil (default), admin routes have no built-in auth — protect
// them at the network layer (reverse proxy, VPN, firewall).
// Calling it again REPLACES the previous middleware — admin auth is one
// decision, not a stack. Passing nil removes it.
func (s *Server) AdminAuth(middleware AdminAuthMiddleware) {
	s.adminAuthState.mu.Lock()
	defer s.adminAuthState.mu.Unlock()

	if middleware == nil {
		s.adminAuthState.fns = nil
		s.adminAuthState.rebuildLocked()

		return
	}

	s.adminAuthState.fns = []func(http.Handler) http.Handler{middleware}
	s.adminAuthState.rebuildLocked()
}

// Use adds a global middleware that runs on ALL routes (public + admin).
// Unlike AdminAuth (which only protects admin routes), this middleware runs on
// every request including the public /oauth2/token endpoint.
//
// Use this to annotate request context without blocking — for example, extracting
// trusted service identity from headers so that TrustedServiceValidator can read it
// during external principal token exchange.
//
// Calling it more than once APPENDS. Middleware runs in registration order, so
// the first registered is outermost — the same convention as chi and net/http.
// It used to replace instead, which silently discarded everything but the last
// registration: a deployer who added a second concern lost the first with no
// error, and since the slot is typically already occupied (annotating trusted
// service identity, say) the loss landed on whatever was registered first
// (#276).
//
// A note on what belongs here. Middleware on this path sees /oauth2/authorize,
// including requests from CIMD clients, which are unregistered and inherently
// third-party. Treat anything registered here as security-relevant on that
// route, and prefer to keep it to context annotation.
//
// Can be called after NewServer and before Start.
//
// Passing nil is IGNORED, not a way to unregister — there is no removal for an
// appending registry, and silently dropping every previously registered
// middleware would be a worse answer than doing nothing. This differs from
// AdminAuth(nil), which does clear, because that one is a single slot.
func (s *Server) Use(middleware func(http.Handler) http.Handler) {
	if middleware == nil {
		return
	}

	s.globalMWState.mu.Lock()
	defer s.globalMWState.mu.Unlock()
	s.globalMWState.fns = append(s.globalMWState.fns, middleware)
	s.globalMWState.rebuildLocked()
}

// SetInteractiveLoginURL supplies the login surface a user agent is sent to when
// a PrincipalResolver reports ErrPrincipalInteractionRequired.
//
// This is the missing half of the resolver contract. A PrincipalResolver returns
// (*Principal, error) and so cannot redirect — it has no ResponseWriter — which
// left a cookie-based resolver with no way to start a login: declining reads as
// "wrong credential type", and failing reads as "bad credential". Neither sends
// the user anywhere. Now the resolver returns the sentinel and ZeroID does the
// redirect, so the resolver still never touches the transport.
//
// The contract:
//
//   - fn is called only after the client and redirect_uri have been validated, so
//     the request it receives is one ZeroID has already vetted.
//   - ZeroID appends return_to, rebuilt from the validated protocol parameters,
//     pointing back at /oauth2/authorize. Your surface should send the user there
//     after authenticating, at which point your resolver should recognise the
//     session it established. return_to deliberately excludes anything else from
//     the inbound query — see redirectToInteractiveLogin — except parameters
//     you allowlist with SetInteractiveLoginPassthroughParams.
//   - Returning "" declines, as does leaving fn nil: the sentinel then degrades
//     to access_denied, because a resolver cannot conjure a surface the
//     deployment does not have.
//   - Honoured on GET only. A POST caller has no user agent to redirect.
//   - return_to is ZeroID's parameter name and is SET on whatever you return, so
//     a target already carrying one loses it. Put your own state elsewhere.
//
// **Your surface must not bounce back to return_to unconditionally.** ZeroID has
// no loop guard here: if the user is returned without a session established —
// they cancelled, cookies are blocked, a third-party-cookie policy intervened —
// your resolver reports the sentinel again and the redirect repeats. Send them
// back only once you can satisfy the resolver, and show them a terminal error
// otherwise.
//
// **Derive the target from configuration, not from the request.** fn receives the
// AuthorizeRequest so the target can vary by tenant, client or locale — but
// building it out of request data turns this into an open redirect, and ZeroID
// does not validate what you return because deployer config is trusted.
//
// Passing nil removes the target. Safe to call after NewServer.
func (s *Server) SetInteractiveLoginURL(fn func(*AuthorizeRequest) string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.interactiveLoginURL = fn
}

// Limits on SetInteractiveLoginPassthroughParams: how many names may be listed,
// and the longest value (in bytes) that is copied rather than dropped.
const (
	MaxInteractiveLoginPassthroughParams   = handler.MaxInteractiveLoginPassthroughParams
	MaxInteractiveLoginPassthroughValueLen = handler.MaxInteractiveLoginPassthroughValueLen
)

// SetInteractiveLoginPassthroughParams names extra /oauth2/authorize query
// parameters that survive the interactive-login round trip: each is copied
// verbatim from the inbound authorize request into the return_to that
// SetInteractiveLoginURL's surface receives, so the resumed request carries it
// too. Use it for an embedder's own hint that is not an OAuth parameter — a
// CLI pre-selecting the project a sign-in is for, for example.
//
// The contract:
//
//   - Names are validated: 1-64 characters of letters, digits, '_', '.' or '-',
//     starting with a letter, at most MaxInteractiveLoginPassthroughParams of
//     them. Any name with protocol or credential meaning at the authorization
//     endpoint (client_id, redirect_uri, scope, state, resource, return_to,
//     code_verifier, client_secret, api_key, …) is refused, compared
//     case-insensitively — passthrough can never override or add to the
//     validated request. An invalid list returns an error and leaves the
//     current list unchanged.
//   - A listed parameter is copied only when it appears exactly once with a
//     non-empty value of at most MaxInteractiveLoginPassthroughValueLen bytes
//     that is valid UTF-8 with no control or format (bidi, zero-width)
//     characters. Anything else is dropped (and logged without
//     its value); the redirect still happens, because the parameter is a hint,
//     not part of the authorization request.
//   - ZeroID does not interpret or validate the value. It is caller input:
//     your login surface must treat it as untrusted and authorize whatever it
//     selects against the signed-in user, exactly as if the user had typed it.
//   - Only the interactive-login redirect is affected. The parameter has no
//     effect on the authorization request, the code, or the token.
//
// Calling with no names clears the list. Safe to call after NewServer.
func (s *Server) SetInteractiveLoginPassthroughParams(names ...string) error {
	validated, err := handler.ValidateInteractiveLoginPassthroughParams(names)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.interactiveLoginPassthrough = validated

	return nil
}

// interactiveLoginPassthroughParams is wired into the handler at build time and
// returns a snapshot of the allowlist. The slice is replaced, never mutated, so
// handing out the stored one is safe.
func (s *Server) interactiveLoginPassthroughParams() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.interactiveLoginPassthrough
}

// resolveInteractiveLoginURL is wired into the handler at build time, so the
// deployer can call SetInteractiveLoginURL any time before Start. Returns "" when
// no target is set, which the handler reads as "decline".
func (s *Server) resolveInteractiveLoginURL(req *service.AuthorizeRequest) string {
	// Snapshot under the lock, then release BEFORE calling the deployer's func —
	// RWMutex is not reentrant, so invoking an arbitrary callback while holding
	// s.mu deadlocks if it touches any locking Server method. Same pattern as
	// canServeAuthorizationCode.
	s.mu.RLock()
	fn := s.interactiveLoginURL
	s.mu.RUnlock()

	if fn == nil {
		return ""
	}

	return fn(req)
}

// SetAuthorizationCodeAvailable overrides ZeroID's guess about whether
// /oauth2/authorize can actually complete an authorization_code flow on this
// deployment. When the answer is false, AS metadata omits the
// authorization_code grant, response_types_supported, the PKCE method list,
// and client_id_metadata_document_supported, so no client discovers a flow it
// cannot finish (#263).
//
// # Why an override exists
//
// ZeroID's built-in guess is "at least one PrincipalResolver is registered".
// That is NECESSARY but NOT SUFFICIENT, and only the deployer knows the
// difference: a resolver that reads its credential from req.Form cannot serve
// a browser GET at all, because Form is bound to the POST body (see
// RegisterPrincipalResolver). A deployment whose resolvers are all form-based
// serves POST fine and 401s every browser redirect — while the default guess
// happily advertises the grant.
//
// So: if your resolvers are form-only, call this with a func returning false
// until you add a header- or cookie-based one. ZeroID cannot introspect what a
// resolver reads, which is why it cannot work this out itself.
//
// A false answer turns the flow OFF, it does not merely stop advertising it:
// /oauth2/authorize answers 503 on both GET and POST. That distinction matters
// to a deployer running a cookie-based resolver, which is safe while POST is
// the only route (SameSite=Lax withholds the cookie on a cross-site POST) and
// CSRF-reachable once a top-level navigation can drive the endpoint. A hatch
// that only edited the discovery document would have left that endpoint live.
//
// A predicate rather than a bool so the answer can change as resolvers are
// registered. Passing nil restores the built-in guess. Safe to call after
// NewServer.
func (s *Server) SetAuthorizationCodeAvailable(fn func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authzCodeAvailable = fn
}

// canServeAuthorizationCode answers the deployer's override when one is set,
// otherwise falls back to the built-in guess (any resolver registered).
func (s *Server) canServeAuthorizationCode() bool {
	// Snapshot under the lock, then release it BEFORE calling the deployer's
	// predicate. Go's RWMutex is not reentrant, so invoking an arbitrary
	// callback while holding s.mu deadlocks the moment that callback touches
	// any Server method that locks — RegisterPrincipalResolver, for one. Same
	// pattern resolvePrincipal uses for the resolver chain.
	s.mu.RLock()
	fn := s.authzCodeAvailable
	resolverCount := len(s.principalResolvers)
	s.mu.RUnlock()

	if fn != nil {
		return fn()
	}

	return resolverCount > 0
}

// SetBackchannelNotifier wires the BackchannelNotifier called when a new CIBA
// authentication request is created. ZeroID ships no built-in notifier; pass
// a deployer-supplied function that delivers the approval prompt out-of-band
// (push, email, SMS, voice). The notifier is invoked on a goroutine so its
// latency cannot block the bc-authorize response; errors are logged and
// recorded on the request row (last_notify_error) for operator debugging.
//
// Can be called any time after NewServer; safe to call concurrently.
func (s *Server) SetBackchannelNotifier(fn BackchannelNotifier) {
	if s.backchannelSvc == nil {
		return
	}
	if fn == nil {
		s.backchannelSvc.SetNotifier(nil)
		return
	}
	s.backchannelSvc.SetNotifier(func(ctx context.Context, n service.BackchannelNotification) error {
		return fn(ctx, BackchannelNotification{
			AuthReqID:            n.AuthReqID,
			AccountID:            n.AccountID,
			ProjectID:            n.ProjectID,
			ClientID:             n.ClientID,
			LoginHint:            n.LoginHint,
			GroupHint:            n.GroupHint,
			Scope:                n.Scope,
			BindingMessage:       n.BindingMessage,
			ExpiresAt:            n.ExpiresAt,
			AuthorizationDetails: n.AuthorizationDetails,
			FourEyes:             n.FourEyes,
			RequesterOwner:       n.RequesterOwner,
			RequesterSub:         n.RequesterSub,
			RequesterActor:       n.RequesterActor,
		})
	})
}

// SetAAuthConsentNotifier sets the notifier the AAuth Person Server calls
// when a request waits on a person, to prompt them out of band. ZeroID ships
// none. Without one (and without aauth.person_server.interaction_url), an
// agent whose request needs its person is told user_unreachable. A no-op
// when the Person Server is off. Safe to call at any time; nil clears it.
func (s *Server) SetAAuthConsentNotifier(fn AAuthConsentNotifier) {
	if s.personServer == nil {
		return
	}
	s.personServer.SetNotifier(fn)
}

// coHostedPersonServer is the Person Server's issuer when it is on: the ps
// of agents that name none.
func coHostedPersonServer(cfg Config) string {
	if !cfg.AAuth.PersonServer.Enabled {
		return ""
	}
	return cfg.AAuthPersonServerIssuer()
}

// SetRevocationNotifier wires the RevocationNotifier called after every
// token/credential revocation commits. ZeroID ships
// no built-in notifier and owns no fan-out (no Redis, no bus); pass a
// deployer-supplied function that propagates the revocation to its own
// infrastructure — typically publishing to a Redis deny-set channel so
// resource servers can block the revoked JTI before its TTL elapses.
//
// The notifier fires exactly once per revoked JTI across every revocation
// path: the RFC 7009 /oauth2/token/revoke flow, CredentialService.RevokeCredential
// and RotateCredential, RevokeAllActiveForIdentity (identity deactivation), the
// CAE high/critical-severity signal cascade, and refresh-token reuse/replay
// revocation. A cascade revoking N tokens fires N times.
//
// Dispatch is asynchronous (detached goroutine parented on the server's
// lifecycle context) so notifier latency never blocks the request that caused
// the revocation; notifier errors are logged, not propagated. The revocation
// itself has already committed before the notifier fires.
//
// Can be called any time after NewServer; safe to call concurrently. Passing
// nil clears the notifier. When unset (the default), revocation behaviour is
// unchanged — no new required config.
// SetPrincipalRevocationNotifier installs the per-person revocation notifier.
// See PrincipalRevocationNotifier for the contract. Passing nil clears it, and
// with none installed, revocation behaviour is unchanged.
func (s *Server) SetPrincipalRevocationNotifier(fn PrincipalRevocationNotifier) {
	if s.credentialSvc == nil {
		return
	}

	if fn == nil {
		s.credentialSvc.SetPrincipalRevocationNotifier(nil)

		return
	}

	s.credentialSvc.SetPrincipalRevocationNotifier(func(ctx context.Context, e service.PrincipalRevocationEvent) error {
		return fn(ctx, PrincipalRevocationEvent{
			AccountID:              e.AccountID,
			Subject:                e.Subject,
			Reason:                 e.Reason,
			RevokedAt:              e.RevokedAt,
			CredentialsRevoked:     e.CredentialsRevoked,
			RefreshFamiliesRevoked: e.RefreshFamiliesRevoked,
		})
	})
}

func (s *Server) SetRevocationNotifier(fn RevocationNotifier) {
	if s.revocationDispatcher == nil {
		return
	}
	if fn == nil {
		s.revocationDispatcher.SetNotifier(nil)
		return
	}
	s.revocationDispatcher.SetNotifier(func(ctx context.Context, e service.RevocationEvent) error {
		return fn(ctx, RevocationEvent{
			JTI:        e.JTI,
			IdentityID: e.IdentityID,
			AccountID:  e.AccountID,
			ProjectID:  e.ProjectID,
			ExpiresAt:  e.ExpiresAt,
			Reason:     e.Reason,
			RevokedAt:  e.RevokedAt,
		})
	})
}

// SetRevocationNotifyDispatchSync forces synchronous revocation-notifier
// dispatch. Test-only — production must keep async dispatch (the default) so
// notifier latency cannot block the request that triggered the revocation.
func (s *Server) SetRevocationNotifyDispatchSync(sync bool) {
	if s.revocationDispatcher == nil {
		return
	}
	s.revocationDispatcher.SetDispatchSync(sync)
}

// RegisterAuthorizationDetailValidator wires a deployer-supplied per-type
// validator for RFC 9396 RAR `authorization_details` entries. Invoked at
// bc-authorize time for every element whose `type` discriminator matches.
//
// The registry is strictly per-`type`. Unregistered `type` values pass
// outer-shape validation and are forwarded to the BackchannelNotifier
// with no extra checks — there is no catch-all / fallback registration.
// A strict allowlist that rejects unknown `type` values during the
// bc-authorize call is not expressible via this hook today; the
// BackchannelNotifier fires after the response is sent, so a
// notifier-side rejection records `last_notify_error` but does not
// surface to the client as a 400. Deployers needing that policy must
// front zeroid with a thin shim that screens `authorization_details`
// before forwarding.
//
// Registering twice with the same type replaces the previous validator;
// passing nil unregisters. Safe to call any time after NewServer.
func (s *Server) RegisterAuthorizationDetailValidator(typ string, fn AuthorizationDetailValidator) {
	if s.backchannelSvc == nil {
		return
	}

	if fn == nil {
		s.backchannelSvc.UnregisterAuthorizationDetailValidator(typ)
		return
	}

	// Wrap the public-typed validator into the service-internal alias so the
	// service layer stays decoupled from the top-level package's type names.
	s.backchannelSvc.RegisterAuthorizationDetailValidator(typ, service.AuthorizationDetailValidator(fn))
}

// SetFederatedPersonResolver installs the hook that resolves the person in
// an IdP token to the deployer's user on ID-JAG redemption and the ID-token
// exchange. It runs before any single-use credential is
// consumed. nil removes it: static issuers then keep the IdP subject as sub,
// and issuer rows refuse to mint. Safe to call at any time.
func (s *Server) SetFederatedPersonResolver(fn FederatedPersonResolver) {
	s.oauthSvc.SetFederatedPersonResolver(fn)
}

// SetPersonGrantResolver installs the deployer's person-grant hook. Every token
// minted for a person is then bounded by the ceiling fn returns: in enforce
// mode the issued scope is the request (or its default) ∩ the ceiling and a
// request that leaves nothing is refused; in shadow mode issuance is unchanged
// and each narrowing, refusal or resolver failure is logged as
// person_scope_ceiling_violation and counted in
// zeroid_person_scope_ceiling_total. In both modes the returned roles are
// stamped as the `roles` claim on the person's own token. PersonGrantModeOff
// removes the hook (fn is ignored). A nil fn with shadow or enforce, an empty
// mode or an unknown one is rejected and the hook left unchanged, so a wiring
// mistake fails loudly instead of turning the ceiling off.
//
// Can be called any time after NewServer; safe to call concurrently.
func (s *Server) SetPersonGrantResolver(fn PersonGrantResolver, mode PersonGrantMode) error {
	return s.credentialSvc.SetPersonGrantResolver(fn, mode)
}

// SetScopeRulesMode sets token.scope_rules at runtime. In ScopeRulesModeShadow
// every grant (authorization_code, refresh_token, api_key,
// client_credentials, jwt_bearer, token exchange, ID-token exchange, ID-JAG
// and CIBA) is evaluated against the stricter scope issuance rules, and each
// request whose outcome they would change is logged as
// scope_rule_would_change and counted in
// zeroid_scope_rule_would_change_total. Nothing is enforced: every token and
// every response is exactly what ScopeRulesModeOff produces. In
// ScopeRulesModeEnforce the same evaluation decides the outcome: a request
// that names no scope is issued only an API key's own scopes or an audience
// profile's, and otherwise none; a scope no deployer-controlled ceiling lists,
// or a request that would be narrowed, is refused whole; a delegation that
// names no scope is issued none; and every scope refusal at the token endpoint
// is answered invalid_scope. Any other request refused with the mode off
// stays refused. Each request changed is recorded the same way, with
// mode=enforce. Roll out off, then shadow, then enforce. In both modes the
// internal service grants, which issue no scopes, are not evaluated, and
// reserved scopes (SetReservedScopes) are left to their own rules. An empty or
// unknown mode is rejected and the setting left unchanged. See
// docs/scope-ceilings.md, "Stricter scope rules".
//
// Can be called any time after NewServer; safe to call concurrently.
func (s *Server) SetScopeRulesMode(mode ScopeRulesMode) error {
	return s.credentialSvc.SetScopeRulesMode(mode)
}

// SetReservedScopes reserves scope prefixes for the deployer's own APIs
// (Highflame: "highflame."). A reserved scope is written onto an API key only
// in a WithReservedScopeWrite context, and issued only on the api_key grant
// from a key whose row lists it, linked to a service identity with a recorded
// creator (named in owner_user_id), after authorize allows it. Every other
// path refuses it. Tokens carrying one last at most maxTTL
// (0 = no extra cap; a negative or sub-second maxTTL is refused). Prefixes
// with a nil authorize are refused; no prefixes turns it off.
//
// Can be called any time after NewServer; safe to call concurrently.
func (s *Server) SetReservedScopes(prefixes []string, authorize ReservedScopeAuthorizer, maxTTL time.Duration) error {
	return s.reservedScopes.Set(prefixes, authorize, maxTTL)
}

// SetApproverAuthorizer installs the hook consulted on CIBA approve/deny for
// requests carrying a group_hint, when backchannel.enforce_hints is shadow or
// on. zeroid treats group_hint as opaque; the authorizer decides whether the
// approver satisfies it (e.g. holds the named role). The built-in login_hint
// and four_eyes checks run first. With no authorizer installed, group_hint
// requests fail the check with reason "no approver authorizer configured".
// Passing nil removes the hook.
//
// Can be called any time after NewServer; safe to call concurrently.
func (s *Server) SetApproverAuthorizer(a ApproverAuthorizer) {
	if s.backchannelSvc == nil {
		return
	}
	s.backchannelSvc.SetApproverAuthorizer(a)
}

// SetBackchannelRequireApproverIdentity toggles
// backchannel.require_approver_identity at runtime. Turning it off while
// backchannel.enforce_hints is shadow or on is rejected and the setting
// unchanged; set enforce_hints to off first.
func (s *Server) SetBackchannelRequireApproverIdentity(require bool) error {
	if s.backchannelSvc == nil {
		return nil
	}
	return s.backchannelSvc.SetRequireApproverIdentity(require)
}

// SetBackchannelEnforceHints sets backchannel.enforce_hints ("off", "shadow"
// or "on") at runtime. An unknown mode, or shadow/on while
// backchannel.require_approver_identity is false, is rejected and the setting
// unchanged.
func (s *Server) SetBackchannelEnforceHints(mode string) error {
	if s.backchannelSvc == nil {
		return nil
	}
	return s.backchannelSvc.SetEnforceHints(mode)
}

// SetBackchannelNotifyDispatchSync forces synchronous notifier dispatch.
// Test-only — production must keep async dispatch (the default) so notifier
// latency cannot block the bc-authorize response.
func (s *Server) SetBackchannelNotifyDispatchSync(sync bool) {
	if s.backchannelSvc == nil {
		return
	}
	s.backchannelSvc.SetNotifyDispatchSync(sync)
}

// SetAttestationPermissive flips the missing-policy bypass on the attestation
// verify path at runtime. The initial value is taken from
// cfg.Attestation.AllowUnsafeDevStub at NewServer time; this setter is the
// escape hatch for integration tests that need to exercise both modes against
// the same server instance. Production deployments should set the flag via
// configuration and never call this.
func (s *Server) SetAttestationPermissive(enabled bool) {
	s.attestationSvc.SetPermissive(enabled)
}

// SetDPoPRequired toggles mandatory DPoP on /oauth2/token at runtime.
// Mirrors the token.require_dpop config gate: when true, issuance without a
// valid RFC 9449 proof is refused with invalid_dpop_proof and the AS
// metadata advertises dpop_bound_access_tokens_required: true.
func (s *Server) SetDPoPRequired(required bool) {
	s.apiHandler.SetDPoPRequired(required)
}

// SetRegistrationEndpoint sets the registration_endpoint advertised in both AS
// metadata documents (/.well-known/oauth-authorization-server and
// /.well-known/openid-configuration). It is the programmatic form of
// token.registration_endpoint (ZEROID_REGISTRATION_ENDPOINT), for embedders that
// configure the server in code.
//
// RFC 8414 §2 lets registration_endpoint be any URL, so a deployment that runs
// client registration somewhere other than ZeroID's own /oauth2/register — which
// requires an initial access token and registers machine clients only — can
// advertise that endpoint instead. Only the advertisement changes; ZeroID's own
// /oauth2/register stays mounted with its existing gate.
//
// The value is checked against the server's configured token.issuer with the
// same rules as config load: an absolute, canonical https URL without
// user-info, fragment, whitespace or control characters, with an ASCII host and
// a port (if any) in 1-65535; http is accepted only for a loopback host or when
// the issuer is itself http. An invalid value returns an error and leaves the
// advertised endpoint unchanged. Empty restores the default,
// {issuer}/oauth2/register. Safe to call at runtime.
func (s *Server) SetRegistrationEndpoint(endpoint string) error {
	if err := validateRegistrationEndpoint(endpoint, s.cfg.Token.Issuer); err != nil {
		return err
	}
	s.apiHandler.SetRegistrationEndpoint(endpoint)

	return nil
}

// SetRequireTokenInspectionAuth toggles strict client authentication on the
// introspection (RFC 7662) and revocation (RFC 7009) endpoints. Mirrors the
// token.allow_unauthenticated_token_inspection config gate (require ==
// !allow); exposed so integration tests can exercise both postures on one
// server without restarting it.
func (s *Server) SetRequireTokenInspectionAuth(require bool) {
	s.oauthSvc.SetRequireTokenInspectionAuth(require)
}

// SetLegacyPublicClientInspection mirrors token.legacy_public_client_inspection;
// exposed so an embedder can set it in code and a test can flip it.
func (s *Server) SetLegacyPublicClientInspection(legacy bool) {
	s.oauthSvc.SetLegacyPublicClientInspection(legacy)
}

// SetInspectionTrustedServices mirrors token.inspection_trusted_services: the
// services, as the TrustedServiceValidator names them, that may introspect
// without client credentials.
func (s *Server) SetInspectionTrustedServices(names []string) {
	s.oauthSvc.SetInspectionTrustedServices(names)
}

// SetAllowUnverifiedExternalPrincipalSubject mirrors the
// token.allow_unverified_external_principal_subject config key: when true, the
// external-principal exchange accepts a presented subject_token without
// verifying it, as it did before subject verification. Exposed for embedders
// that build Config in code, and so integration tests can exercise both
// postures on one server.
func (s *Server) SetAllowUnverifiedExternalPrincipalSubject(allow bool) {
	s.oauthSvc.SetAllowUnverifiedExternalPrincipalSubject(allow)
}

// SetRefreshReuseGrace sets the refresh-token reuse grace window: how long
// after a rotation a second presentation of the rotated-out refresh token is
// refused as a concurrent retry instead of revoking its family. Mirrors the
// token.refresh_reuse_grace_seconds config key (0 = no grace, strict RFC
// 9700); negative values are treated as 0. Exposed so integration tests can
// exercise several windows on one server without restarting it.
func (s *Server) SetRefreshReuseGrace(d time.Duration) {
	s.refreshTokenSvc.SetReuseGrace(d)
	s.cleanupWorker.SetRefreshReuseGrace(d)
}

// SetBackchannelPingTransport overrides the outbound HTTP RoundTripper used
// for CIBA ping callbacks. Tests inject a capturing RoundTripper here so
// they can assert on the outbound request without standing up a real
// httptest listener. Pass nil to restore the default transport.
func (s *Server) SetBackchannelPingTransport(rt http.RoundTripper) {
	if s.backchannelSvc == nil {
		return
	}
	s.backchannelSvc.SetPingTransport(rt)
}

// SetBackchannelPingDispatchSync forces synchronous ping dispatch — test-only.
func (s *Server) SetBackchannelPingDispatchSync(sync bool) {
	if s.backchannelSvc == nil {
		return
	}
	s.backchannelSvc.SetPingDispatchSync(sync)
}

// SetTrustedServiceValidator sets the validator used during external principal
// token exchange (RFC 8693) to verify the caller is a trusted internal service.
// The validator reads from context (populated by deployer-provided global middleware
// via Server.Use). When nil (default), external principal exchange is disabled.
//
// Passing nil disables external principal exchange, as the default does. It used
// to wrap the nil in a non-nil closure, so the service saw a validator that
// existed and called it — turning "disabled" into a nil-deref panic on the first
// external-principal exchange, which is both the opposite of what this godoc
// promised and a crash on a request path rather than at startup.
//
// Can be called after NewServer and before Start.
func (s *Server) SetTrustedServiceValidator(v TrustedServiceValidator) {
	if v == nil {
		s.oauthSvc.SetTrustedServiceValidator(nil)

		return
	}

	s.oauthSvc.SetTrustedServiceValidator(func(ctx context.Context) (string, error) {
		return v(ctx)
	})
}

// Router returns the chi.Router for custom route mounting.
func (s *Server) Router() chi.Router {
	return s.router
}

// RunCleanupOnce runs a single pass of the cleanup worker — credential /
// proof / auth-code row deletes plus the identity-expiry sweep. Exposed so
// integration tests can drive a deterministic sweep without spinning up
// the periodic loop. Production callers should let Start manage timing.
func (s *Server) RunCleanupOnce(ctx context.Context) {
	s.cleanupWorker.RunOnce(ctx)
}

// RunAAuthPersonServerRevocationsOnce runs one pass of the AAuth
// person-server revocation worker and returns how many revocations reached a
// terminal outcome. Exposed so integration tests can drive it
// deterministically; Start runs it periodically. A no-op without aauth.
func (s *Server) RunAAuthPersonServerRevocationsOnce(ctx context.Context) (int, error) {
	if s.aauthProvider == nil {
		return 0, nil
	}
	return s.aauthProvider.SendPersonServerRevocations(ctx)
}

// revocationClient is the HTTP client that revokes agent tokens at person
// servers: the one WithAAuthRevocationHTTPClient supplied, else an
// SSRF-guarded one.
func revocationClient(embedder *http.Client, allowPrivate bool) *http.Client {
	if embedder != nil {
		return embedder
	}
	return attestation.NewSSRFGuardedHTTPClient(allowPrivate)
}

// SetHandler overrides the HTTP handler used by the server.
// Call this after NewServer and before Start to mount ZeroID's router
// under a path prefix or wrap it in an outer router.
//
// Example — mount all routes under /prefix:
//
//	outer := chi.NewRouter()
//	outer.Mount("/prefix", srv.Router())
//	srv.SetHandler(outer)
//	srv.Start()
func (s *Server) SetHandler(h http.Handler) {
	s.http.Handler = h
}

// GetIdentity returns the identity with the given ID for the specified tenant.
// Returns an error if the identity is not found or does not belong to the tenant.
func (s *Server) GetIdentity(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	return s.identitySvc.GetIdentity(ctx, id, accountID, projectID)
}

// ErrClientNotOwned is returned by EnsureClient when a client with the
// seed's client_id already exists and the seed cannot show it is the seed's
// own (see ownsExistingClient): for a linked seed, the row is linked to
// another identity or none, or was not registered by seeding; for an unlinked
// seed, the row is linked, was registered dynamically, or differs from the
// seed in whether it authenticates. EnsureClient refuses rather than
// rewriting that row, because whoever registered it first may hold its
// credential. Remove the row (or rename the seed) to proceed.
var ErrClientNotOwned = errors.New("oauth client exists and is not owned by this seed")

// IsRegisteredBy reports whether the identity identityID, in the given
// tenant, was registered by the identity parent names: whether that identity
// is its parent (parent_identity_id), and that parent and every identity
// above it are still active and unexpired. Name the parent by id, by WIMSE
// URI, or both, as with WithCallerIdentity. Only the direct parent counts: an
// identity is not registered by its grandparent. An identity outside the
// tenant, one with no parent, a reference that names no identity in the
// tenant, or a parent that is not active reports false; an error means the
// lookup itself failed.
//
// Use it to authorize a calling identity's changes to identities it
// registered, for example in the AdminAuth layer:
//
//	caller := zeroid.CallerIdentity{WIMSEURI: claims.Subject}
//	ok, err := srv.IsRegisteredBy(ctx, targetID, caller, claims.AccountID, claims.ProjectID)
func (s *Server) IsRegisteredBy(ctx context.Context, identityID string, parent CallerIdentity, accountID, projectID string) (bool, error) {
	return s.identitySvc.IsRegisteredBy(ctx, identityID, parent, accountID, projectID)
}

// EnsureClient registers an OAuth client if it doesn't exist, or updates it if the
// config has changed. Idempotent — safe to call on every startup.
// Does not regenerate client_secret on update (secrets are rotated explicitly).
//
// It is the operator's seeding path, so it may register a client id the
// deployment reserved (ReservedClientIDsConfig), which every tenant-facing
// registration path refuses. A deployer that calls it on behalf of anyone
// else must choose the client id itself, never take it from the caller.
//
// An existing row is updated only when it is the seed's own, and is otherwise
// refused with ErrClientNotOwned (see ownsExistingClient). Link a service's
// client to its identity with cfg.IdentityID: that link is what proves a row
// is the seed's, since a client_id is only a name anyone could have
// registered first.
func (s *Server) EnsureClient(ctx context.Context, cfg OAuthClientConfig) error {
	existing, err := s.oauthClientSvc.GetClientByClientID(ctx, cfg.ClientID)
	if errors.Is(err, service.ErrOAuthClientNotFound) {
		_, _, regErr := s.oauthClientSvc.RegisterClient(ctx, service.RegisterClientRequest{
			ClientID:                     cfg.ClientID,
			Name:                         cfg.Name,
			Description:                  cfg.Description,
			Confidential:                 cfg.Confidential,
			TokenEndpointAuthMethod:      cfg.TokenEndpointAuthMethod,
			GrantTypes:                   cfg.GrantTypes,
			Scopes:                       cfg.Scopes,
			RedirectURIs:                 cfg.RedirectURIs,
			AccessTokenTTL:               cfg.AccessTokenTTL,
			RefreshTokenTTL:              cfg.RefreshTokenTTL,
			JWKSURI:                      cfg.JWKSURI,
			JWKS:                         cfg.JWKS,
			SoftwareID:                   cfg.SoftwareID,
			SoftwareVersion:              cfg.SoftwareVersion,
			Contacts:                     cfg.Contacts,
			Metadata:                     cfg.Metadata,
			IdentityID:                   cfg.IdentityID,
			ClientNotificationEndpoint:   cfg.ClientNotificationEndpoint,
			BackchannelTokenDeliveryMode: cfg.BackchannelTokenDeliveryMode,
			AllowReservedClientID:        true,
		})
		if !errors.Is(regErr, service.ErrOAuthClientAlreadyExists) {
			return regErr
		}
		// Another replica seeding at the same moment registered it first.
		// Read that row and treat it like any existing one: adopted only if
		// it is this seed's.
		existing, err = s.oauthClientSvc.GetClientByClientID(ctx, cfg.ClientID)
	}
	if err != nil {
		// A lookup that failed for any other reason (the store is down) is not
		// "no such client": registering on top of it would only fail later
		// with a less useful error.
		return fmt.Errorf("look up oauth client %q: %w", cfg.ClientID, err)
	}

	if err := ownsExistingClient(existing, cfg); err != nil {
		return err
	}

	// Client exists — update mutable fields from config.
	// Secret is NOT touched (rotated explicitly via RotateSecret).
	updated := false

	// An unlinked seed adopting a row it did not register (one registered
	// before seeding recorded itself, or through the admin route): say so
	// once, and record the row as seeded from now on.
	if existing.RegistrationSource != domain.RegistrationSourceSeed {
		log.Warn().Str("client_id", cfg.ClientID).Str("registration_source", existing.RegistrationSource).
			Msg("EnsureClient adopted an existing client it did not register; check it is the operator's own")
		existing.RegistrationSource = domain.RegistrationSourceSeed
		updated = true
	}

	if cfg.Name != "" && cfg.Name != existing.Name {
		existing.Name = cfg.Name
		updated = true
	}
	if cfg.Description != "" && cfg.Description != existing.Description {
		existing.Description = cfg.Description
		updated = true
	}
	if cfg.GrantTypes != nil && !slicesEqual(cfg.GrantTypes, existing.GrantTypes) {
		existing.GrantTypes = cfg.GrantTypes
		updated = true
	}
	if cfg.Scopes != nil && !slicesEqual(cfg.Scopes, existing.Scopes) {
		existing.Scopes = cfg.Scopes
		updated = true
	}
	if cfg.RedirectURIs != nil && !slicesEqual(cfg.RedirectURIs, existing.RedirectURIs) {
		existing.RedirectURIs = cfg.RedirectURIs
		updated = true
	}
	if cfg.AccessTokenTTL > 0 && cfg.AccessTokenTTL != existing.AccessTokenTTL {
		existing.AccessTokenTTL = cfg.AccessTokenTTL
		updated = true
	}
	if cfg.RefreshTokenTTL > 0 && cfg.RefreshTokenTTL != existing.RefreshTokenTTL {
		existing.RefreshTokenTTL = cfg.RefreshTokenTTL
		updated = true
	}
	// token_endpoint_auth_method and its key material are reconciled like any
	// other config-declared field. They were previously omitted, which was
	// harmless while the method was decorative — it is now the field that
	// decides which credential authenticates the client, so leaving it
	// unreconciled meant a deployer could set private_key_jwt + jwks_uri in
	// config, restart, get no error and no log line, and still be running a
	// client_secret_basic client whose old secret authenticates on every grant.
	// That is the same advertised-but-silently-inert failure this change exists
	// to remove, reproduced on the programmatic registration surface.
	//
	// UpdateClient validates the resulting combination, so an incoherent config
	// (private_key_jwt with no keys, or alongside a stored secret) surfaces as
	// an error here rather than persisting.
	if cfg.TokenEndpointAuthMethod != "" && cfg.TokenEndpointAuthMethod != existing.TokenEndpointAuthMethod {
		existing.TokenEndpointAuthMethod = cfg.TokenEndpointAuthMethod
		updated = true
	}
	// A service moving to its platform's workload token drops every credential
	// it held before: a key set or secret left on the row is one the new
	// method never checks. Dropping one only removes a way in.
	if existing.TokenEndpointAuthMethod == ClientAuthMethodWorkloadToken {
		if len(existing.JWKS) > 0 || existing.JWKSURI != "" || existing.ClientSecret != "" {
			existing.JWKS, existing.JWKSURI = nil, ""
			existing.ClientSecret, existing.ClientSecretExpiresAt = "", nil
			updated = true
		}
	}
	if len(cfg.JWKS) > 0 && !bytes.Equal(cfg.JWKS, existing.JWKS) {
		existing.JWKS = cfg.JWKS
		updated = true
	}
	if cfg.JWKSURI != "" && cfg.JWKSURI != existing.JWKSURI {
		existing.JWKSURI = cfg.JWKSURI
		updated = true
	}
	if cfg.ClientNotificationEndpoint != "" && cfg.ClientNotificationEndpoint != existing.ClientNotificationEndpoint {
		existing.ClientNotificationEndpoint = cfg.ClientNotificationEndpoint
		updated = true
	}
	if cfg.BackchannelTokenDeliveryMode != "" && cfg.BackchannelTokenDeliveryMode != existing.BackchannelTokenDeliveryMode {
		existing.BackchannelTokenDeliveryMode = cfg.BackchannelTokenDeliveryMode
		updated = true
	}

	if !updated {
		return nil
	}

	existing.UpdatedAt = time.Now()

	return s.oauthClientSvc.UpdateClient(ctx, existing)
}

// ServiceIdentityConfig describes an identity a deployment's own service
// authenticates as, seeded by Server.EnsureServiceIdentity.
type ServiceIdentityConfig struct {
	// AccountID and ProjectID are the tenant the identity lives in. For a
	// platform service that is the deployment's own tenant, never a
	// customer's.
	AccountID string
	ProjectID string
	// ExternalID names the service within the tenant; it is also the last
	// segment of the identity's WIMSE URI.
	ExternalID string
	// Name is the display name. Empty uses ExternalID.
	Name string
	// OwnerUserID is accountable for the identity. Required, as for every
	// native identity. An existing identity is updated to it.
	OwnerUserID string
	// TrustLevel defaults to first_party.
	TrustLevel domain.TrustLevel
}

// reconcileServiceIdentity brings an existing service identity's owner in
// line with the deployment's config: the deployer's admin routes may not reach
// the tenant it lives in, so this is the only way to change it. An identity
// that is not active is logged, not reactivated: someone switched it off, and
// every token for that service is refused until someone looks.
func (s *Server) reconcileServiceIdentity(ctx context.Context, id *domain.Identity, cfg ServiceIdentityConfig) (*domain.Identity, error) {
	if id.Status != domain.IdentityStatusActive {
		log.Warn().Str("external_id", id.ExternalID).Str("status", string(id.Status)).
			Msg("service identity is not active: every token for this service is refused")
	}
	if cfg.OwnerUserID == "" || cfg.OwnerUserID == id.OwnerUserID {
		return id, nil
	}
	updated, err := s.identitySvc.UpdateIdentity(ctx, id.ID, id.AccountID, id.ProjectID,
		service.UpdateIdentityRequest{OwnerUserID: cfg.OwnerUserID})
	if err != nil {
		return nil, fmt.Errorf("ensure service identity %q: update owner: %w", id.ExternalID, err)
	}
	log.Info().Str("external_id", id.ExternalID).Str("from", id.OwnerUserID).Str("to", cfg.OwnerUserID).
		Msg("service identity owner updated to the configured owner")
	return updated, nil
}

// ErrServiceIdentityConflict is returned by EnsureServiceIdentity when an
// identity with the requested external id exists in the tenant and is not a
// service identity. It is not adopted: it belongs to whoever registered it.
var ErrServiceIdentityConflict = errors.New("identity exists and is not a service identity")

// EnsureServiceIdentity returns the service identity named by cfg.ExternalID
// in cfg's tenant, registering it (identity_type service) when it does not
// exist. Idempotent, so safe to call on every start, and safe across replicas
// starting at once.
//
// An existing service identity is returned as it is: its status, trust level,
// keys and policy are not rewritten, so an operator who suspends a service
// identity keeps it suspended across restarts. It is adopted whoever created
// it, so the tenant that holds service identities must not be writable by
// anyone else. An existing identity of any other type is refused with
// ErrServiceIdentityConflict.
//
// Pair it with EnsureClient and OAuthClientConfig.IdentityID to give the
// service a client linked to this identity.
func (s *Server) EnsureServiceIdentity(ctx context.Context, cfg ServiceIdentityConfig) (*domain.Identity, error) {
	if cfg.AccountID == "" || cfg.ProjectID == "" || cfg.ExternalID == "" {
		return nil, errors.New("ensure service identity: account_id, project_id and external_id are required")
	}
	get := func() (*domain.Identity, error) {
		id, err := s.identitySvc.GetIdentityByExternalID(ctx, cfg.ExternalID, cfg.AccountID, cfg.ProjectID)
		if err != nil {
			return nil, err
		}
		if id.IdentityType != domain.IdentityTypeService {
			return nil, fmt.Errorf("%w: external_id %q is a %s identity", ErrServiceIdentityConflict, cfg.ExternalID, id.IdentityType)
		}
		return id, nil
	}
	existing, err := get()
	if err == nil {
		return s.reconcileServiceIdentity(ctx, existing, cfg)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	name := cfg.Name
	if name == "" {
		name = cfg.ExternalID
	}
	trust := cfg.TrustLevel
	if trust == "" {
		trust = domain.TrustLevelFirstParty
	}
	created, err := s.identitySvc.RegisterIdentity(ctx, service.RegisterIdentityRequest{
		AccountID:    cfg.AccountID,
		ProjectID:    cfg.ProjectID,
		ExternalID:   cfg.ExternalID,
		Name:         name,
		IdentityType: domain.IdentityTypeService,
		TrustLevel:   trust,
		OwnerUserID:  cfg.OwnerUserID,
		CreatedBy:    cfg.OwnerUserID,
	})
	if errors.Is(err, service.ErrIdentityAlreadyExists) {
		// Another replica registered it first, perhaps with another owner.
		existing, err := get()
		if err != nil {
			return nil, err
		}
		return s.reconcileServiceIdentity(ctx, existing, cfg)
	}
	return created, err
}

// ownsExistingClient decides whether an existing client row is the seed's
// own, so EnsureClient may update it in place.
//
//   - A seed linked to an identity owns only a row that EnsureClient itself
//     registered (registration_source "seed") linked to that same identity.
//     A row linked elsewhere, to nothing, or registered through another path
//     was registered by someone else (or before the link existed) and is not
//     adopted.
//   - An unlinked seed never owns a linked row: the link makes the row a
//     credential of that identity's tenant, and rewriting its redirect URIs,
//     scopes or keys from the seed would hand the seed's configuration to it.
//   - An unlinked seed owns an unlinked, non-dynamic row only when both are
//     public, or both authenticate: a public seed must not adopt a row whose
//     secret or key someone else holds, and a confidential seed must not
//     adopt a public row someone else registered. Moving between the
//     confidential methods (client_secret_* to private_key_jwt) stays
//     allowed, as before.
//
// For an unlinked seed, nothing here can tell a squatter's row from one an
// earlier release of EnsureClient registered (both read "internal"), so such
// a row is adopted, logged, and marked as seeded. Seed service clients with
// IdentityID, which is held to the stricter rule.
func ownsExistingClient(existing *domain.OAuthClient, cfg OAuthClientConfig) error {
	// The message names the way out: an operator meets it at startup, often
	// right after an upgrade that introduced this check.
	notOwned := func(why string) error {
		return fmt.Errorf("%w: client_id %q %s; delete that client or give the seed another client_id",
			ErrClientNotOwned, cfg.ClientID, why)
	}
	if cfg.IdentityID != "" {
		if existing.IdentityID == nil || *existing.IdentityID != cfg.IdentityID {
			return notOwned("is not linked to the seed's identity")
		}
		// Linked to the right identity is not enough: anyone who can register
		// a client in that identity's tenant can link one to it before the
		// first seed runs, and would keep its credential. Only a row this
		// seeding path created is adopted.
		if existing.RegistrationSource != domain.RegistrationSourceSeed {
			return notOwned("was not registered by seeding")
		}
		return nil
	}
	if existing.IdentityID != nil {
		return notOwned("is linked to an identity and the seed is not")
	}
	// A dynamically registered client's registrant holds a registration
	// access token and could rewrite the seed's configuration through RFC 7592.
	if existing.RegistrationSource == "dynamic" {
		return notOwned("was registered dynamically")
	}
	if seedIsPublicClient(cfg) != (existing.TokenEndpointAuthMethod == "none" || existing.TokenEndpointAuthMethod == "") {
		return notOwned("differs from the seed in whether it authenticates " +
			"(a seed for a confidential client sets Confidential, or a client_secret_* or private_key_jwt TokenEndpointAuthMethod)")
	}
	return nil
}

// seedIsPublicClient reports whether a seed registers a public client: one
// that does not authenticate (token_endpoint_auth_method "none"). It applies
// the defaults RegisterClient does when the method is not given.
func seedIsPublicClient(cfg OAuthClientConfig) bool {
	if cfg.TokenEndpointAuthMethod != "" {
		return cfg.TokenEndpointAuthMethod == "none"
	}
	return !cfg.Confidential
}

// IsReservedClientID reports whether clientID is reserved for the operator
// (ReservedClientIDsConfig). A deployer that registers clients on someone
// else's behalf through EnsureClient, which accepts reserved ids, can use it
// to refuse a caller-chosen reserved id itself.
func (s *Server) IsReservedClientID(clientID string) bool {
	return s.oauthClientSvc.IsReservedClientID(clientID)
}

// slicesEqual returns true if two string slices have the same elements in order.
func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// ──────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ──────────────────────────────────────────────────────────────────────────────

// callerLogging adds the caller to the global logger once per process: a
// process may build several servers (tests, embedders), and reassigning
// log.Logger on each would stack a caller hook per server and race any
// goroutine still logging (zerolog's level is set atomically; the logger
// is not).
var callerLogging sync.Once

func initLogging(logLevel string) {
	level, err := zerolog.ParseLevel(logLevel)
	if err != nil {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)
	callerLogging.Do(func() { log.Logger = log.With().Caller().Logger() })
}

func initDatabase(databaseURL string, maxOpenConns, maxIdleConns int) (*bun.DB, error) {
	sqldb := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(databaseURL)))

	// Tolerate transient cross-service startup races (postgres still
	// binding 5432 while we boot in parallel) instead of fatal-quitting
	// on first Ping. Bounded retry; genuine misconfig still surfaces
	// after the budget elapses.
	if err := database.WaitForReachable(context.Background(), sqldb, database.WaitOptions{}); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	sqldb.SetMaxOpenConns(maxOpenConns)
	sqldb.SetMaxIdleConns(maxIdleConns)
	sqldb.SetConnMaxLifetime(30 * time.Minute)
	sqldb.SetConnMaxIdleTime(5 * time.Minute)

	// Ignore columns this version does not know. A rolling deploy or a
	// rollback runs this binary against a schema that a newer version's
	// migration has already extended; without this, every RETURNING * or
	// SELECT * into a model fails with "does not have column", after the
	// statement itself has run.
	db := bun.NewDB(sqldb, pgdialect.New(), bun.WithDiscardUnknownColumns())

	if parsedURL, err := url.Parse(databaseURL); err == nil {
		log.Info().Str("host", parsedURL.Host).Str("database", parsedURL.Path).Msg("Database connection established")
	}

	return db, nil
}

func parseDurationOrDefault(s string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil || d == 0 {
		return def
	}
	return d
}

// logSafePath is what request loggers record instead of r.RequestURI.
//
// RequestURI carries the query string, and ZeroID does not control what a
// caller puts there. /oauth2/authorize takes its protocol parameters from
// the query on a GET, so a client author who mirrors a documented POST form
// into a GET puts their api_key in the URL. The resolver correctly ignores
// it — Form is bound to the POST body — but a logger reading RequestURI has
// already written the secret to disk and shipped it to whatever log sink the
// deployer runs, twice per request.
//
// The path alone cannot hide a credential, and no ZeroID endpoint takes a
// query parameter worth logging. A deployer who wants query detail can add
// their own middleware and decide their own redaction.
func logSafePath(r *http.Request) string {
	return r.URL.Path
}

// errorRecoveryMiddleware recovers from panics and returns a 500 JSON error response.
func errorRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				log.Error().
					Interface("panic", err).
					Str("method", r.Method).
					Str("path", logSafePath(r)).
					Msg("Panic recovered in request handler")

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)

				errResp := domain.NewErrorResponse(
					http.StatusInternalServerError,
					domain.ErrCodeInternal,
					"Internal service error",
				)

				if reqID := chimiddleware.GetReqID(r.Context()); reqID != "" {
					errResp.WithRequestID(reqID)
				}

				_ = gojson.NewEncoder(w).Encode(errResp)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// OAuthFormEndpoints lists paths that MUST accept application/x-www-form-urlencoded
// per RFC 6749 §4, RFC 7662 §2.1, and RFC 7009 §2.1. Clients built to the
// RFCs (e.g. pkg/authjwt real-time introspection) post form-encoded bodies,
// so any mismatch between the spec and our JSON-only validation gate breaks
// interoperability silently. Exported so the handler layer can mirror the
// list when advertising the alternate content type in the OpenAPI spec.
var OAuthFormEndpoints = map[string]struct{}{
	"/oauth2/token":            {},
	"/oauth2/token/introspect": {},
	"/oauth2/token/revoke":     {},
	"/oauth2/bc-authorize":     {},
	// /oauth2/authorize is intentionally NOT here. Its handler is a
	// plain chi route (not Huma) — see internal/handler/authorize.go —
	// because the endpoint's principal-credential field set is
	// resolver-dependent (api_key today, session cookie / mTLS
	// tomorrow) and doesn't fit a static OpenAPI input schema. The
	// chi handler parses the raw application/x-www-form-urlencoded
	// body directly; routing it through this middleware would rewrite
	// the form to JSON before the handler sees it, breaking form
	// access.
}

// jsonShapedFormFields are OAuth form parameters whose value is itself JSON
// (a typed array or object), not a scalar string. The form-compat middleware
// special-cases these so the downstream JSON binder sees the original shape
// instead of the default string-flatten (which would quote the JSON and
// break array/object binding silently).
//
// Today only RFC 9396 `authorization_details` qualifies; extend this set as
// new JSON-shaped OAuth parameters land.
var jsonShapedFormFields = map[string]struct{}{
	"authorization_details": {},
}

// repeatableFormFields are OAuth form parameters that a spec explicitly permits
// to appear MORE THAN ONCE, overriding RFC 6749 §3.1's blanket "MUST NOT be
// included more than once".
//
// Today only RFC 8707 `resource` qualifies: §2 states "the parameter can be
// included multiple times to indicate multiple resources". Without this set the
// duplicate-key guard below would reject a conformant multi-resource request
// with `duplicate OAuth parameter: resource` — a spec violation that would look
// to an interop tester like we do not support the parameter at all.
//
// Repeats are collapsed into a JSON array so the downstream binder
// (handler.resourceParam) sees the same shape a JSON caller would send.
//
// Scoped to /oauth2/token, the only endpoint that binds `resource`. Applying it
// across every OAuthFormEndpoint would make a repeated `resource` on
// /oauth2/bc-authorize parse cleanly and then be discarded by a body struct
// that has no such field — advertising support for a parameter that does
// nothing. Narrow the carve-out to where the parameter is real.
var repeatableFormFields = map[string]map[string]struct{}{
	"/oauth2/token": {
		"resource": {},
	},
}

// formFieldRepeatable reports whether parameter k may legally appear more than
// once on the given endpoint.
func formFieldRepeatable(path, k string) bool {
	fields, ok := repeatableFormFields[path]
	if !ok {
		return false
	}
	_, repeatable := fields[k]
	return repeatable
}

// mediaTypeEquals parses a Content-Type header and reports whether the media
// type portion matches want (case-insensitive per RFC 7231 §3.1.1.1).
// Parameters like charset are ignored for the comparison.
func mediaTypeEquals(headerValue, want string) bool {
	if headerValue == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(headerValue)
	if err != nil {
		return false
	}
	return strings.EqualFold(mt, want)
}

// oauthFormCompatMiddleware rewrites application/x-www-form-urlencoded bodies
// on RFC OAuth endpoints into application/json so downstream Huma handlers
// (which bind from JSON) and the JSON-only requestValidationMiddleware both
// see a uniform shape. The target schemas for these endpoints are flat maps
// of string fields, so form → JSON is a lossless flatten when each parameter
// appears at most once (RFC 6749 §3.1) and has a non-empty value (§3.2).
func oauthFormCompatMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := OAuthFormEndpoints[r.URL.Path]; !ok {
			next.ServeHTTP(w, r)
			return
		}
		if !mediaTypeEquals(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			next.ServeHTTP(w, r)
			return
		}

		// Apply the same 10 MiB body cap that requestValidationMiddleware
		// enforces on JSON bodies. Go's ParseForm already imposes an internal
		// 10 MiB defaultMaxFormSize, but wiring MaxBytesReader here makes the
		// limit explicit in our own code — a reader who later raises the
		// JSON cap will see the form cap in the same spot, and ParseForm
		// short-circuits to MaxBytesError (with limit info) instead of the
		// opaque "http: POST too large" string.
		const maxBodySize = 10 * 1024 * 1024
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

		// ParseForm reads and consumes r.Body for urlencoded POSTs.
		if err := r.ParseForm(); err != nil {
			writeValidationError(w, r, "malformed form body: "+err.Error())
			return
		}

		flat := make(map[string]any, len(r.PostForm))
		for k, vs := range r.PostForm {
			// RFC 6749 §3.1: request parameters MUST NOT be included more
			// than once. Duplicate keys are rejected rather than silently
			// collapsed to vs[0] — EXCEPT where a later spec explicitly makes
			// the parameter repeatable (repeatableFormFields), in which case
			// every occurrence is preserved as a JSON array.
			if len(vs) > 1 {
				if !formFieldRepeatable(r.URL.Path, k) {
					writeValidationError(w, r, "duplicate OAuth parameter: "+k)
					return
				}
				// Bound the repeat count HERE, not only at the service's
				// stricter cap. The token endpoint is unauthenticated, and
				// without this a 10 MiB body of repeated `resource=` produces
				// ~800k values that are collected, re-marshalled to JSON, and
				// URI-validated per element by the request binder before the
				// service rejects the count. That work is linear rather than
				// amplifying, so it is not a denial-of-service on its own — but
				// it is unbounded work admitted on the caller's say-so, and one
				// comparison removes it. Deliberately looser than the service's
				// own limit so THAT stays the single authority on how many
				// resources a request may name, with its own error message.
				const maxFormRepeats = 64
				if len(vs) > maxFormRepeats {
					writeValidationError(w, r,
						"too many repeated values for OAuth parameter: "+k)
					return
				}
				// Drop valueless occurrences per RFC 6749 §3.2 before binding,
				// so `resource=https://a&resource=` yields one resource rather
				// than one resource plus an empty string.
				kept := make([]string, 0, len(vs))
				for _, v := range vs {
					if v != "" {
						kept = append(kept, v)
					}
				}
				if len(kept) == 0 {
					continue
				}
				flat[k] = kept
				continue
			}
			if len(vs) == 0 {
				continue
			}
			// RFC 6749 §3.2: parameters sent without a value MUST be treated
			// as if they were omitted. Drop so downstream handlers see a
			// missing field, not a bound empty string.
			if vs[0] == "" {
				continue
			}

			// JSON-shaped fields (e.g. RFC 9396 authorization_details): pass
			// the form value through as raw JSON when it parses, so the
			// downstream JSON binder sees the original array/object shape.
			// When the value is not valid JSON, fall back to the default
			// string-flatten — the downstream parser will then reject it
			// with the correct OAuth error code (e.g.
			// invalid_authorization_details per RFC 9396 §5.4) rather than
			// a generic 400 from this middleware.
			if _, jsonShaped := jsonShapedFormFields[k]; jsonShaped && gojson.Valid([]byte(vs[0])) {
				flat[k] = gojson.RawMessage(vs[0])
				continue
			}
			flat[k] = vs[0]
		}

		b, err := gojson.Marshal(flat)
		if err != nil {
			writeValidationError(w, r, "failed to re-encode form body: "+err.Error())
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
		r.Header.Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

// nonJSONContentTypeExemptPaths lists endpoints that accept
// non-application/json POST bodies. The body-size cap still applies to
// these paths (preserved as a generic DoS guard); the Content-Type
// enforcement is what's exempted.
//
// /oauth2/authorize is here because its chi handler reads raw
// application/x-www-form-urlencoded bodies directly — see
// internal/handler/authorize.go for why it's chi-not-Huma. Other
// /oauth2/* endpoints (token, introspect, revoke, bc-authorize) get
// their form-encoded bodies REWRITTEN to JSON by
// oauthFormCompatMiddleware before requestValidationMiddleware runs,
// so by the time the Content-Type check fires they look like JSON.
// /oauth2/authorize is not in OAuthFormEndpoints (no rewrite), so it
// arrives here still form-encoded and must be exempted explicitly.
var nonJSONContentTypeExemptPaths = map[string]struct{}{
	"/oauth2/authorize": {},
	// RFC 8935 delivers a Security Event Token as a compact JWS with the
	// media type application/secevent+jwt. It is never JSON.
	"/ssf/events": {},
}

// requestValidationMiddleware limits request body size to 10 MiB and enforces
// application/json Content-Type on mutating requests (POST, PUT, PATCH),
// except for paths in nonJSONContentTypeExemptPaths which handle their
// own content negotiation.
func requestValidationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const maxBodySize = 10 * 1024 * 1024
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			if _, exempt := nonJSONContentTypeExemptPaths[r.URL.Path]; !exempt {
				ct := r.Header.Get("Content-Type")
				if ct == "" {
					writeValidationError(w, r, "Content-Type header is required for "+r.Method+" requests")
					return
				}
				if !mediaTypeEquals(ct, "application/json") {
					writeValidationError(w, r, "Content-Type must be application/json, got: "+ct)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func writeValidationError(w http.ResponseWriter, r *http.Request, msg string) {
	// Emit a log line here because the validation middlewares run before
	// structuredLoggingMiddleware — without this, rejected requests leave no
	// trace for operators. Use Info (not Warn/Error) because these are client
	// mistakes, not server faults.
	reqID := chimiddleware.GetReqID(r.Context())
	log.Info().
		Str("request_id", reqID).
		Str("method", r.Method).
		Str("path", logSafePath(r)).
		Str("content_type", r.Header.Get("Content-Type")).
		Str("reason", msg).
		Msg("request validation rejected")

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	errResp := map[string]any{
		"error": map[string]any{
			"code":         http.StatusBadRequest,
			"internalCode": domain.ErrCodeBadRequest,
			"message":      msg,
			"status":       "BAD_REQUEST",
			"timestamp":    time.Now().UTC().Format(time.RFC3339),
		},
	}
	if reqID != "" {
		errResp["error"].(map[string]any)["requestId"] = reqID
	}
	_ = gojson.NewEncoder(w).Encode(errResp)
}

// structuredLoggingMiddleware emits zerolog request/response log events.
func structuredLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := chimiddleware.GetReqID(r.Context())

		log.Info().
			Str("request_id", requestID).
			Str("method", r.Method).
			Str("path", logSafePath(r)).
			Str("remote_addr", r.RemoteAddr).
			Msg("request.start")

		ww := chimiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)

		duration := time.Since(start)
		logLevel := log.Info()
		if duration > time.Second {
			logLevel = log.Warn()
		}
		if ww.Status() >= 400 {
			logLevel = log.Error()
		}

		logLevel.
			Str("request_id", requestID).
			Str("method", r.Method).
			Str("path", logSafePath(r)).
			Int("status", ww.Status()).
			Dur("duration", duration).
			Msg("request.complete")
	})
}

// newJWKSService loads the issuer's signing keys as cfg asks.
func newJWKSService(cfg KeysConfig) (*signing.JWKSService, error) {
	profile, err := jwtalg.ParseProfile(cfg.CryptoProfile)
	if err != nil {
		return nil, err
	}
	svc := signing.NewJWKSService(profile)
	if cfg.MLDSAPrivateKeyPath != "" {
		if err := svc.LoadKey(cfg.MLDSAPrivateKeyPath, "", "", jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87()); err != nil {
			return nil, fmt.Errorf("failed to load the ML-DSA key: %w", err)
		}
	}
	if profile.PostQuantumOnly() {
		return svc, nil // the EC and RSA keys are not loaded
	}
	if !cfg.RetireECKey {
		if err := svc.LoadKey(cfg.PrivateKeyPath, cfg.PublicKeyPath, cfg.KeyID, jwa.ES256()); err != nil {
			return nil, fmt.Errorf("failed to initialize JWKS service — run 'make setup-keys': %w", err)
		}
	}
	// RSA keys are optional — required for the api_key grant, and once loaded
	// they sign every new token.
	if cfg.hasRSA() {
		if err := svc.LoadKey(cfg.RSAPrivateKeyPath, cfg.RSAPublicKeyPath, cfg.RSAKeyID, jwa.RS256()); err != nil {
			return nil, fmt.Errorf("failed to load RSA keys for RS256 signing: %w", err)
		}
	} else {
		log.Info().Msg("RSA keys not configured — api_key grant type will be unavailable")
	}
	return svc, nil
}
