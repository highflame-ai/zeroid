// Package personserver is ZeroID's AAuth Person Server: it acts for people
// toward agents, binding each agent to one person and issuing person and
// auth tokens (protocol draft, "Person Server").
//
// It issues person tokens once the agent's person has consented, and
// remembers that consent for a while. It trusts the co-hosted Agent
// Provider's agents and those of remote Agent Providers a tenant trusts
// (issuer rows of kind aauth_agent_provider); each agent is bound to its
// identity's owner. It issues auth tokens for the scope a resource asks for
// (three-party), once that person approves it.
package personserver

import (
	"cmp"
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/attestation"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

// Paths the Person Server serves: aauth-go's personserver defaults, so
// interop needs no mapping. Agents find them through the metadata.
const (
	pathMetadata    = "/.well-known/" + aauth.PersonMetadataDWK
	pathJWKS        = "/ps/jwks.json"
	pathPersonToken = "/ps/person"
	pathAuthToken   = "/ps/token"
	pathPending     = "/ps/pending/"
)

// maxRequestBody bounds a /ps/* request body: a few tokens and hints.
const maxRequestBody = 64 << 10

// defaultConsentTTL is how long a person's approval is remembered when
// neither the server nor the agent's credential policy says.
const defaultConsentTTL = 7 * 24 * time.Hour

// Config configures the Person Server, as aauth.person_server does.
type Config struct {
	Issuer                 string
	SigningKeyPath         string
	SigningKeyID           string
	RetiredSigningKeyPaths []string
	// SubjectSecret keys the directed sub of every token issued, and the
	// interaction codes. Required.
	SubjectSecret string
	// ConsentTTL is how long an approval is remembered; zero means
	// defaultConsentTTL. A credential policy can set its own.
	ConsentTTL time.Duration
	// InteractionURL is the deployer's consent page, or empty.
	InteractionURL string
	// RequestsPerMinute bounds one agent's /ps/person and /ps/token
	// requests, and one pending request's polls at twice that, shared by
	// every replica.
	// Zero means aauth.DefaultRequestsPerMinute.
	RequestsPerMinute int
	// Display are the optional display members of the metadata document,
	// validated by the caller.
	Display aauth.DisplayMetadata
}

// Deps are the ZeroID services the Person Server builds on.
type Deps struct {
	Credentials *service.CredentialService
	Identities  *service.IdentityService
	DB          *bun.DB
	// Issuers resolves trusted remote Agent Providers (issuer rows of kind
	// aauth_agent_provider), and OAuth maps their agents to identities
	// through bindings and first contact. Without them only the co-hosted
	// Agent Provider is trusted.
	Issuers *service.ExternalIssuerRegistry
	OAuth   *service.OAuthService
	// HTTPClient reaches resources, for their metadata and keys: the
	// SSRF-guarded client unless the embedder supplies its own.
	// AllowHTTPResources lets their jwks_uri be plain http (tests).
	HTTPClient         *http.Client
	AllowHTTPResources bool
	// ResourceKeyRefetch is the least time between two fetches of one
	// resource's key set; 0 means service.AAuthKeySetRefetchInterval, a
	// minute (tests lower it).
	ResourceKeyRefetch time.Duration
}

// AgentProvider is what the Person Server uses of the co-hosted Agent
// Provider.
type AgentProvider interface {
	// Issuer is the iss of its agent tokens.
	Issuer() string
	// VerifyAgentToken verifies an agent token the Agent Provider issued.
	VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error)
	// LiveAgent returns a verified agent token's credential row and its
	// identity: a *aauth.SigError when the token is revoked, unknown or not
	// an agent token, or its agent no longer active; any other error is a
	// storage failure.
	LiveAgent(ctx context.Context, jti string) (*domain.IssuedCredential, *domain.Identity, error)
}

// Prompt is what the consent notifier is told when a request waits on a
// person: who is asked, by which agent, for what.
type Prompt struct {
	PendingID       string
	AccountID       string
	ProjectID       string
	PersonUserID    string
	Agent           string // the agent identifier, verified
	AgentIdentityID string
	// Kind is person (a person token) or auth (an auth token for Scope).
	Kind string
	// Resource and Scope are the resource's own: verified as a server
	// identifier for a person token, from its signed resource token for an
	// auth token.
	Resource string
	Scope    string
	// Account is the resource's account the grant is for (its resource
	// token's account claim), or "": show it, since an approval covers
	// that account alone.
	Account       string
	Justification string // the agent's own words, unverified
	ExpiresAt     time.Time
}

// Notifier prompts a person out of band (email, chat, push, the product).
type Notifier func(ctx context.Context, p Prompt) error

// Server is ZeroID's AAuth Person Server.
type Server struct {
	cfg        Config
	authority  string // the issuer's host: what every request must be signed for
	key        *aauth.SigningKey
	ap         AgentProvider // nil trusts no agent
	creds      *service.CredentialService
	identities *service.IdentityService
	db         *bun.DB
	issuers    *service.ExternalIssuerRegistry
	oauth      *service.OAuthService
	limits     *sharedLimiter
	polls      *sharedLimiter
	codeFails  *sharedLimiter // unrecognized interaction codes, per tenant
	resources  *resourceKeys
	now        func() time.Time

	mu     sync.RWMutex
	notify Notifier
}

// New builds the Person Server. It refuses to start without a usable key,
// with an issuer that is not an AAuth server identifier, or without a
// subject secret. Its key may be the Agent Provider's: verifiers tell the
// roles' tokens apart by typ and dwk, not by key.
func New(cfg Config, ap AgentProvider, deps Deps) (*Server, error) {
	host, err := domain.ValidateServerIdentifier(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("aauth: the Person Server issuer %q is not an AAuth server identifier: %w", cfg.Issuer, err)
	}
	key, err := aauth.LoadSigningKeys(cfg.SigningKeyPath, cfg.SigningKeyID, cfg.RetiredSigningKeyPaths)
	if err != nil {
		return nil, fmt.Errorf("aauth: person server: %w", err)
	}
	if len(cfg.SubjectSecret) < 32 {
		return nil, errors.New("aauth: person server: subject_secret must be at least 32 bytes")
	}
	if cfg.ConsentTTL <= 0 {
		cfg.ConsentTTL = defaultConsentTTL
	}
	s := &Server{cfg: cfg, authority: host, key: key, ap: ap,
		creds: deps.Credentials, identities: deps.Identities, db: deps.DB, issuers: deps.Issuers, oauth: deps.OAuth, now: time.Now}
	perMinute := cfg.RequestsPerMinute
	if perMinute <= 0 {
		perMinute = aauth.DefaultRequestsPerMinute
	}
	s.limits = &sharedLimiter{db: deps.DB, perMinute: perMinute}
	s.polls = &sharedLimiter{db: deps.DB, perMinute: 2 * perMinute}
	s.codeFails = &sharedLimiter{db: deps.DB, perMinute: maxCodeFailures}
	client := deps.HTTPClient
	if client == nil {
		client = attestation.NewSSRFGuardedHTTPClient(false)
	}
	s.resources = &resourceKeys{client: client, allowHTTP: deps.AllowHTTPResources, jwksURIs: map[string]string{},
		sets: service.NewAAuthJWKSCache(maxResources, jwks.WithHTTPClient(client), jwks.WithRequestTimeout(5*time.Second),
			jwks.WithMinFetchInterval(cmp.Or(deps.ResourceKeyRefetch, service.AAuthKeySetRefetchInterval)))}
	return s, nil
}

// Close stops the background refresh of the resource key sets it holds.
func (s *Server) Close() {
	s.resources.sets.Close()
}

// SetNotifier sets the consent notifier; nil removes it. With none and no
// interaction URL, a request that needs a person is refused with
// user_unreachable.
func (s *Server) SetNotifier(fn Notifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify = fn
}

func (s *Server) notifier() Notifier {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.notify
}

// Mount registers the Person Server's routes.
func (s *Server) Mount(r chi.Router) {
	r.Get(pathMetadata, s.handleMetadata)
	r.Get(pathJWKS, s.handleJWKS)
	r.Post(pathPersonToken, aauth.Observed("ps_person", s.handlePersonToken))
	r.Post(pathAuthToken, aauth.Observed("ps_token", s.handleAuthToken))
	r.Get(pathPending+"{id}", aauth.Observed("ps_pending", s.handlePoll))
	r.Delete(pathPending+"{id}", aauth.Observed("ps_pending", s.handleCancel))
	r.Post(PathRevoke, aauth.Observed("ps_revoke", s.handleRevoke))
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	iss := s.cfg.Issuer
	aauth.WriteCacheableJSON(w, struct {
		Issuer              string   `json:"issuer"`
		JWKSURI             string   `json:"jwks_uri"`
		PersonTokenEndpoint string   `json:"person_token_endpoint"`
		AuthTokenEndpoint   string   `json:"auth_token_endpoint"`
		RevocationEndpoint  string   `json:"revocation_endpoint"`
		Algs                []string `json:"accept_signature_algs"`
		aauth.DisplayMetadata
	}{iss, iss + pathJWKS, iss + pathPersonToken, iss + pathAuthToken, iss + PathRevoke, aauth.SupportedAlgs, s.cfg.Display})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, s.key.JWKS())
}

// agent is an authenticated agent: its verified token, that token's
// credential row (none for a remote agent), and its identity.
type agent struct {
	claims   *aauth.AgentClaims
	row      *domain.IssuedCredential
	identity *domain.Identity
	remote   bool   // from a trusted remote Agent Provider
	provider string // that Agent Provider's issuer, for a remote agent
}

// authenticate verifies an agent's request (protocol draft, "Person Server"
// request verification): signed for this Person Server under the jwt scheme
// with an agent token from a trusted Agent Provider, naming this Person
// Server as its ps, not a sub-agent's, and neither revoked nor unknown. On
// failure it writes the answer and returns false.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*agent, []byte, bool) {
	ctx := r.Context()
	var remote *service.ExternalIssuerEntry
	body, claims, ok := aauth.VerifyAgentRequest(w, r, maxRequestBody, s.authority, s.now(), func(raw string, now time.Time) (*aauth.AgentClaims, error) {
		c, entry, err := s.verifyAgentToken(ctx, raw, now)
		remote = entry
		return c, err
	})
	if !ok {
		return nil, nil, false
	}
	// The agent asks the Person Server its token names, and no other.
	if claims.PS != s.cfg.Issuer {
		aauth.WriteError(w, r, http.StatusForbidden, "invalid_request", "the agent token names another Person Server ("+claims.PS+")")
		return nil, nil, false
	}
	// A sub-agent's parent requests for it (protocol draft, "Sub-Agents").
	if claims.ParentAgent != "" {
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", "a sub-agent may not call the Person Server; its parent requests for it")
		return nil, nil, false
	}
	if remote != nil {
		// Its token has no row here: its Agent Provider revokes it at this
		// Person Server's revocation endpoint.
		provider := remote.Row.Issuer
		switch revoked, err := s.remoteRevoked(ctx, provider, claims.JTI); {
		case err != nil:
			serverError(w, r, "reading revocations", err)
			return nil, nil, false
		case revoked:
			aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked by its Agent Provider"))
			return nil, nil, false
		}
		// The agent's identity, through its binding under the trusted row,
		// or first contact.
		identity, err := s.oauth.ResolveAAuthAgent(ctx, remote.Row, claims.Subject)
		var oe *service.OAuthError
		switch {
		case errors.As(err, &oe) && oe.HTTPStatus < http.StatusInternalServerError:
			aauth.WriteError(w, r, http.StatusForbidden, "access_denied", oe.Description)
			return nil, nil, false
		case err != nil:
			serverError(w, r, "resolving a remote agent", err)
			return nil, nil, false
		}
		return &agent{claims: claims, identity: identity, remote: true, provider: provider}, body, true
	}
	// Not only the signature: a revoked or unknown agent token, or one whose
	// agent is no longer active, is refused, failing closed on a storage
	// error.
	row, identity, err := s.ap.LiveAgent(ctx, claims.JTI)
	if err != nil {
		var se *aauth.SigError
		if errors.As(err, &se) {
			aauth.WriteSigError(w, r, se)
		} else {
			serverError(w, r, "reading the agent token", err)
		}
		return nil, nil, false
	}
	return &agent{claims: claims, row: row, identity: identity}, body, true
}

// verifyAgentToken verifies an agent token from a trusted Agent Provider:
// the co-hosted one, or a remote one whose enabled issuer row names the
// token's iss, with the keys that row's discovery found. Trust is decided
// on the unverified iss first, so an untrusted issuer costs no fetch. The
// entry is returned for a remote agent.
func (s *Server) verifyAgentToken(ctx context.Context, raw string, now time.Time) (*aauth.AgentClaims, *service.ExternalIssuerEntry, error) {
	iss, sub := aauth.UnverifiedIssuerSubject(raw)
	if s.ap != nil && iss == s.ap.Issuer() {
		c, err := s.ap.VerifyAgentToken(raw, now)
		return c, nil, err
	}
	if s.issuers == nil || s.oauth == nil || iss == "" {
		return nil, nil, errors.New("not from an Agent Provider this Person Server trusts")
	}
	rows, err := s.issuers.AgentProviderRows(ctx, iss)
	if service.IsIssuerLookupFailure(err) {
		return nil, nil, fmt.Errorf("%w: reading the Agent Provider's issuer row: %w", aauth.ErrUnavailable, err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("not from an Agent Provider this Person Server trusts: %w", err)
	}
	// The account first, from the unverified agent identifier, then the
	// token verified with that account's row alone: the keys that vouch for
	// the agent and the account it belongs to are one row's.
	row, err := s.oauth.SelectAAuthAgentRow(ctx, rows, sub)
	if errors.Is(err, service.ErrAAuthAgentUnbound) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", aauth.ErrUnavailable, err)
	}
	entry, err := s.issuers.EntryForRow(row)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", aauth.ErrUnavailable, err)
	}
	c, err := aauth.VerifyAgentToken(raw, iss, func(kid string) (crypto.PublicKey, error) {
		return rowKey(ctx, entry, kid)
	}, now)
	if err != nil {
		return nil, nil, err
	}
	return c, entry, nil
}

// serverError answers a server-side failure with 500, logging its cause.
func serverError(w http.ResponseWriter, r *http.Request, what string, err error) {
	aauth.WriteServerError(w, r, "person server: "+what, err)
}
