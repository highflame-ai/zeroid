// Package personserver is ZeroID's AAuth Person Server: it acts for people
// toward agents, binding each agent to one person and issuing person and
// auth tokens (protocol draft, "Person Server").
//
// It issues person tokens once the agent's person has consented, and
// remembers that consent for a while. It trusts only the co-hosted Agent
// Provider's agents, each bound to its identity's owner, and issues no auth
// tokens yet.
package personserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// MetadataDWK is the Person Server's well-known metadata document: the dwk
// of the tokens it issues and the name under /.well-known/.
const MetadataDWK = "aauth-person.json"

// Paths the Person Server serves: aauth-go's personserver defaults, so
// interop needs no mapping. Agents find them through the metadata.
const (
	PathMetadata    = "/.well-known/" + MetadataDWK
	PathJWKS        = "/ps/jwks.json"
	PathPersonToken = "/ps/person"
	PathAuthToken   = "/ps/token"
	PathPending     = "/ps/pending/"
)

// maxRequestBody bounds a /ps/* request body: a few tokens and hints.
const maxRequestBody = 64 << 10

// DefaultConsentTTL is how long a person's approval is remembered when
// neither the server nor the agent's credential policy says.
const DefaultConsentTTL = 7 * 24 * time.Hour

// Config configures the Person Server, as aauth.person_server does.
type Config struct {
	Issuer                 string
	SigningKeyPath         string
	SigningKeyID           string
	RetiredSigningKeyPaths []string
	RetiredSigningKeyIDs   []string
	// SubjectSecret keys the directed sub of every token issued. Required.
	SubjectSecret string
	// ConsentTTL is how long an approval is remembered; zero means
	// DefaultConsentTTL. A credential policy can set its own.
	ConsentTTL time.Duration
	// InteractionURL is the deployer's consent page, or empty.
	InteractionURL string
	// RequestsPerMinute bounds one agent's /ps/person requests, and one
	// pending request's polls at twice that. Zero means
	// aauth.DefaultRequestsPerMinute.
	RequestsPerMinute int
}

// Deps are the ZeroID services the Person Server builds on.
type Deps struct {
	Credentials *service.CredentialService
	Identities  *service.IdentityService
	DB          *bun.DB
}

// AgentProvider is what the Person Server uses of the co-hosted Agent
// Provider, the only one it trusts.
//
// ponytail: one trusted Agent Provider; remote ones, trusted per tenant,
// come next.
type AgentProvider interface {
	// VerifyAgentToken verifies an agent token the Agent Provider issued.
	VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error)
	// PublishedKeys are its signing keys, current and retired.
	PublishedKeys() []aauth.JWK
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
	Resource        string // verified as a server identifier, not that it asked
	Justification   string // the agent's own words, unverified
	ExpiresAt       time.Time
}

// Notifier prompts a person out of band (email, chat, push, the product).
type Notifier func(ctx context.Context, p Prompt) error

// Server is ZeroID's AAuth Person Server.
type Server struct {
	cfg       Config
	authority string // the issuer's host: what every request must be signed for
	key       *aauth.SigningKey
	ap        AgentProvider // nil trusts no agent
	creds     *service.CredentialService
	ids       *service.IdentityService
	db        *bun.DB
	limits    *aauth.Limiter
	polls     *aauth.Limiter
	now       func() time.Time

	mu     sync.RWMutex
	notify Notifier
}

// New builds the Person Server. It refuses to start without a usable key,
// with an issuer that is not an AAuth server identifier, without a subject
// secret, or with a key the Agent Provider also publishes: each role signs
// with its own.
func New(cfg Config, ap AgentProvider, deps Deps) (*Server, error) {
	host, err := domain.ValidateServerIdentifier(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("aauth: the Person Server issuer %q is not an AAuth server identifier: %w", cfg.Issuer, err)
	}
	key, err := aauth.LoadSigningKeys(cfg.SigningKeyPath, cfg.SigningKeyID, cfg.RetiredSigningKeyPaths, cfg.RetiredSigningKeyIDs)
	if err != nil {
		return nil, fmt.Errorf("aauth: person server: %w", err)
	}
	if len(cfg.SubjectSecret) < 32 {
		return nil, errors.New("aauth: person server: subject_secret must be at least 32 bytes")
	}
	if ap != nil {
		if err := distinctKeys(key.Published(), ap.PublishedKeys()); err != nil {
			return nil, err
		}
	}
	if cfg.ConsentTTL <= 0 {
		cfg.ConsentTTL = DefaultConsentTTL
	}
	s := &Server{cfg: cfg, authority: host, key: key, ap: ap,
		creds: deps.Credentials, ids: deps.Identities, db: deps.DB, now: time.Now}
	perMinute := cfg.RequestsPerMinute
	if perMinute <= 0 {
		perMinute = aauth.DefaultRequestsPerMinute
	}
	clock := func() time.Time { return s.now() }
	s.limits = aauth.NewLimiter(perMinute, clock)
	s.polls = aauth.NewLimiter(2*perMinute, clock)
	return s, nil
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

// distinctKeys refuses a Person Server key the Agent Provider also
// publishes, current or retired.
func distinctKeys(ours, theirs []aauth.JWK) error {
	taken := map[string]bool{}
	for _, k := range theirs {
		jkt, err := k.Thumbprint()
		if err != nil {
			return err
		}
		taken[jkt] = true
	}
	for _, k := range ours {
		jkt, err := k.Thumbprint()
		if err != nil {
			return err
		}
		if taken[jkt] {
			return errors.New("aauth: the Person Server's signing keys must not be the Agent Provider's: each AAuth role signs with its own")
		}
	}
	return nil
}

// Mount registers the Person Server's routes.
func (s *Server) Mount(r chi.Router) {
	r.Get(PathMetadata, s.handleMetadata)
	r.Get(PathJWKS, s.handleJWKS)
	r.Post(PathPersonToken, aauth.Observed("ps_person", s.handlePersonToken))
	r.Post(PathAuthToken, aauth.Observed("ps_token", s.handleAuthToken))
	r.Get(PathPending+"{id}", aauth.Observed("ps_pending", s.handlePoll))
	r.Delete(PathPending+"{id}", aauth.Observed("ps_pending", s.handleCancel))
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	iss := s.cfg.Issuer
	aauth.WriteCacheableJSON(w, struct {
		Issuer              string   `json:"issuer"`
		JWKSURI             string   `json:"jwks_uri"`
		PersonTokenEndpoint string   `json:"person_token_endpoint"`
		AuthTokenEndpoint   string   `json:"auth_token_endpoint"`
		Algs                []string `json:"accept_signature_algs"`
	}{iss, iss + PathJWKS, iss + PathPersonToken, iss + PathAuthToken, aauth.SupportedAlgs})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, s.key.JWKS())
}

// handleAuthToken is POST /ps/token.
//
// ponytail: authenticates, then refuses with 501 until auth tokens land.
func (s *Server) handleAuthToken(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticate(w, r); !ok {
		return
	}
	aauth.WriteError(w, http.StatusNotImplemented, "server_error", "this Person Server does not issue auth tokens yet")
}

// agent is an authenticated agent: its verified token, that token's
// credential row, and its identity.
type agent struct {
	claims   *aauth.AgentClaims
	row      *domain.IssuedCredential
	identity *domain.Identity
}

// authenticate verifies an agent's request (protocol draft, "Person Server"
// request verification): signed for this Person Server under the jwt scheme
// with an agent token from a trusted Agent Provider, naming this Person
// Server as its ps, not a sub-agent's, and neither revoked nor unknown. On
// failure it writes the answer and returns false.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*agent, []byte, bool) {
	now := s.now()
	var claims *aauth.AgentClaims
	body, _, ok := aauth.VerifySigned(w, r, maxRequestBody, s.authority, now, "jwt", func(params map[string]any) (aauth.JWK, error) {
		raw, err := aauth.JWTParam(params, "jwt")
		if err != nil {
			return aauth.JWK{}, err
		}
		if s.ap == nil {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidJWT, "this Person Server trusts no Agent Provider")
		}
		c, err := s.ap.VerifyAgentToken(raw, now)
		if errors.Is(err, aauth.ErrAgentTokenExpired) {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the agent token has expired")
		}
		if err != nil {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidJWT, "not an agent token from a trusted Agent Provider: %v", err)
		}
		claims = c
		return c.Cnf, nil
	})
	if !ok {
		return nil, nil, false
	}
	// The agent asks the Person Server its token names, and no other.
	if claims.PS != s.cfg.Issuer {
		aauth.WriteError(w, http.StatusForbidden, "invalid_request", "the agent token names another Person Server ("+claims.PS+")")
		return nil, nil, false
	}
	// A sub-agent's parent requests for it (protocol draft, "Sub-Agents").
	if claims.ParentAgent != "" {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "a sub-agent may not call the Person Server; its parent requests for it")
		return nil, nil, false
	}
	// Not only the signature: a revoked or unknown agent token, or one whose
	// agent is no longer active, is refused, failing closed on a storage
	// error.
	a, err := s.loadAgent(r.Context(), claims)
	if err != nil {
		var se *aauth.SigError
		if errors.As(err, &se) {
			aauth.WriteSigError(w, se)
		} else {
			serverError(w, "reading the agent token", err)
		}
		return nil, nil, false
	}
	return a, body, true
}

func (s *Server) loadAgent(ctx context.Context, claims *aauth.AgentClaims) (*agent, error) {
	row, err := s.creds.CredentialByJTI(ctx, claims.JTI)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (row.IsRevoked || row.IdentityID == nil) {
		return nil, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token is revoked or unknown")
	}
	if err != nil {
		return nil, err
	}
	if row.GrantType != domain.GrantTypeAAuthAgent {
		return nil, aauth.SigErr(aauth.ErrCodeInvalidJWT, "not an agent token")
	}
	identity, err := s.ids.GetIdentity(ctx, *row.IdentityID, row.AccountID, row.ProjectID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && identity.Status != domain.IdentityStatusActive {
		return nil, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent is no longer active")
	}
	if err != nil {
		return nil, err
	}
	return &agent{claims: claims, row: row, identity: identity}, nil
}

// serverError answers a server-side failure with 500, logging its cause.
func serverError(w http.ResponseWriter, what string, err error) {
	log.Error().Err(err).Msg("aauth: person server: " + what)
	aauth.WriteError(w, http.StatusInternalServerError, "server_error", "")
}

// rateLimited answers a request past its limit: 429 with Retry-After.
func rateLimited(w http.ResponseWriter, code string, wait time.Duration) {
	w.Header().Set("Retry-After", fmt.Sprint(aauth.RetrySeconds(wait)))
	aauth.WriteError(w, http.StatusTooManyRequests, code, "too many requests; retry later")
}
