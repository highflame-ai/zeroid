// Package personserver is ZeroID's AAuth Person Server: it acts for people
// toward agents, binding each agent to one person and issuing person and
// auth tokens (protocol draft, "Person Server").
//
// So far it publishes its metadata and keys and authenticates agent requests
// to its token endpoints; it issues no tokens yet. It trusts only the
// co-hosted Agent Provider's agents.
package personserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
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
)

// maxRequestBody bounds a /ps/* request body: a few tokens and hints.
const maxRequestBody = 64 << 10

// Config configures the Person Server, as aauth.person_server does.
type Config struct {
	Issuer                 string
	SigningKeyPath         string
	SigningKeyID           string
	RetiredSigningKeyPaths []string
	RetiredSigningKeyIDs   []string
}

// AgentProvider is what the Person Server uses of the co-hosted Agent
// Provider, the only one it trusts.
//
// ponytail: one trusted Agent Provider; remote ones, trusted per tenant,
// come with person tokens.
type AgentProvider interface {
	// VerifyAgentToken verifies an agent token the Agent Provider issued.
	VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error)
	// AgentTokenRevoked reports whether that token is revoked or unknown.
	AgentTokenRevoked(ctx context.Context, jti string) (bool, error)
	// PublishedKeys are its signing keys, current and retired.
	PublishedKeys() []aauth.JWK
}

// Server is ZeroID's AAuth Person Server.
type Server struct {
	issuer    string
	authority string // the issuer's host: what every request must be signed for
	key       *aauth.SigningKey
	ap        AgentProvider // nil trusts no agent
}

// New builds the Person Server. It refuses to start without a usable key,
// with an issuer that is not an AAuth server identifier, or with a key the
// Agent Provider also publishes: each role signs with its own.
func New(cfg Config, ap AgentProvider) (*Server, error) {
	host, err := domain.ValidateServerIdentifier(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("aauth: the Person Server issuer %q is not an AAuth server identifier: %w", cfg.Issuer, err)
	}
	key, err := aauth.LoadSigningKeys(cfg.SigningKeyPath, cfg.SigningKeyID, cfg.RetiredSigningKeyPaths, cfg.RetiredSigningKeyIDs)
	if err != nil {
		return nil, fmt.Errorf("aauth: person server: %w", err)
	}
	if ap != nil {
		if err := distinctKeys(key.Published(), ap.PublishedKeys()); err != nil {
			return nil, err
		}
	}
	return &Server{issuer: cfg.Issuer, authority: host, key: key, ap: ap}, nil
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
	r.Post(PathPersonToken, s.handleTokenRequest)
	r.Post(PathAuthToken, s.handleTokenRequest)
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, struct {
		Issuer              string   `json:"issuer"`
		JWKSURI             string   `json:"jwks_uri"`
		PersonTokenEndpoint string   `json:"person_token_endpoint"`
		AuthTokenEndpoint   string   `json:"auth_token_endpoint"`
		Algs                []string `json:"accept_signature_algs"`
	}{s.issuer, s.issuer + PathJWKS, s.issuer + PathPersonToken, s.issuer + PathAuthToken, aauth.SupportedAlgs})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, s.key.JWKS())
}

// handleTokenRequest is POST /ps/person and /ps/token.
//
// ponytail: authenticates, then refuses with 501: nothing is issued until
// person and auth token issuance land.
func (s *Server) handleTokenRequest(w http.ResponseWriter, r *http.Request) {
	if !s.authenticate(w, r) {
		return
	}
	aauth.WriteError(w, http.StatusNotImplemented, "server_error", "this Person Server does not issue tokens yet")
}

// authenticate verifies an agent's request (protocol draft, "Person Server"
// request verification): signed for this Person Server under the jwt scheme
// with an agent token from a trusted Agent Provider, the token neither
// revoked nor unknown, and not a sub-agent's. On failure it writes the
// answer and returns false.
//
// ponytail: returns only ok; the request body and agent come back when
// issuance needs them.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) bool {
	now := time.Now()
	var agent *aauth.AgentClaims
	_, _, ok := aauth.VerifySigned(w, r, maxRequestBody, s.authority, now, "jwt", func(params map[string]any) (aauth.JWK, error) {
		raw, err := aauth.JWTParam(params, "jwt")
		if err != nil {
			return aauth.JWK{}, err
		}
		if s.ap == nil {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidJWT, "this Person Server trusts no Agent Provider")
		}
		claims, err := s.ap.VerifyAgentToken(raw, now)
		if errors.Is(err, aauth.ErrAgentTokenExpired) {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the agent token has expired")
		}
		if err != nil {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidJWT, "not an agent token from a trusted Agent Provider: %v", err)
		}
		agent = claims
		return claims.Cnf, nil
	})
	if !ok {
		return false
	}
	// Not only the signature: a revoked or unknown agent token is refused,
	// failing closed on a storage error.
	revoked, err := s.ap.AgentTokenRevoked(r.Context(), agent.JTI)
	switch {
	case err != nil:
		log.Error().Err(err).Msg("aauth: person server: reading the agent token")
		aauth.WriteError(w, http.StatusInternalServerError, "server_error", "")
		return false
	case revoked:
		aauth.WriteSigError(w, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token is revoked or unknown"))
		return false
	}
	// A sub-agent's parent requests for it (protocol draft, "Sub-Agents").
	if agent.ParentAgent != "" {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "a sub-agent may not call the Person Server; its parent requests for it")
		return false
	}
	return true
}
