// Package agentprovider is ZeroID's AAuth Agent Provider: it turns a workload's
// platform identity token into an AAuth agent token (aa-agent+jwt) bound to
// the agent's own key, and lets that agent token be exchanged for a
// DPoP-bound OAuth access token at the token endpoint (bridge.go).
//
// It reuses ZeroID rather than running beside it: the workload checks are
// the federated grant's (service.VerifyWorkloadAssertion), and agent tokens
// are issued through IssueCredential, so they are ordinary issued_credentials
// rows that policy, listing, revocation and audit already cover.
package agentprovider

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// Paths the Agent Provider serves. /ap/token and /ap/jwks.json follow
// aauth-go's agentprovider defaults; the metadata path is fixed by the spec.
const (
	pathToken    = "/ap/token"
	pathJWKS     = "/ap/jwks.json"
	pathMetadata = "/.well-known/" + aauth.AgentMetadataDWK
)

// maxBootstrapBody bounds the /ap/token body: one platform JWT and little else.
const maxBootstrapBody = 64 << 10

// pendingStale is how long an unminted claim by the same key is taken to be
// in flight. Far beyond any request (server write timeout, a 10 s issuance and
// 5 s bookkeeping); past it, the first request's bookkeeping failed.
const pendingStale = 2 * time.Minute

// minAgentTokenTTL is the refresh margin: an agent refreshes its agent token
// when fewer than five minutes remain (bootstrap draft, Refresh Patterns).
const minAgentTokenTTL = 300

// agentTokenTTL is the configured agent token lifetime in seconds, capped by
// the credential policy's max_ttl_seconds when it sets one.
func (p *Server) agentTokenTTL(policy *domain.CredentialPolicy) int {
	ttl := int(p.cfg.AgentTokenTTL / time.Second)
	if policy != nil && policy.MaxTTLSeconds > 0 && policy.MaxTTLSeconds < ttl {
		ttl = policy.MaxTTLSeconds
	}
	return ttl
}

// keyRevoked reports whether an agent token identity was issued for key jkt
// at /ap/token, or one refreshed from such a token, has been revoked.
func (p *Server) keyRevoked(ctx context.Context, identityID, jkt string) (bool, error) {
	agent := string(domain.GrantTypeAAuthAgent)
	issued := p.db.NewSelect().Table("issued_credentials").Column("jti").
		Where("identity_id = ? AND dpop_key_thumbprint = ? AND grant_type = ?", identityID, jkt, agent)
	return p.db.NewSelect().Table("issued_credentials").
		Where("is_revoked AND identity_id = ? AND grant_type = ?", identityID, agent).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.Where("dpop_key_thumbprint = ?", jkt).WhereOr("parent_jti IN (?)", issued)
		}).
		Exists(ctx)
}

// personServer is the agent's AAuth person server: its own, else its
// credential policy's, else the co-hosted Person Server, else none.
func (p *Server) personServer(identity *domain.Identity, policy *domain.CredentialPolicy) string {
	if identity.AAuthPersonServer != "" {
		return identity.AAuthPersonServer
	}
	if policy != nil && policy.AAuthPersonServer != "" {
		return policy.AAuthPersonServer
	}
	return p.cfg.PersonServer
}

// agentID is the agent identifier for a local part on this provider.
func (p *Server) agentID(local string) string { return "aauth:" + local + "@" + p.authority }

// defaultAgentTokenTTL is the agent token's lifetime when none is configured:
// the 15 minutes ZeroID gives every externally authenticated token, inside
// the bootstrap draft's 15–30 minute range for higher-assurance deployments.
const defaultAgentTokenTTL = 15 * time.Minute

// maxAgentTokenTTL is the longest agent token the protocol allows: it SHOULD
// NOT exceed 24 hours (protocol draft, "Agent Token"). New refuses a longer
// AgentTokenTTL, and a credential policy can only shorten it.
const maxAgentTokenTTL = 24 * time.Hour

// Config configures the Agent Provider.
type Config struct {
	// Issuer is ZeroID's issuer. It is also the Agent Provider's issuer and
	// must be an AAuth server identifier: https, host only.
	Issuer string
	// SigningKeyPath is a PKCS#8 PEM Ed25519 private key. Required.
	SigningKeyPath string
	// SigningKeyID is the key's kid; empty means its thumbprint.
	SigningKeyID string
	// RetiredSigningKeyPaths are earlier signing keys (PKCS#8 private or
	// PKIX public PEM), still published and accepted so that rotating the
	// signing key does not invalidate outstanding agent tokens. Keep one for
	// the longest agent token lifetime after it stops signing, then drop it.
	// Each one's kid is its JWK's kid, else its thumbprint.
	RetiredSigningKeyPaths []string
	// AgentTokenTTL is the agent token's lifetime, held to the identity's
	// credential policy. Zero means defaultAgentTokenTTL.
	AgentTokenTTL time.Duration
	// MaxLiveSubagents bounds one parent agent token's live sub-agent
	// tokens. Zero means defaultMaxLiveSubagents.
	MaxLiveSubagents int
	// EnrollmentTTL is how long a key that enrolled at /ap/token may refresh
	// at /ap/refresh before it must enroll again. Zero means
	// defaultEnrollmentTTL.
	EnrollmentTTL time.Duration
	// RequestsPerMinute bounds one workload subject's /ap/token requests,
	// one parent agent token's /ap/subagent requests and one enrolled key's
	// /ap/refresh requests. Zero means aauth.DefaultRequestsPerMinute.
	RequestsPerMinute int
	// Display are the optional display members of the metadata document,
	// validated by the caller. Empty values are left out.
	Display aauth.DisplayMetadata
	// PersonServer is the co-hosted Person Server's issuer, when it is on:
	// the ps of agents whose identity and policy name none. Revoking such an
	// agent's token needs no request to it: it reads the credential row.
	PersonServer string
}

// Deps are the ZeroID services the Agent Provider builds on.
type Deps struct {
	OAuth       *service.OAuthService
	Credentials *service.CredentialService
	Identities  *service.IdentityService
	DB          *bun.DB
	// RevocationClient revokes agent tokens at person servers: it reads each
	// person server's metadata for its revocation_endpoint and posts the
	// revocation. It sends nothing else. Required; the caller passes an
	// SSRF-guarded client.
	RevocationClient *http.Client
}

// Server is ZeroID's AAuth Agent Provider.
type Server struct {
	cfg              Config
	authority        string // the issuer's host: the domain of every agent identifier
	key              *signingKey
	oauth            *service.OAuthService
	creds            *service.CredentialService
	identities       *service.IdentityService
	redemptions      *redemptions
	db               *bun.DB
	revocationClient *http.Client
	limits           *aauth.Limiter
	now              func() time.Time
}

// New builds the Agent Provider. It refuses to start without a usable key or
// with an issuer that is not an AAuth server identifier: there is no
// ephemeral fallback.
func New(cfg Config, deps Deps) (*Server, error) {
	host, err := domain.ValidateServerIdentifier(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("aauth: the Agent Provider issuer %q (aauth.agent_provider.issuer, else token.issuer) is not an AAuth server identifier: %w", cfg.Issuer, err)
	}
	if cfg.AgentTokenTTL > maxAgentTokenTTL {
		return nil, fmt.Errorf("aauth: the agent token lifetime %s is over the protocol's %s", cfg.AgentTokenTTL, maxAgentTokenTTL)
	}
	k, err := aauth.LoadSigningKeys(cfg.SigningKeyPath, cfg.SigningKeyID, cfg.RetiredSigningKeyPaths)
	if err != nil {
		return nil, fmt.Errorf("aauth: %w", err)
	}
	key := &signingKey{k}
	if deps.OAuth == nil || deps.Credentials == nil || deps.Identities == nil || deps.DB == nil || deps.RevocationClient == nil {
		return nil, errors.New("aauth: missing dependencies")
	}
	if cfg.AgentTokenTTL <= 0 {
		cfg.AgentTokenTTL = defaultAgentTokenTTL
	}
	if cfg.EnrollmentTTL <= 0 {
		cfg.EnrollmentTTL = defaultEnrollmentTTL
	}
	if cfg.MaxLiveSubagents <= 0 {
		cfg.MaxLiveSubagents = defaultMaxLiveSubagents
	}
	p := &Server{
		cfg:              cfg,
		authority:        host,
		key:              key,
		oauth:            deps.OAuth,
		creds:            deps.Credentials,
		identities:       deps.Identities,
		redemptions:      &redemptions{db: deps.DB},
		db:               deps.DB,
		revocationClient: deps.RevocationClient,
		now:              time.Now,
	}
	p.limits = aauth.NewLimiter(cfg.RequestsPerMinute, func() time.Time { return p.now() })
	p.registerBridge(deps.OAuth)
	return p, nil
}

// Mount registers the Agent Provider's routes. (The bridge grant is
// registered on the token endpoint by New.)
func (p *Server) Mount(r chi.Router) {
	r.Post(pathToken, aauth.Observed("token", p.handleToken))
	r.Post(pathSubagent, aauth.Observed("subagent", p.handleSubagent))
	r.Post(pathRefresh, aauth.Observed("refresh", p.handleRefresh))
	r.Get(pathJWKS, p.handleJWKS)
	r.Get(pathMetadata, p.handleMetadata)
}

// VerifyAgentToken verifies an agent token this Agent Provider issued, for
// the co-hosted Person Server.
// Issuer is the Agent Provider's issuer: the iss of its agent tokens.
func (p *Server) Issuer() string { return p.cfg.Issuer }

func (p *Server) VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error) {
	return p.key.verify(raw, p.cfg.Issuer, now)
}

// agentRow returns an agent token's credential row: the row, not only the
// signature, so a revoked or unknown token is refused (revoked_jwt), and a
// row of another kind of token is not an agent token (invalid_jwt). A
// storage failure is returned as is: fail closed.
func (p *Server) agentRow(ctx context.Context, jti string) (*domain.IssuedCredential, error) {
	row, err := p.creds.CredentialByJTI(ctx, jti)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token is revoked or unknown")
	case err != nil:
		return nil, fmt.Errorf("reading the agent token: %w", err)
	case row.IsRevoked:
		return nil, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token is revoked")
	case row.GrantType != domain.GrantTypeAAuthAgent || row.IdentityID == nil:
		return nil, aauth.SigErr(aauth.ErrCodeInvalidJWT, "not an agent token")
	}
	return row, nil
}

// LiveAgent returns a verified agent token's credential row and identity,
// for the co-hosted Person Server: refused as agentRow refuses, and with
// revoked_jwt when the identity is gone or not active.
func (p *Server) LiveAgent(ctx context.Context, jti string) (*domain.IssuedCredential, *domain.Identity, error) {
	row, err := p.agentRow(ctx, jti)
	if err != nil {
		return nil, nil, err
	}
	identity, err := p.identities.GetIdentity(ctx, *row.IdentityID, row.AccountID, row.ProjectID)
	switch {
	case errors.Is(err, sql.ErrNoRows) || err == nil && identity.Status != domain.IdentityStatusActive:
		return nil, nil, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent is no longer active")
	case err != nil:
		return nil, nil, fmt.Errorf("reading the agent's identity: %w", err)
	}
	return row, identity, nil
}

func (p *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, struct {
		Issuer  string   `json:"issuer"`
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"accept_signature_algs"`
		aauth.DisplayMetadata
	}{p.cfg.Issuer, p.cfg.Issuer + pathJWKS, aauth.SupportedAlgs, p.cfg.Display})
}

func (p *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	aauth.WriteCacheableJSON(w, p.key.JWKS())
}

// bootstrapRequest is the /ap/token body. The bootstrap draft names no
// members yet, so ZeroID reads two and keeps the rest: evidence lists the
// workload's platform tokens (exactly one today), and attestation, the one
// member aauth-go's agentprovider client sends, is accepted in its place.
// Every other member is kept in extra, as sent, for when the draft defines it.
type bootstrapRequest struct {
	evidence string
	extra    map[string]jsontext.Value
}

func parseBootstrapRequest(body []byte) (bootstrapRequest, error) {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(body, &members); err != nil {
		return bootstrapRequest{}, errors.New("the body must be a JSON object")
	}
	var tokens []string
	if raw, ok := members["evidence"]; ok {
		if err := json.Unmarshal(raw, &tokens); err != nil {
			return bootstrapRequest{}, errors.New("evidence must be an array of platform tokens")
		}
		delete(members, "evidence")
	}
	if raw, ok := members["attestation"]; ok {
		var token string
		if err := json.Unmarshal(raw, &token); err != nil {
			return bootstrapRequest{}, errors.New("attestation must be a platform token")
		}
		tokens = append(tokens, token)
		delete(members, "attestation")
	}
	if len(tokens) != 1 || tokens[0] == "" {
		return bootstrapRequest{}, errors.New(`send exactly one platform token: {"evidence": ["<platform token>"]}`)
	}
	return bootstrapRequest{evidence: tokens[0], extra: members}, nil
}

// handleToken is POST /ap/token: an hwk-signed request carrying a platform
// token returns an agent token bound to the hwk key.
func (p *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	body, key, ok := aauth.VerifySigned(w, r, maxBootstrapBody, p.authority, p.now(), "hwk", aauth.ResolveHWK)
	if !ok {
		return
	}
	req, err := parseBootstrapRequest(body)
	if err != nil {
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if len(req.extra) > 0 {
		// Names only: a value may carry a credential.
		log.Info().Strs("members", slices.Sorted(maps.Keys(req.extra))).
			Msg("aauth: an /ap/token request carried members ZeroID does not read yet")
	}
	token, ttl, err := p.bootstrap(r.Context(), req.evidence, key)
	respondIssued(w, r, token, ttl, err, failure{http.StatusServiceUnavailable, "temporarily_unavailable",
		"agent token issuance is temporarily unavailable", "bootstrap"})
}

// refusal is a request refused for what it carries, not a server
// failure.
type refusal struct {
	code, description string
	cause             error
	// status overrides the default 403; retryAfter, when set, is sent as
	// Retry-After (seconds).
	status, retryAfter int
}

func (e *refusal) Error() string { return e.code + ": " + e.description }

// write answers the refusal: after the signature verified, so its status
// (403 by default) and never Signature-Error, with Retry-After when set.
func (e *refusal) write(w http.ResponseWriter, r *http.Request) {
	status := http.StatusForbidden
	if e.status != 0 {
		status = e.status
	}
	if e.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.retryAfter))
	}
	aauth.WriteError(w, r, status, e.code, e.description)
}
func (e *refusal) Unwrap() error { return e.cause }

// notAccepted is the one answer for every refusal before the assertion's
// signature has verified, whatever the reason: a distinct answer would tell
// an unsigned probe which issuers and claim values an account trusts. The
// reason goes to the log. (The hwk signature proves only that the caller
// holds a key it generated, which anyone can.)
func notAccepted(cause error) error {
	return &refusal{code: "access_denied", description: "the attestation was not accepted", cause: cause}
}

// refusalOrFailure keeps an OAuth error's 4xx as a refusal with its own code
// and description, and anything else as a server failure.
func refusalOrFailure(err error) error {
	var oe *service.OAuthError
	if errors.As(err, &oe) && oe.HTTPStatus < http.StatusInternalServerError {
		return &refusal{code: oe.Code, description: oe.Description, cause: err}
	}
	return err
}

// bootstrap verifies the attestation, binds it to key, and mints the agent
// token through IssueCredential. It returns the token and its lifetime in
// seconds.
func (p *Server) bootstrap(ctx context.Context, attestation string, key aauth.JWK) (string, int, error) {
	jkt, err := key.Thumbprint()
	if err != nil {
		return "", 0, &refusal{code: "invalid_request", description: "the signing key has no thumbprint", cause: err}
	}

	entry, ok, err := p.oauth.LookupWorkloadIssuer(ctx, attestation)
	if err != nil {
		if failure := refusalOrFailure(err); !isRefusal(failure) {
			return "", 0, failure
		}
		return "", 0, notAccepted(err)
	}
	if !ok {
		return "", 0, notAccepted(errors.New("the attestation's issuer is not a workload issuer"))
	}
	// The Agent Provider's own issuer names this server too, when it has its
	// own host (aauth.agent_provider.issuer): a workload mints its platform token for it.
	wa, err := p.oauth.VerifyWorkloadAssertion(ctx, attestation, entry, "attestation", nil, p.cfg.Issuer)
	if err != nil {
		if failure := refusalOrFailure(err); !isRefusal(failure) {
			return "", 0, failure
		}
		return "", 0, notAccepted(err)
	}

	// Limited per workload subject once the attestation has verified, and
	// before anything is claimed or spent: a limited request changes nothing.
	if ok, wait := p.limits.Allow("token:" + wa.Entry.Row.Issuer + "\x00" + wa.Subject); !ok {
		return "", 0, rateLimited(wait)
	}

	// Bookkeeping after the claim must outlive the request: a client that
	// disconnects mid-issuance must not leave its attestation half-redeemed.
	bookkeeping := func() (context.Context, context.CancelFunc) {
		return aauth.Detached(ctx, 5*time.Second)
	}

	claim, age, err := p.redemptions.claim(ctx, wa.ReplayKey, jkt, wa.ExpiresAt.Add(service.SingleUseSkew))
	if err != nil {
		return "", 0, fmt.Errorf("claiming the attestation: %w", err)
	}
	switch claim {
	case claimRefused:
		return "", 0, &refusal{code: "invalid_grant", description: "the attestation was already redeemed by another key"}
	case claimPending:
		if age < pendingStale {
			// The first request is still running: it will mint (a retry then
			// repeats) or be refused or cleaned up (a retry is told so).
			return "", 0, &refusal{code: "temporarily_unavailable", status: http.StatusServiceUnavailable, retryAfter: 1,
				description: "a redemption of this attestation by this key is still in progress; retry"}
		}
		// Far longer than any request runs: its bookkeeping failed or its
		// process died. Final, so no client loops on it.
		return "", 0, &refusal{code: "invalid_grant",
			description: "an earlier redemption of this attestation by this key did not complete; retry with a fresh platform token"}
	case claimRefusedEarlier:
		return "", 0, &refusal{code: "invalid_grant",
			description: "an earlier redemption of this attestation by this key was refused; retry with a fresh platform token"}
	case claimExpired:
		return "", 0, &refusal{code: "invalid_grant", description: "the attestation has expired"}
	case claimFresh:
		if err := p.oauth.SpendSingleUse(ctx, wa.ReplayKey, wa.ExpiresAt); err != nil {
			if errors.Is(err, dpop.ErrReplay) {
				// Spent at the token endpoint. The claim is marked refused,
				// so every later redemption is refused too.
				bctx, cancel := bookkeeping()
				mErr := p.redemptions.refuse(bctx, wa.ReplayKey)
				cancel()
				if mErr != nil {
					log.Warn().Err(mErr).Msg("aauth: could not record a refused redemption")
				}
				return "", 0, &refusal{code: "invalid_grant", description: "the attestation has already been used"}
			}
			bctx, cancel := bookkeeping()
			p.forget(bctx, wa)
			cancel()
			return "", 0, fmt.Errorf("spending the attestation: %w", err)
		}
	}
	fresh := claim == claimFresh
	// A refusal after a fresh claim is recorded, so the same key is refused
	// at once next time instead of being told to retry.
	refused := func(err error) error {
		if fresh && isRefusal(err) {
			bctx, cancel := bookkeeping()
			defer cancel()
			if mErr := p.redemptions.refuse(bctx, wa.ReplayKey); mErr != nil {
				log.Warn().Err(mErr).Msg("aauth: could not record a refused redemption")
			}
		}
		return err
	}
	// cleanup undoes a fresh claim after a server-side failure minted
	// nothing, so a retry with the same platform token works.
	cleanup := func() {
		if fresh {
			bctx, cancel := bookkeeping()
			defer cancel()
			p.oauth.ReleaseWorkloadAssertion(bctx, wa)
			p.forget(bctx, wa)
		}
	}

	identity, err := p.oauth.ResolveWorkloadAgent(ctx, wa, string(domain.GrantTypeAAuthAgent))
	if err != nil {
		failure := refusalOrFailure(err)
		if !isRefusal(failure) {
			cleanup()
		}
		return "", 0, refused(failure)
	}
	// A repeat redemption hands the key what it already had, so a revocation
	// stands: once an agent token of this key, or one refreshed from it, was
	// revoked, the key cannot mint its way back in with the same platform
	// token. A fresh platform token is a new attestation and may enroll it.
	if !fresh {
		switch revoked, err := p.keyRevoked(ctx, identity.ID, jkt); {
		case err != nil:
			return "", 0, fmt.Errorf("checking the key's agent tokens: %w", err)
		case revoked:
			return "", 0, &refusal{code: "invalid_grant",
				description: "an agent token of this key was revoked; enroll with a fresh platform token"}
		}
	}
	// One policy read for this resolve and the issuance's enforcement.
	ctx = service.WithPolicyMemo(ctx)
	policy, err := p.oauth.ResolveWorkloadPolicy(ctx, identity)
	if err != nil {
		cleanup()
		return "", 0, err
	}
	ttl := p.agentTokenTTL(policy)
	if ttl <= minAgentTokenTTL {
		// An agent refreshes when fewer than five minutes remain, so a token
		// of five minutes or less is due for refresh as it is issued, and the
		// agent would loop on /ap/token. A refusal keeps the attestation
		// spent, as every refusal does.
		return "", 0, refused(&refusal{code: "access_denied",
			description: fmt.Sprintf("the identity's credential policy allows tokens of at most %ds; an agent token needs over %ds", ttl, minAgentTokenTTL)})
	}
	sub := p.agentID(identity.ID)
	ps := p.personServer(identity, policy)
	// Issued on a detached context: a disconnect after the row commits must
	// not run cleanup() and release a spend that already minted.
	ictx, icancel := aauth.Detached(ctx, 10*time.Second)
	defer icancel()
	issued, issuedRow, err := p.creds.IssueCredential(ictx, service.IssueRequest{
		Identity:         identity,
		IdentityPolicyID: policy.GetID(),
		TTL:              ttl,
		GrantType:        domain.GrantTypeAAuthAgent,
		// Recorded on the row as the key the token is bound to (its cnf.jwk).
		DPoPKeyThumbprint: jkt,
		AAuthTokenSigner: p.signTracked(ictx, ps, func(jti string, iat, exp time.Time) (string, error) {
			return p.key.sign(p.cfg.Issuer, sub, key, jti, iat, exp, tokenExtras{PS: ps})
		}),
	})
	if err != nil {
		// Anything but a refusal (a tree that could not be read included) is
		// a passing server failure: release the attestation so a retry works.
		if service.IsIssuanceRefusal(err) {
			return "", 0, refused(&refusal{code: "access_denied", description: err.Error(), cause: err})
		}
		cleanup()
		return "", 0, fmt.Errorf("issuing the agent token: %w", err)
	}
	p.enroll(ictx, jkt, wa, identity, policy, issuedRow)
	if issued.ExpiresIn <= minAgentTokenTTL {
		// Clamped further inside issuance (token.max_ttl, or an identity near
		// its expiry). The token is valid; the agent will refresh at once.
		log.Warn().Int("expires_in", issued.ExpiresIn).Str("identity_id", identity.ID).
			Msg("aauth: agent token issued inside the five-minute refresh margin")
	}
	if fresh {
		bctx, cancel := bookkeeping()
		defer cancel()
		if err := p.redemptions.confirm(bctx, wa.ReplayKey); err != nil {
			// The token is issued; only a repeat redemption by this key is lost.
			log.Warn().Err(err).Msg("aauth: could not confirm a redemption; repeats by the same key get 503 until it goes stale, then a final refusal")
		}
	}
	return issued.AccessToken, issued.ExpiresIn, nil
}

func isRefusal(err error) bool {
	var r *refusal
	return errors.As(err, &r)
}

func (p *Server) forget(ctx context.Context, wa *service.WorkloadAssertion) {
	if err := p.redemptions.forget(ctx, wa.ReplayKey); err != nil {
		log.Warn().Err(err).Msg("aauth: could not forget a failed redemption; a retry by the same key will be refused")
	}
}
