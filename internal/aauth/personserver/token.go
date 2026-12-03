package personserver

import (
	"context"
	"crypto"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// Token types and lifetimes of the auth-token flow (protocol draft, "Auth
// Token" and "Resource Token").
const (
	AuthTokenType     = "aa-auth+jwt"
	ResourceTokenType = "aa-resource+jwt"
	// maxResourceTokenLifetime is the longest resource token accepted: a
	// resource SHOULD NOT issue one for longer.
	maxResourceTokenLifetime = 5 * time.Minute
)

// The kinds of token a request asks for: a pending request's and a
// remembered decision's.
const (
	kindPerson = "person"
	kindAuth   = "auth"
)

// authRequest is the body of POST /ps/token (protocol draft, "Auth Token
// Request").
type authRequest struct {
	ResourceToken  string   `json:"resource_token"`
	PresentedToken string   `json:"presented_token"`
	SubagentToken  string   `json:"subagent_token"`
	UpstreamToken  string   `json:"upstream_token"`
	Justification  string   `json:"justification"`
	Capabilities   []string `json:"capabilities"`
}

// authGrant is what an auth token is issued from: what the verified
// resource token and presented token said. A deferred request keeps it
// (aauth_ps_pending.auth_request), so the token is issued as the request
// was verified, after the resource token itself has expired.
type authGrant struct {
	Subject      string    `json:"sub"`
	Account      string    `json:"account,omitempty"`
	AgentJKT     string    `json:"agent_jkt"`
	PresentedJTI string    `json:"presented_jti"`
	PresentedExp time.Time `json:"presented_exp"`
}

// tokenError is a token endpoint refusal (protocol draft, "Token Endpoint
// Error Codes"): 400 with code.
type tokenError struct{ code, detail string }

func (e *tokenError) Error() string { return e.code + ": " + e.detail }

func refuse(code, format string, a ...any) error {
	return &tokenError{code: code, detail: fmt.Sprintf(format, a...)}
}

// handleAuthToken is POST /ps/token: an auth token for the scope a
// resource asked for, in the resource token it gave the agent. It is issued
// at once when the person approved that scope there and the approval is
// remembered, or the agent's credential policy pre-approves it; otherwise
// the request waits on the person (202), as a person token request does.
//
// ponytail: three-party only. A resource token addressed to an access
// server, a resource's own interaction requirement, missions, sub-agent and
// upstream tokens are refused.
func (s *Server) handleAuthToken(w http.ResponseWriter, r *http.Request) {
	a, body, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if ok, wait := s.limits.Allow(ctx, "auth:"+a.identity.ID); !ok {
		aauth.WriteRateLimited(w, "rate_limited", wait)
		return
	}
	var req authRequest
	if err := json.Unmarshal(body, &req); err != nil {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "the body is not a JSON object")
		return
	}
	switch {
	case req.ResourceToken == "" || req.PresentedToken == "":
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "resource_token and presented_token are required")
		return
	case req.SubagentToken != "" || req.UpstreamToken != "":
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "subagent_token and upstream_token are not supported yet")
		return
	case len(req.Justification) > maxJustification:
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("justification is over %d bytes", maxJustification))
		return
	}
	person := a.identity.OwnerUserID
	if person == "" {
		aauth.WriteError(w, http.StatusForbidden, "user_unreachable", "the agent has no person to ask")
		return
	}
	resource, scope, g, err := s.verifyAuthRequest(ctx, a, req)
	if !writeVerifyError(w, err) {
		return
	}
	switch decision, err := s.authDecision(ctx, a, person, resource, scope); {
	case err != nil:
		serverError(w, "reading consent", err)
		return
	case decision == decisionAllow:
		s.issue(w, r, a, grant{kind: kindAuth, resource: resource, person: person, scope: scope, auth: g})
		return
	case decision == decisionDeny:
		aauth.WriteError(w, http.StatusForbidden, "denied", "the person denied this agent that access at the resource")
		return
	}
	interaction := s.cfg.InteractionURL != "" && slices.Contains(req.Capabilities, "interaction")
	notify := s.notifier()
	if !interaction && notify == nil {
		aauth.WriteError(w, http.StatusForbidden, "user_unreachable", "this Person Server has no way to reach the agent's person")
		return
	}
	id, code, err := s.openPending(ctx, a, person, pendingRequest{
		kind: kindAuth, resource: resource, scope: scope, justification: req.Justification, auth: g,
	}, interaction, notify)
	if err != nil {
		serverError(w, "opening a pending request", err)
		return
	}
	writeAccepted(w, id, s.cfg.InteractionURL, code)
}

// writeVerifyError answers a verification failure, reporting whether there
// was none: a refusal with its code, a failure to read keys or rows as 500.
func writeVerifyError(w http.ResponseWriter, err error) bool {
	var te *tokenError
	switch {
	case err == nil:
		return true
	case errors.As(err, &te):
		aauth.WriteError(w, http.StatusBadRequest, te.code, te.detail)
	default:
		serverError(w, "verifying an auth token request", err)
	}
	return false
}

// verifyAuthRequest verifies an auth token request's resource token and
// presented token together (protocol draft, "Resource Token Verification"),
// and returns the resource, its requested scope (normalized) and what the
// token is issued from. The presented token is checked first, against this
// Person Server's own keys and rows, so only a resource the agent's person
// approved it for is ever fetched from. A refusal is a *tokenError; any
// other error is a failure to read keys or rows.
func (s *Server) verifyAuthRequest(ctx context.Context, a *agent, req authRequest) (resource, scope string, g *authGrant, err error) {
	unverified, err := jwt.ParseInsecure([]byte(req.ResourceToken))
	if err != nil {
		return "", "", nil, refuse("invalid_resource_token", "not a JWT")
	}
	resource, _ = unverified.Issuer()
	if aud, _ := unverified.Audience(); len(aud) != 1 || aud[0] != s.cfg.Issuer {
		return "", "", nil, refuse("invalid_resource_token", "aud is %v, not this Person Server; it federates with no access server", aud)
	}
	if _, err := domain.ValidateServerIdentifier(resource); err != nil {
		return "", "", nil, refuse("invalid_resource_token", "iss is not an AAuth server identifier")
	}
	jkt, err := a.claims.Cnf.Thumbprint()
	if err != nil {
		return "", "", nil, err
	}
	p, err := s.verifyPresented(ctx, a, req.PresentedToken, resource, jkt)
	if err != nil {
		return "", "", nil, err
	}

	rc, err := aauth.ParseJWT(req.ResourceToken, ResourceTokenType, s.resources.keyFor(ctx, resource))
	switch {
	case errors.Is(err, aauth.ErrUnavailable):
		return "", "", nil, err
	case err != nil:
		return "", "", nil, refuse("invalid_resource_token", "%v", err)
	}
	claim := func(name string) string { v, _ := jwt.Get[string](rc, name); return v }
	iat, okIat := rc.IssuedAt()
	exp, okExp := rc.Expiration()
	jti, _ := rc.JwtID()
	sub, _ := rc.Subject()
	switch {
	case claim("dwk") != ResourceMetadataDWK:
		return "", "", nil, refuse("invalid_resource_token", "dwk is not %s", ResourceMetadataDWK)
	case !okIat || !okExp || exp.Sub(iat) > maxResourceTokenLifetime:
		return "", "", nil, refuse("invalid_resource_token", "no iat or exp, or a lifetime over %s", maxResourceTokenLifetime)
	case !s.now().Before(exp):
		return "", "", nil, refuse("expired_resource_token", "the resource token has expired")
	case jti == "" || sub == "" || claim("ps") == "" || claim("presented_jti") == "" || claim("agent_jkt") == "":
		return "", "", nil, refuse("invalid_resource_token", "jti, sub, ps, presented_jti and agent_jkt are required")
	case claim("ps") != s.cfg.Issuer:
		return "", "", nil, refuse("invalid_resource_token", "ps names another Person Server")
	case claim("agent_jkt") != jkt:
		return "", "", nil, refuse("invalid_resource_token", "agent_jkt is not the requesting agent's key")
	case claim("presented_jti") != p.jti:
		return "", "", nil, refuse("invalid_resource_token", "presented_jti does not name the presented token")
	case sub != p.sub:
		return "", "", nil, refuse("invalid_resource_token", "sub does not match the presented token")
	case claim("mission_s256") != "" || claim("tenant") != "":
		// The presented token carries neither: this Person Server issues none.
		return "", "", nil, refuse("invalid_resource_token", "mission_s256 and tenant do not match the presented token")
	}
	if _, ok := rc.Field("interaction"); ok {
		return "", "", nil, refuse("invalid_request", "a resource's own interaction requirement is not supported yet")
	}
	// The presented token is the agent's current person's: an owner change
	// since it was issued ends what it vouched for.
	if p.sub != directedSubject([]byte(s.cfg.SubjectSecret), a.identity.AccountID+":"+a.identity.OwnerUserID, resource) {
		return "", "", nil, refuse("revoked_presented_token", "the agent is no longer bound to the presented token's person")
	}
	return resource, normalizeScope(claim("scope")), &authGrant{
		Subject: sub, Account: claim("account"), AgentJKT: jkt, PresentedJTI: p.jti, PresentedExp: p.exp,
	}, nil
}

// presented is a verified presented token.
type presented struct {
	jti, sub string
	exp      time.Time
}

// verifyPresented verifies the token the agent presented to resource: a
// person token or an auth token this Person Server issued to this agent,
// for resource, bound to the agent's key jkt, and neither revoked nor
// expired.
func (s *Server) verifyPresented(ctx context.Context, a *agent, raw, resource, jkt string) (*presented, error) {
	invalid := func(format string, args ...any) error { return refuse("invalid_presented_token", format, args...) }
	typ, grant := PersonTokenType, domain.GrantTypeAAuthPerson
	if msg, err := jws.Parse([]byte(raw)); err == nil && len(msg.Signatures()) == 1 {
		if t, _ := msg.Signatures()[0].ProtectedHeaders().Type(); t == AuthTokenType {
			typ, grant = AuthTokenType, domain.GrantTypeAAuthAuth
		}
	}
	tok, err := aauth.ParseJWT(raw, typ, func(kid string) (crypto.PublicKey, error) {
		if pub, ok := s.key.PublicKeyFor(kid); ok {
			return pub, nil
		}
		return nil, nil
	})
	if err != nil {
		return nil, invalid("%v", err)
	}
	iss, _ := tok.Issuer()
	aud, _ := tok.Audience()
	jti, _ := tok.JwtID()
	sub, _ := tok.Subject()
	iat, okIat := tok.IssuedAt()
	exp, okExp := tok.Expiration()
	dwk, _ := jwt.Get[string](tok, "dwk")
	ps, _ := jwt.Get[string](tok, "ps")
	cnf, cnfErr := aauth.CnfJWK(tok)
	var cnfJKT string
	if cnfErr == nil {
		cnfJKT, cnfErr = cnf.Thumbprint()
	}
	switch {
	case iss != s.cfg.Issuer || dwk != aauth.PersonMetadataDWK:
		return nil, invalid("not issued by this Person Server")
	case typ == AuthTokenType && ps != iss:
		return nil, invalid("an auth token's ps must be its iss")
	case len(aud) != 1 || aud[0] != resource:
		return nil, invalid("aud is not the resource token's iss")
	case !okIat || !okExp || exp.Sub(iat) > time.Duration(maxPersonTokenTTL)*time.Second:
		return nil, invalid("no iat or exp, or a lifetime over an hour")
	case jti == "" || sub == "":
		return nil, invalid("jti and sub are required")
	case cnfErr != nil || cnfJKT != jkt:
		return nil, invalid("cnf.jwk is not the requesting agent's key")
	case !s.now().Before(exp):
		return nil, refuse("expired_presented_token", "the presented token has expired")
	}
	row, err := s.creds.CredentialByJTI(ctx, jti)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, invalid("not a token this Person Server issued")
	case err != nil:
		return nil, err
	case row.IdentityID == nil || *row.IdentityID != a.identity.ID || domain.NormalizeGrantType(string(row.GrantType)) != grant:
		return nil, invalid("not issued to this agent")
	case row.IsRevoked:
		return nil, refuse("revoked_presented_token", "the presented token was revoked")
	}
	return &presented{jti: jti, sub: sub, exp: exp}, nil
}

// decision is what a token request meets before anyone is asked.
type decision int

const (
	decisionAsk decision = iota
	decisionAllow
	decisionDeny
)

// authDecision decides an auth token request for scope at resource: a
// remembered denial that touches the scope refuses it, a remembered
// approval of a scope covering it or the credential policy's pre-approved
// scopes allow it, and otherwise the person is asked. The policy never
// overrides a person's denial. A resource is never new here: the presented
// token is a person token the person approved there, or an auth token
// issued on one.
func (s *Server) authDecision(ctx context.Context, a *agent, person, resource, scope string) (decision, error) {
	var decided []struct {
		Approved bool   `bun:"approved"`
		Scope    string `bun:"scope"`
	}
	if err := s.db.NewSelect().Table("aauth_ps_consents").Column("approved", "scope").
		Where("identity_id = ? AND person_user_id = ? AND resource = ? AND kind = ? AND expires_at > ?",
			a.identity.ID, person, resource, kindAuth, s.now()).
		Scan(ctx, &decided); err != nil {
		return 0, err
	}
	approved := false
	for _, d := range decided {
		switch {
		case !d.Approved && (d.Scope == scope || scopesOverlap(d.Scope, scope)):
			return decisionDeny, nil
		case d.Approved && scopeWithin(scope, d.Scope):
			approved = true
		}
	}
	if approved {
		return decisionAllow, nil
	}
	policy, err := s.identities.ResolveCredentialPolicy(service.WithPolicyMemo(ctx), a.identity)
	if err != nil {
		return 0, err
	}
	if scope != "" && policy != nil && len(policy.AAuthPreapprovedScopes) > 0 &&
		scopeWithin(scope, strings.Join(policy.AAuthPreapprovedScopes, " ")) {
		return decisionAllow, nil
	}
	return decisionAsk, nil
}

// normalizeScope is scope's values (space-separated, protocol draft
// "Scopes"), deduplicated and sorted: one spelling per set, for the pending
// request, the remembered decision and the token.
func normalizeScope(scope string) string {
	f := strings.Fields(scope)
	slices.Sort(f)
	return strings.Join(slices.Compact(f), " ")
}

// scopeWithin reports whether every value of scope is one of of's.
func scopeWithin(scope, of string) bool {
	have := strings.Fields(of)
	for _, v := range strings.Fields(scope) {
		if !slices.Contains(have, v) {
			return false
		}
	}
	return true
}

// scopesOverlap reports whether scopes a and b share a value.
func scopesOverlap(a, b string) bool {
	have := strings.Fields(b)
	return slices.ContainsFunc(strings.Fields(a), func(v string) bool { return slices.Contains(have, v) })
}
