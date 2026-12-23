package personserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// PersonTokenType is the person token's JWT typ (protocol draft, "Person
// Token").
const PersonTokenType = "aa-person+jwt"

// maxPersonTokenTTL caps a person token's lifetime (protocol draft, "Person
// Token": at most an hour).
const maxPersonTokenTTL = 3600

// pendingTTL is how long a request waits on its person before it expires.
const pendingTTL = 10 * time.Minute

// denialCooldown is how long a denial answers the agent's repeat requests
// for the same resource at once, without asking again.
const denialCooldown = 10 * time.Minute

// maxJustification bounds the agent's justification, shown to the person:
// about 1,500 words of English, well inside the request body's limit.
const maxJustification = 8 << 10

// personRequest is the body of POST /ps/person (protocol draft, "Person
// Token Request").
type personRequest struct {
	Resource      string   `json:"resource"`
	MissionS256   string   `json:"mission_s256"`
	SubagentToken string   `json:"subagent_token"`
	UpstreamToken string   `json:"upstream_token"`
	Justification string   `json:"justification"`
	Capabilities  []string `json:"capabilities"`
	// Extra keeps every member beyond those above, as sent, for a policy or
	// a later version of the protocol to act on.
	Extra map[string]jsontext.Value `json:",embed"`
}

// handlePersonToken is POST /ps/person. A person token is issued at once
// when the agent's person has approved it for the resource and the approval
// is remembered; otherwise the request waits on the person (202) and the
// agent polls its pending URL.
func (s *Server) handlePersonToken(w http.ResponseWriter, r *http.Request) {
	// One policy read for the whole request: the resource check and issuance.
	r = r.WithContext(service.WithPolicyMemo(r.Context()))
	var req personRequest
	a, ok := s.begin(w, r, "person", &req)
	if !ok {
		return
	}
	aauth.LogExtraMembers("/ps/person", req.Extra)
	switch _, err := domain.ValidateServerIdentifier(req.Resource); {
	case err != nil:
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", "resource must be an AAuth server identifier")
		return
	case req.MissionS256 != "" || req.SubagentToken != "" || req.UpstreamToken != "":
		// ponytail: missions, sub-agent and upstream tokens come later.
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", "mission_s256, subagent_token and upstream_token are not supported yet")
		return
	case len(req.Justification) > maxJustification:
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", fmt.Sprintf("justification is over %d bytes", maxJustification))
		return
	}
	// Decided before anyone is asked: a resource the agent's policy does not
	// list is refused, so an agent never bothers its person about it.
	if ok, _ := s.checkResource(w, r, a, req.Resource); !ok {
		return
	}
	// Each agent is bound to one person: its identity's owner. An agent
	// with none has nobody to ask; it can still act as itself at resources
	// that take its agent token alone.
	person := a.identity.OwnerUserID
	if person == "" {
		aauth.WriteError(w, r, http.StatusForbidden, "user_unreachable", "the agent has no person to ask")
		return
	}
	ctx := r.Context()
	tr := tokenRequest{resource: req.Resource, justification: req.Justification}
	switch d, err := s.consent(ctx, a.identity.ID, person, req.Resource); {
	case err != nil:
		serverError(w, r, "reading consent", err)
		return
	case d == decisionAllow:
		s.issue(w, r, a, person, tr)
		return
	case d == decisionDeny:
		aauth.WriteError(w, r, http.StatusForbidden, "denied", "the person denied this agent access to the resource")
		return
	}
	s.askPerson(w, r, a, person, tr, req.Capabilities, s.notifier())
}

// begin authenticates an agent's token request, counts it against the
// agent's limit for kind, and reads its JSON body into req. On failure it
// writes the answer and returns false.
func (s *Server) begin(w http.ResponseWriter, r *http.Request, kind string, req any) (*agent, bool) {
	a, body, ok := s.authenticate(w, r)
	if !ok {
		return nil, false
	}
	if ok, wait := s.limits.Allow(r.Context(), kind+":"+a.identity.ID); !ok {
		aauth.WriteRateLimited(w, r, "rate_limited", wait)
		return nil, false
	}
	if err := json.Unmarshal(body, req); err != nil {
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", "the body is not a JSON object")
		return nil, false
	}
	return a, true
}

// askPerson puts req to the agent's person and answers 202: through the
// consent page when the agent can send its person there, and the notifier
// when there is one. With neither,
// it is refused user_unreachable.
func (s *Server) askPerson(w http.ResponseWriter, r *http.Request, a *agent, person string, req tokenRequest, capabilities []string, notify Notifier) {
	interaction := s.cfg.InteractionURL != "" && slices.Contains(capabilities, "interaction")
	if !interaction && notify == nil {
		aauth.WriteError(w, r, http.StatusForbidden, "user_unreachable", "this Person Server has no way to reach the agent's person")
		return
	}
	id, code, interacting, err := s.openPending(r.Context(), a, person, req, interaction, notify)
	if err != nil {
		serverError(w, r, "opening a pending request", err)
		return
	}
	if interacting {
		writePending(w, id, true) // the answer a poll of the request gets
		return
	}
	writeAccepted(w, id, s.cfg.InteractionURL, code)
}

// checkResource reports whether the agent's credential policy lets the
// Person Server ask about resource (its aauth_allowed_resources lists it, or
// lists nothing), answering when it does not: 403 denied (a refusal on policy), or a
// failure to read the policy (err set).
func (s *Server) checkResource(w http.ResponseWriter, r *http.Request, a *agent, resource string) (ok bool, err error) {
	policy, err := s.identities.ResolveCredentialPolicy(r.Context(), a.identity)
	switch {
	case err != nil:
		serverError(w, r, "resolving the agent's credential policy", err)
		return false, err
	case policy != nil && len(policy.AAuthAllowedResources) > 0 && !slices.Contains(policy.AAuthAllowedResources, resource):
		aauth.WriteError(w, r, http.StatusForbidden, "denied", "the agent's credential policy does not let it ask for this resource")
		return false, nil
	}
	return true, nil
}

// consent is the person's remembered decision about the agent's person
// tokens at resource: decisionAsk when there is none in force.
func (s *Server) consent(ctx context.Context, identityID, person, resource string) (decision, error) {
	var approved bool
	err := s.db.NewSelect().Table("aauth_ps_consents").Column("approved").
		Where("identity_id = ? AND person_user_id = ? AND resource = ? AND kind = ? AND expires_at > ?",
			identityID, person, resource, kindPerson, s.now()).
		Scan(ctx, &approved)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return decisionAsk, nil
	case err != nil:
		return 0, err
	case approved:
		return decisionAllow, nil
	}
	return decisionDeny, nil
}

// tokenRequest is a token an agent asks for: a person token for resource,
// or, with auth (what its verified resource and presented tokens said), an
// auth token for scope there.
type tokenRequest struct {
	resource, scope, justification string
	auth                           *authGrant
	// polled is set when the token is issued on a poll of an approved
	// request, whose failures take the polling error codes.
	polled bool
}

// account is the resource's account the request is for: its resource
// token's account claim, or "" (account binding, AAuth 1.0 "Account
// Binding"). Different accounts are different grants.
func (r tokenRequest) account() string {
	if r.auth != nil {
		return r.auth.Account
	}
	return ""
}

func (r tokenRequest) kind() string {
	if r.auth != nil {
		return kindAuth
	}
	return kindPerson
}

// openPending returns the agent's open request of the same kind for the
// resource and scope, or opens one and prompts the person. interacting says
// the person has already arrived with the open request's code.
func (s *Server) openPending(ctx context.Context, a *agent, person string, req tokenRequest, interaction bool, notify Notifier) (id, code string, interacting bool, err error) {
	now := s.now()
	// One open request per agent, kind, resource, scope and account (a unique index);
	// one past its expiry is closed first, so it no longer holds the place.
	if _, err = s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", statusExpired).
		Where("identity_id = ? AND kind = ? AND resource = ? AND scope = ? AND account = ? AND status = ? AND expires_at <= ?",
			a.identity.ID, req.kind(), req.resource, req.scope, req.account(), statusPending, now).
		Exec(ctx); err != nil {
		return "", "", false, err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", false, err
	}
	p := Prompt{
		PendingID: base64.RawURLEncoding.EncodeToString(b), AccountID: a.identity.AccountID, ProjectID: a.identity.ProjectID,
		PersonUserID: person, Agent: a.claims.Subject, AgentIdentityID: a.identity.ID, Kind: req.kind(), Resource: req.resource,
		Scope: req.scope, Account: req.account(), Justification: req.justification, ExpiresAt: now.Add(pendingTTL),
	}
	var codeHash any // NULL without interaction
	if interaction {
		codeHash = hashCode(s.interactionCode(p.PendingID))
	}
	// A repeat request, or one racing it, gets the open one: no second
	// prompt, and with interaction the same code, so the one its person
	// may already hold keeps working (an agent retrying after a timeout). Once
	// the person has used it there is no code to give: it works once. An
	// auth request keeps the newest verified tokens it was asked with.
	var inserted bool
	if err := s.db.NewRaw(`INSERT INTO aauth_ps_pending
		(id, account_id, project_id, identity_id, person_user_id, kind, resource, scope, account, auth_request, justification, code_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (identity_id, kind, resource, scope, account) WHERE status = 'pending'
		DO UPDATE SET auth_request = COALESCE(EXCLUDED.auth_request, aauth_ps_pending.auth_request)
		RETURNING id, (xmax = 0), interacting_at IS NOT NULL`,
		p.PendingID, p.AccountID, p.ProjectID, p.AgentIdentityID, person, p.Kind, p.Resource, p.Scope, p.Account, req.auth,
		p.Justification, codeHash, now, p.ExpiresAt).
		Scan(ctx, &id, &inserted, &interacting); err != nil {
		return "", "", false, err
	}
	if interaction && !interacting {
		code = s.interactionCode(id)
		// A repeat of a request made without interaction, or one whose code
		// an earlier release drew at random, gets this code stored now (a
		// race to this is harmless: both write the same hash).
		if !inserted {
			h := hashCode(code)
			if _, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("code_hash = ?", h).
				Where("id = ? AND status = ? AND interacting_at IS NULL AND code_hash IS DISTINCT FROM ?", id, statusPending, h).Exec(ctx); err != nil {
				return "", "", false, err
			}
		}
	}
	if !inserted {
		return id, code, interacting, nil
	}
	if notify != nil {
		// Off the request: a slow notifier must not hold the agent's answer.
		go func() {
			nctx, cancel := aauth.Detached(ctx, 30*time.Second)
			defer cancel()
			if err := notify(nctx, p); err != nil {
				log.Warn().Err(err).Str("pending_id", p.PendingID).Msg("aauth: person server: the consent notifier failed")
			}
		}()
	}
	return id, code, interacting, nil
}

// writeAccepted answers 202 with the pending URL (protocol draft, "Deferred
// Responses"): relative, so it is same-origin for the agent whichever host
// it reached. With a code the agent is told to send its person to the
// consent page with it; otherwise the person is being asked out of band.
func writeAccepted(w http.ResponseWriter, id, interactionURL, code string) {
	req := httpsfv.NewDictionary()
	params := httpsfv.NewParams()
	kind := "approval"
	if code != "" {
		kind = "interaction"
		params.Add("url", interactionURL)
		params.Add("code", code)
	}
	req.Add("requirement", httpsfv.Item{Value: httpsfv.Token(kind), Params: params})
	if v, err := httpsfv.Marshal(req); err == nil {
		w.Header().Set("AAuth-Requirement", v)
	}
	writePending(w, id, false)
}

// pollSeconds is the Retry-After of a pending request: a person answers in
// seconds or minutes, so a tighter poll only costs reads.
const pollSeconds = "5"

// writePending answers 202: still waiting, poll the pending URL. It says
// "interacting" once the person has arrived with the code, so the agent
// stops prompting them.
func writePending(w http.ResponseWriter, id string, interacting bool) {
	h := w.Header()
	h.Set("Location", pathPending+id)
	h.Set("Retry-After", pollSeconds)
	h.Set("Cache-Control", "no-store")
	status := "pending"
	if interacting {
		status = "interacting"
	}
	aauth.WriteJSON(w, http.StatusAccepted, map[string]string{"status": status})
}

// issue issues the agent the token req asks for, for person, and answers
// with it, reporting whether it did. The token is an issued_credentials
// row: a local agent's person token is the child of the agent token that
// asked, and an auth token the child of the person token behind it
// (domain.GrantTypeAAuthAuth).
func (s *Server) issue(w http.ResponseWriter, r *http.Request, a *agent, person string, req tokenRequest) bool {
	ctx, cancel := aauth.Detached(r.Context(), 10*time.Second)
	defer cancel()
	// One policy read for this resolve and the issuance's enforcement.
	ctx = service.WithPolicyMemo(ctx)
	policy, err := s.identities.ResolveCredentialPolicy(ctx, a.identity)
	if err != nil {
		serverError(w, r, "resolving the agent's credential policy", err)
		return false
	}
	claims := map[string]any{"iss": s.cfg.Issuer, "dwk": aauth.PersonMetadataDWK, "aud": req.resource,
		"cnf": map[string]any{"jwk": a.claims.Cnf.PublicJWK()}}
	typ, grantType, field := PersonTokenType, domain.GrantTypeAAuthPerson, "person_token"
	notAfter := a.claims.ExpiresAt
	var jkt, parentJTI, missionID string
	// A local agent's person token hangs from its agent token; a remote
	// agent's token has no row here.
	if a.row != nil {
		parentJTI, missionID = a.claims.JTI, a.row.MissionID
	}
	// What the token's parent failing means to the agent.
	expired := func() {
		aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the agent token has expired"))
	}
	revoked := func() {
		aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked"))
	}
	if g := req.auth; g != nil {
		typ, grantType, field = AuthTokenType, domain.GrantTypeAAuthAuth, "auth_token"
		jkt, parentJTI = g.AgentJKT, g.ParentJTI
		claims["sub"], claims["ps"] = g.Subject, s.cfg.Issuer
		if req.scope != "" {
			claims["scope"] = req.scope
		}
		if g.Account != "" {
			claims["account"] = g.Account
		}
		if g.PresentedExp.Before(notAfter) {
			notAfter = g.PresentedExp
			expired = func() { presentedExpired(w, r, req.polled) }
		}
		revoked = func() { presentedRevoked(w, r, req.polled) }
	} else {
		claims["sub"] = directedSubject([]byte(s.cfg.SubjectSecret), a.identity.AccountID+":"+person, req.resource)
		if jkt, err = a.claims.Cnf.Thumbprint(); err != nil {
			serverError(w, r, "thumbprinting the agent key", err)
			return false
		}
	}
	ttl := min(maxPersonTokenTTL, int(notAfter.Sub(s.now())/time.Second))
	if policy != nil && policy.MaxTTLSeconds > 0 {
		ttl = min(ttl, policy.MaxTTLSeconds)
	}
	if ttl <= 0 {
		expired()
		return false
	}
	issued, cred, err := s.creds.IssueCredential(ctx, service.IssueRequest{
		Identity:            a.identity,
		IdentityPolicyID:    policy.GetID(),
		TTL:                 ttl,
		GrantType:           grantType,
		Audience:            []string{req.resource},
		ParentJTI:           parentJTI,
		MissionID:           missionID,
		CredentialExpiresAt: &notAfter,
		DPoPKeyThumbprint:   jkt, // recorded as the key the token is bound to
		AAuthTokenSigner: func(jti string, iat, exp time.Time) (string, error) {
			claims["jti"], claims["iat"], claims["exp"] = jti, iat, exp
			return s.key.SignJWT(typ, claims)
		},
	})
	// A revocation of the parent racing this issuance either refuses it here
	// or revokes the new token with the parent (CredentialRepository.Create).
	switch {
	case errors.Is(err, domain.ErrParentRevoked):
		revoked()
		return false
	case service.IsIssuanceRefusal(err):
		aauth.WriteError(w, r, http.StatusForbidden, "denied", err.Error())
		return false
	case err != nil:
		serverError(w, r, "issuing a "+typ, err)
		return false
	}
	// discard revokes the new token, never handed out.
	discard := func(reason string) {
		if rErr := s.creds.RevokeCredential(ctx, cred.ID, cred.AccountID, cred.ProjectID, reason); rErr != nil {
			log.Error().Err(rErr).Str("jti", cred.JTI).Msg("aauth: person server: could not revoke a token never handed out")
		}
	}
	if a.remote {
		// Linked to the remote agent token, so its revocation reaches it.
		stands, err := s.linkRemoteIssued(ctx, a.provider, a.claims.JTI, cred.JTI, cred.ExpiresAt)
		if err != nil || !stands {
			discard("aauth: agent token revoked during issuance")
			if err != nil {
				serverError(w, r, "linking a token to its agent token", err)
			} else {
				aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked by its Agent Provider"))
			}
			return false
		}
	}
	// A local agent's auth token hangs from the person token, whose parent
	// may be another of the agent's tokens on the same key than the one
	// that signed this request. The signer was checked before the
	// resource's keys were fetched, so a revocation since then is caught
	// here.
	// ponytail: checked during the request only; a later revocation of
	// that agent token alone does not reach the auth token (the person
	// token's own agent token's does). A second link if that matters.
	if req.auth != nil && a.row != nil {
		signer, err := s.creds.CredentialByJTI(ctx, a.claims.JTI)
		if err != nil || signer.IsRevoked {
			discard("aauth: agent token revoked during issuance")
			if err != nil {
				serverError(w, r, "reading the agent token", err)
			} else {
				aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked"))
			}
			return false
		}
	}
	// A step-up's parent is the person token, which Create checked under its
	// lock. The auth token it presented was checked before the resource's
	// keys were fetched, so a revocation since then is caught here.
	if g := req.auth; g != nil && g.PresentedJTI != g.ParentJTI {
		presented, err := s.creds.CredentialByJTI(ctx, g.PresentedJTI)
		if err != nil || presented.IsRevoked {
			discard("aauth: presented auth token revoked during issuance")
			if err != nil {
				serverError(w, r, "reading the presented token", err)
			} else {
				revoked()
			}
			return false
		}
	}
	aauth.WriteJSON(w, http.StatusOK, map[string]any{field: issued.AccessToken, "expires_in": issued.ExpiresIn})
	return true
}

// presentedExpired answers that the token an auth request presented has
// expired: expired_presented_token on the request (AAuth 1.0 "Token
// Endpoint Error Codes"), 408 expired on a poll ("Polling Error Codes"),
// after which the agent starts over with fresh tokens.
func presentedExpired(w http.ResponseWriter, r *http.Request, polled bool) {
	if polled {
		aauth.WriteError(w, r, http.StatusRequestTimeout, "expired", "the presented token has expired")
		return
	}
	aauth.WriteError(w, r, http.StatusBadRequest, "expired_presented_token", "the presented token has expired")
}

// presentedRevoked answers that the token an auth request presented was
// revoked: revoked_presented_token on the request, 403 revoked on a poll.
func presentedRevoked(w http.ResponseWriter, r *http.Request, polled bool) {
	if polled {
		aauth.WriteError(w, r, http.StatusForbidden, "revoked", "the presented token was revoked")
		return
	}
	aauth.WriteError(w, r, http.StatusBadRequest, "revoked_presented_token", "the presented token was revoked")
}

// directedSubject is a person's identifier at one resource (protocol draft,
// "Directed Identifiers"): HMAC-SHA-256 under the deployment's subject
// secret over the length-prefixed resource and person, base64url. Each
// resource sees its own value, the same for every agent and key, as
// aauth-go's DirectedSubject derives it. person is tenant-qualified.
func directedSubject(key []byte, person, resource string) string {
	m := hmac.New(sha256.New, key)
	for _, f := range []string{resource, person} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		m.Write(n[:])
		m.Write([]byte(f))
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// codeAlphabet is Crockford base32: no I, L, O or U to misread.
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// interactionCode is pending request id's interaction code, XXXX-XXXX (40
// bits), the form aauth-go uses: HMAC-SHA-256 under the subject secret, so
// every answer for the request gives the same code and nothing but its hash
// is stored. A code only finds the request; deciding it takes the person's
// own session.
func (s *Server) interactionCode(id string) string {
	m := hmac.New(sha256.New, []byte(s.cfg.SubjectSecret))
	m.Write([]byte("aauth-ps-interaction-code\x00" + id))
	out := make([]byte, 0, 9)
	for i, v := range m.Sum(nil)[:8] {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, codeAlphabet[int(v)%len(codeAlphabet)])
	}
	return string(out)
}

// hashCode is the stored form of an interaction code: SHA-256 of its
// canonical form, so lookalikes a person types (i, l, o, lower case,
// spaces, the dash) find it.
func hashCode(code string) string {
	canon := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ':
			return -1
		case 'I', 'L':
			return '1'
		case 'O':
			return '0'
		}
		return r
	}, strings.ToUpper(code))
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:])
}
