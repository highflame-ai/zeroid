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
	a, body, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if ok, wait := s.limits.Allow(r.Context(), "person:"+a.identity.ID); !ok {
		aauth.WriteRateLimited(w, r, "rate_limited", wait)
		return
	}
	var req personRequest
	if err := json.Unmarshal(body, &req); err != nil {
		aauth.WriteError(w, r, http.StatusBadRequest, "invalid_request", "the body is not a JSON object")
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
	approved, decided, err := s.consent(ctx, a.identity.ID, person, req.Resource)
	switch {
	case err != nil:
		serverError(w, r, "reading consent", err)
		return
	case decided && approved:
		s.issue(w, r, a, grant{kind: kindPerson, resource: req.Resource, person: person})
		return
	case decided:
		aauth.WriteError(w, r, http.StatusForbidden, "denied", "the person denied this agent access to the resource")
		return
	}
	interaction := s.cfg.InteractionURL != "" && slices.Contains(req.Capabilities, "interaction")
	notify := s.notifier()
	if !interaction && notify == nil {
		aauth.WriteError(w, r, http.StatusForbidden, "user_unreachable", "this Person Server has no way to reach the agent's person")
		return
	}
	id, code, err := s.openPending(ctx, a, person, pendingRequest{
		kind: kindPerson, resource: req.Resource, justification: req.Justification,
	}, interaction, notify)
	if err != nil {
		serverError(w, r, "opening a pending request", err)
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

// consent reports the person's remembered decision about the agent's
// person tokens at resource: decided is false when there is none in force.
func (s *Server) consent(ctx context.Context, identityID, person, resource string) (approved, decided bool, err error) {
	err = s.db.NewSelect().Table("aauth_ps_consents").Column("approved").
		Where("identity_id = ? AND person_user_id = ? AND resource = ? AND kind = ? AND expires_at > ?",
			identityID, person, resource, kindPerson, s.now()).
		Scan(ctx, &approved)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return approved, err == nil, err
}

// pendingRequest is a token request to put to the agent's person.
type pendingRequest struct {
	kind, resource, scope, justification string
	auth                                 *authGrant // kindAuth
}

// openPending returns the agent's open request of the same kind for the
// resource and scope, or opens one and prompts the person.
func (s *Server) openPending(ctx context.Context, a *agent, person string, req pendingRequest, interaction bool, notify Notifier) (id, code string, err error) {
	var authRequest any // NULL for a person token
	if req.auth != nil {
		b, err := json.Marshal(req.auth)
		if err != nil {
			return "", "", err
		}
		authRequest = string(b) // text: bun sends []byte as bytea
	}
	now := s.now()
	// One open request per agent, kind, resource and scope (a unique index);
	// one past its expiry is closed first, so it no longer holds the place.
	if _, err = s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", statusExpired).
		Where("identity_id = ? AND kind = ? AND resource = ? AND scope = ? AND status = ? AND expires_at <= ?",
			a.identity.ID, req.kind, req.resource, req.scope, statusPending, now).
		Exec(ctx); err != nil {
		return "", "", err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	p := Prompt{
		PendingID: base64.RawURLEncoding.EncodeToString(b), AccountID: a.identity.AccountID, ProjectID: a.identity.ProjectID,
		PersonUserID: person, Agent: a.claims.Subject, AgentIdentityID: a.identity.ID, Kind: req.kind, Resource: req.resource,
		Scope: req.scope, Justification: req.justification, ExpiresAt: now.Add(pendingTTL),
	}
	var codeHash any // NULL without interaction
	if interaction {
		codeHash = hashCode(s.interactionCode(p.PendingID))
	}
	// A repeat request, or one racing it, gets the open one: no second
	// prompt, and with interaction the same code, so the one its person
	// may already hold keeps working (an agent retrying after a timeout). An
	// auth request keeps the newest verified tokens it was asked with.
	var inserted bool
	if err := s.db.NewRaw(`INSERT INTO aauth_ps_pending
		(id, account_id, project_id, identity_id, person_user_id, kind, resource, scope, auth_request, justification, code_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (identity_id, kind, resource, scope) WHERE status = 'pending'
		DO UPDATE SET auth_request = COALESCE(EXCLUDED.auth_request, aauth_ps_pending.auth_request)
		RETURNING id, (xmax = 0)`,
		p.PendingID, p.AccountID, p.ProjectID, p.AgentIdentityID, person, p.Kind, p.Resource, p.Scope, authRequest,
		p.Justification, codeHash, now, p.ExpiresAt).
		Scan(ctx, &id, &inserted); err != nil {
		return "", "", err
	}
	if interaction {
		code = s.interactionCode(id)
		// A repeat of a request made without interaction, or one whose code
		// an earlier release drew at random, gets this code stored now (a
		// race to this is harmless: both write the same hash).
		if !inserted {
			h := hashCode(code)
			if _, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("code_hash = ?", h).
				Where("id = ? AND status = ? AND code_hash IS DISTINCT FROM ?", id, statusPending, h).Exec(ctx); err != nil {
				return "", "", err
			}
		}
	}
	if !inserted {
		return id, code, nil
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
	return id, code, nil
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
	writePending(w, id)
}

// pollSeconds is the Retry-After of a pending request: a person answers in
// seconds or minutes, so a tighter poll only costs reads.
const pollSeconds = "5"

// writePending answers 202: still waiting, poll the pending URL.
func writePending(w http.ResponseWriter, id string) {
	h := w.Header()
	h.Set("Location", pathPending+id)
	h.Set("Retry-After", pollSeconds)
	h.Set("Cache-Control", "no-store")
	aauth.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
}

// grant is a token to issue an agent: a person token for resource, or an
// auth token for scope there, from what its request verified.
type grant struct {
	kind, resource, person, scope string
	auth                          *authGrant // kindAuth
}

// issue issues the agent the token g describes and answers with it,
// reporting whether it did. The token is an issued_credentials row: a
// local agent's person token is the child of the agent token that asked,
// and an auth token the child of the token the agent presented, so
// revoking either (or the agent token above it) revokes it.
func (s *Server) issue(w http.ResponseWriter, r *http.Request, a *agent, g grant) bool {
	ctx, cancel := aauth.Detached(r.Context(), 10*time.Second)
	defer cancel()
	// One policy read for this resolve and the issuance's enforcement.
	ctx = service.WithPolicyMemo(ctx)
	policy, err := s.identities.ResolveCredentialPolicy(ctx, a.identity)
	if err != nil {
		serverError(w, r, "resolving the agent's credential policy", err)
		return false
	}
	now := s.now()
	notAfter := a.claims.ExpiresAt
	if g.kind == kindAuth && g.auth.PresentedExp.Before(notAfter) {
		notAfter = g.auth.PresentedExp
	}
	ttl := min(maxPersonTokenTTL, int(notAfter.Sub(now)/time.Second))
	if policy != nil && policy.MaxTTLSeconds > 0 {
		ttl = min(ttl, policy.MaxTTLSeconds)
	}
	switch {
	case ttl > 0:
	case notAfter.Equal(a.claims.ExpiresAt):
		aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the agent token has expired"))
		return false
	default:
		aauth.WriteError(w, r, http.StatusBadRequest, "expired_presented_token", "the presented token has expired")
		return false
	}
	jkt, err := a.claims.Cnf.Thumbprint()
	if err != nil {
		serverError(w, r, "thumbprinting the agent key", err)
		return false
	}
	claims := map[string]any{"iss": s.cfg.Issuer, "dwk": aauth.PersonMetadataDWK, "aud": g.resource,
		"cnf": map[string]any{"jwk": a.claims.Cnf.PublicJWK()}}
	typ, grantType, field := PersonTokenType, domain.GrantTypeAAuthPerson, "person_token"
	// A local agent's person token hangs from its agent token; a remote
	// agent's token has no row here.
	var parentJTI, missionID string
	if a.row != nil {
		parentJTI, missionID = a.claims.JTI, a.row.MissionID
	}
	if g.kind == kindAuth {
		typ, grantType, field = AuthTokenType, domain.GrantTypeAAuthAuth, "auth_token"
		parentJTI = g.auth.PresentedJTI
		claims["sub"], claims["ps"] = g.auth.Subject, s.cfg.Issuer
		if g.scope != "" {
			claims["scope"] = g.scope
		}
		if g.auth.Account != "" {
			claims["account"] = g.auth.Account
		}
	} else {
		claims["sub"] = directedSubject([]byte(s.cfg.SubjectSecret), a.identity.AccountID+":"+g.person, g.resource)
	}
	issued, cred, err := s.creds.IssueCredential(ctx, service.IssueRequest{
		Identity:            a.identity,
		IdentityPolicyID:    policy.GetID(),
		TTL:                 ttl,
		GrantType:           grantType,
		Audience:            []string{g.resource},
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
	case errors.Is(err, domain.ErrParentRevoked) && g.kind == kindAuth:
		aauth.WriteError(w, r, http.StatusBadRequest, "revoked_presented_token", "the presented token was revoked")
		return false
	case errors.Is(err, domain.ErrParentRevoked):
		aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked"))
		return false
	case service.IsIssuanceRefusal(err):
		aauth.WriteError(w, r, http.StatusForbidden, "denied", err.Error())
		return false
	case err != nil:
		serverError(w, r, "issuing a "+typ, err)
		return false
	}
	if a.remote {
		// Linked to the remote agent token, so its revocation reaches it.
		stands, err := s.linkRemoteIssued(ctx, a.provider, a.claims.JTI, cred.JTI, cred.ExpiresAt)
		if err != nil || !stands {
			if rErr := s.creds.RevokeCredential(ctx, cred.ID, cred.AccountID, cred.ProjectID, "aauth: agent token revoked during issuance"); rErr != nil {
				log.Error().Err(rErr).Str("jti", cred.JTI).Msg("aauth: person server: could not revoke a token never handed out")
			}
			if err != nil {
				serverError(w, r, "linking a token to its agent token", err)
			} else {
				aauth.WriteSigError(w, r, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked by its Agent Provider"))
			}
			return false
		}
	}
	aauth.WriteJSON(w, http.StatusOK, map[string]any{field: issued.AccessToken, "expires_in": issued.ExpiresIn})
	return true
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
