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
	"encoding/json"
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

// maxJustification bounds the agent's justification, shown to the person.
const maxJustification = 2048

// personRequest is the body of POST /ps/person (protocol draft, "Person
// Token Request").
type personRequest struct {
	Resource      string   `json:"resource"`
	MissionS256   string   `json:"mission_s256"`
	SubagentToken string   `json:"subagent_token"`
	UpstreamToken string   `json:"upstream_token"`
	Justification string   `json:"justification"`
	Capabilities  []string `json:"capabilities"`
}

// handlePersonToken is POST /ps/person. A person token is issued at once
// when the agent's person has approved it for the resource and the approval
// is remembered; otherwise the request waits on the person (202) and the
// agent polls its pending URL.
func (s *Server) handlePersonToken(w http.ResponseWriter, r *http.Request) {
	a, body, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if ok, wait := s.limits.Allow("person:" + a.identity.ID); !ok {
		rateLimited(w, "rate_limited", wait)
		return
	}
	var req personRequest
	if err := json.Unmarshal(body, &req); err != nil {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "the body is not a JSON object")
		return
	}
	switch _, err := domain.ValidateServerIdentifier(req.Resource); {
	case err != nil:
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "resource must be an AAuth server identifier")
		return
	case req.MissionS256 != "" || req.SubagentToken != "" || req.UpstreamToken != "":
		// ponytail: missions, sub-agent and upstream tokens come later.
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "mission_s256, subagent_token and upstream_token are not supported yet")
		return
	case len(req.Justification) > maxJustification:
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("justification is over %d bytes", maxJustification))
		return
	}
	// Each agent is bound to one person: its identity's owner.
	person := a.identity.OwnerUserID
	if person == "" {
		aauth.WriteError(w, http.StatusForbidden, "user_unreachable", "the agent has no person to ask")
		return
	}
	ctx := r.Context()
	approved, decided, err := s.consent(ctx, a.identity.ID, person, req.Resource)
	switch {
	case err != nil:
		serverError(w, "reading consent", err)
		return
	case decided && approved:
		s.issue(w, r, a, req.Resource, person)
		return
	case decided:
		aauth.WriteError(w, http.StatusForbidden, "denied", "the person denied this agent access to the resource")
		return
	}
	interaction := s.cfg.InteractionURL != "" && slices.Contains(req.Capabilities, "interaction")
	notify := s.notifier()
	if !interaction && notify == nil {
		aauth.WriteError(w, http.StatusForbidden, "user_unreachable", "this Person Server has no way to reach the agent's person")
		return
	}
	id, code, err := s.openPending(ctx, a, person, req, interaction, notify)
	if err != nil {
		serverError(w, "opening a pending request", err)
		return
	}
	writeAccepted(w, id, s.cfg.InteractionURL, code)
}

// consent reports the person's remembered decision about the agent at
// resource: decided is false when there is none in force.
func (s *Server) consent(ctx context.Context, identityID, person, resource string) (approved, decided bool, err error) {
	err = s.db.NewSelect().Table("aauth_ps_consents").Column("approved").
		Where("identity_id = ? AND person_user_id = ? AND resource = ? AND expires_at > ?", identityID, person, resource, s.now()).
		Scan(ctx, &approved)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return approved, err == nil, err
}

// openPending returns the agent's open request for the resource, or opens
// one and prompts the person. A repeat request reuses the open one and
// prompts no one again; with interaction it gets a fresh code, since only
// the code's hash is kept.
//
// ponytail: two concurrent first requests can open two; the person then
// sees two prompts. A unique open-request index if that matters.
func (s *Server) openPending(ctx context.Context, a *agent, person string, req personRequest, interaction bool, notify Notifier) (id, code string, err error) {
	var codeHash any // NULL without interaction
	if interaction {
		if code, err = newCode(); err != nil {
			return "", "", err
		}
		codeHash = hashCode(code)
	}
	now := s.now()
	err = s.db.NewSelect().Table("aauth_ps_pending").Column("id").
		Where("identity_id = ? AND resource = ? AND status = 'pending' AND expires_at > ?", a.identity.ID, req.Resource, now).
		Limit(1).Scan(ctx, &id)
	if err == nil {
		if interaction {
			_, err = s.db.NewUpdate().Table("aauth_ps_pending").Set("code_hash = ?", codeHash).Where("id = ?", id).Exec(ctx)
		}
		return id, code, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	id = base64.RawURLEncoding.EncodeToString(b)
	p := Prompt{
		PendingID: id, AccountID: a.identity.AccountID, ProjectID: a.identity.ProjectID, PersonUserID: person,
		Agent: a.claims.Subject, AgentIdentityID: a.identity.ID, Resource: req.Resource,
		Justification: req.Justification, ExpiresAt: now.Add(pendingTTL),
	}
	if _, err := s.db.NewRaw(`INSERT INTO aauth_ps_pending
		(id, account_id, project_id, identity_id, person_user_id, resource, justification, code_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, p.AccountID, p.ProjectID, p.AgentIdentityID, person, p.Resource, p.Justification, codeHash, now, p.ExpiresAt).Exec(ctx); err != nil {
		return "", "", err
	}
	if notify != nil {
		// Off the request: a slow notifier must not hold the agent's answer.
		go func() {
			nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := notify(nctx, p); err != nil {
				log.Warn().Err(err).Str("pending_id", id).Msg("aauth: person server: the consent notifier failed")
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
	h.Set("Location", PathPending+id)
	h.Set("Retry-After", pollSeconds)
	h.Set("Cache-Control", "no-store")
	aauth.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
}

// issue issues the agent a person token for resource and answers with it.
// The token is an issued_credentials row, the child of the agent token that
// asked, so revoking that agent token revokes it.
func (s *Server) issue(w http.ResponseWriter, r *http.Request, a *agent, resource, person string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	// One policy read for this resolve and the issuance's enforcement.
	ctx = service.WithPolicyMemo(ctx)
	policy, err := s.ids.ResolveCredentialPolicy(ctx, a.identity)
	if err != nil {
		serverError(w, "resolving the agent's credential policy", err)
		return
	}
	now := s.now()
	ttl := min(maxPersonTokenTTL, int(a.claims.ExpiresAt.Sub(now)/time.Second))
	if policy != nil && policy.MaxTTLSeconds > 0 {
		ttl = min(ttl, policy.MaxTTLSeconds)
	}
	if ttl <= 0 {
		aauth.WriteSigError(w, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the agent token has expired"))
		return
	}
	jkt, err := a.claims.Cnf.Thumbprint()
	if err != nil {
		serverError(w, "thumbprinting the agent key", err)
		return
	}
	sub := directedSubject([]byte(s.cfg.SubjectSecret), a.identity.AccountID+":"+person, resource)
	agentExp := a.claims.ExpiresAt
	issued, row, err := s.creds.IssueCredential(ctx, service.IssueRequest{
		Identity:            a.identity,
		IdentityPolicyID:    policyID(policy),
		TTL:                 ttl,
		GrantType:           domain.GrantTypeAAuthPerson,
		Audience:            []string{resource},
		ParentJTI:           a.claims.JTI, // revoking the agent token revokes this one
		MissionID:           a.row.MissionID,
		CredentialExpiresAt: &agentExp,
		DPoPKeyThumbprint:   jkt, // recorded as the key the token is bound to
		AAuthTokenSigner: func(jti string, iat, exp time.Time) (string, error) {
			return s.key.SignJWT(PersonTokenType, map[string]any{
				"iss": s.cfg.Issuer, "dwk": MetadataDWK, "aud": resource, "sub": sub,
				"jti": jti, "iat": iat, "exp": exp, "cnf": map[string]any{"jwk": a.claims.Cnf.PublicJWK()},
			})
		},
	})
	if err != nil {
		if service.IsIssuanceRefusal(err) {
			aauth.WriteError(w, http.StatusForbidden, "denied", err.Error())
			return
		}
		serverError(w, "issuing a person token", err)
		return
	}
	// The agent token may have been revoked while this one was issued; a
	// child inserted after the cascade ran would outlive it.
	if again, err := s.creds.CredentialByJTI(ctx, a.claims.JTI); err != nil || again.IsRevoked {
		if rErr := s.creds.RevokeCredential(ctx, row.ID, row.AccountID, row.ProjectID, "aauth: agent token revoked during issuance"); rErr != nil {
			log.Error().Err(rErr).Str("jti", row.JTI).Msg("aauth: person server: could not revoke a person token never handed out")
		}
		if err != nil {
			serverError(w, "re-reading the agent token", err)
		} else {
			aauth.WriteSigError(w, aauth.SigErr(aauth.ErrCodeRevokedJWT, "the agent token was revoked"))
		}
		return
	}
	aauth.WriteJSON(w, http.StatusOK, map[string]any{"person_token": issued.AccessToken, "expires_in": issued.ExpiresIn})
}

func policyID(p *domain.CredentialPolicy) string {
	if p == nil {
		return ""
	}
	return p.ID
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

// newCode is an interaction code, XXXX-XXXX (40 bits), the form aauth-go
// uses.
func newCode() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, 0, 9)
	for i, v := range b {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, codeAlphabet[int(v)%len(codeAlphabet)])
	}
	return string(out), nil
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
