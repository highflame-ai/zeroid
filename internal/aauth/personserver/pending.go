package personserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// Pending is a request waiting on a person, as stored. Kind is person (a
// person token for Resource) or auth (an auth token for Scope there, both
// from the resource's signed resource token). Justification is the agent's
// own words, unverified: a consent page shows it apart from the rest.
type Pending struct {
	ID            string     `bun:"id" json:"id"`
	AccountID     string     `bun:"account_id" json:"-"`
	ProjectID     string     `bun:"project_id" json:"-"`
	IdentityID    string     `bun:"identity_id" json:"agent_identity_id"`
	PersonUserID  string     `bun:"person_user_id" json:"person_user_id"`
	Kind          string     `bun:"kind" json:"kind"`
	Resource      string     `bun:"resource" json:"resource"`
	Scope         string     `bun:"scope" json:"scope,omitempty"`
	Account       string     `bun:"account" json:"account,omitempty"`
	AuthRequest   *authGrant `bun:"auth_request,type:jsonb" json:"-"`
	Justification string     `bun:"justification" json:"justification"`
	Status        string     `bun:"status" json:"status"`
	// InteractingAt is when the person arrived with the interaction code.
	InteractingAt *time.Time `bun:"interacting_at" json:"interacting_at,omitempty"`
	CreatedAt     time.Time  `bun:"created_at" json:"created_at"`
	ExpiresAt     time.Time  `bun:"expires_at" json:"expires_at"`
}

// pendingColumns are Pending's columns, named rather than SELECT *: a column
// added to the table later is never scanned by accident.
var pendingColumns = []string{"id", "account_id", "project_id", "identity_id", "person_user_id",
	"kind", "resource", "scope", "account", "auth_request", "justification", "status", "interacting_at", "created_at", "expires_at"}

// pendingReturning is pendingColumns as a RETURNING list.
var pendingReturning = strings.Join(pendingColumns, ", ")

// selectPending starts a query for pending requests, reading Pending's columns.
func (s *Server) selectPending() *bun.SelectQuery {
	return s.db.NewSelect().Table("aauth_ps_pending").Column(pendingColumns...)
}

// Pending request statuses. A request moves from pending to approved or
// denied (by its person) or cancelled (by its agent), then to delivered once
// its agent has the answer.
const (
	statusPending   = "pending"
	statusApproved  = "approved"
	statusDenied    = "denied"
	statusCancelled = "cancelled"
	statusDelivered = "delivered"
	statusExpired   = "expired" // closed when a new request found it past its expiry
)

// ownPending loads pending request id, only for the agent that made it:
// ownership is the agent, not its token, so a refreshed token still polls.
// Polls and cancels count against one limit per pending URL, counted only
// once the request is found, so invented ids create no counters.
func (s *Server) ownPending(ctx context.Context, w http.ResponseWriter, r *http.Request, a *agent) (*Pending, bool) {
	var p Pending
	err := s.selectPending().
		Where("id = ? AND identity_id = ?", chi.URLParam(r, "id"), a.identity.ID).Scan(ctx, &p)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		aauth.WriteError(w, r, http.StatusNotFound, "invalid_request", "no such pending request")
		return nil, false
	case err != nil:
		serverError(w, r, "reading a pending request", err)
		return nil, false
	}
	if ok, wait := s.polls.Allow(ctx, "poll:"+p.ID); !ok {
		aauth.WriteRateLimited(w, r, "slow_down", wait)
		return nil, false
	}
	return &p, true
}

// handlePoll is GET /ps/pending/{id} (protocol draft, "Deferred
// Responses"): still waiting (202), the token once approved, denied or
// abandoned (403) or expired (408), and 410 Gone once the answer was delivered or the
// agent cancelled.
func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	// One policy read for the whole request: the resource check and issuance.
	r = r.WithContext(service.WithPolicyMemo(r.Context()))
	a, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p, ok := s.ownPending(ctx, w, r, a)
	if !ok {
		return
	}
	if wait := preferWait(r); wait > 0 && p.Status == statusPending {
		w.Header().Set("Preference-Applied", fmt.Sprintf("wait=%d", int(wait/time.Second)))
		p = s.awaitDecision(ctx, p, wait)
	}
	switch p.Status {
	case statusPending, statusExpired:
		if p.Status == statusExpired || !s.now().Before(p.ExpiresAt) {
			// Answered once, then 410 (AAuth 1.0 "Pending URL Security").
			s.claim(ctx, w, r, p.ID, p.Status, statusDelivered, func() {
				if p.InteractingAt != nil {
					aauth.WriteError(w, r, http.StatusForbidden, "abandoned", "the person opened the request but did not answer")
					return
				}
				aauth.WriteError(w, r, http.StatusRequestTimeout, "expired", "the person did not answer in time")
			})
			return
		}
		// The requirement and its code were given once, in the first 202.
		writePending(w, p.ID, p.InteractingAt != nil)
	case statusApproved:
		// Checked before the claim: replicas of one workload share an agent
		// identity, and a poll by one must not use up another's approval.
		if p.AuthRequest != nil {
			if jkt, err := a.claims.Cnf.Thumbprint(); err != nil || jkt != p.AuthRequest.AgentJKT {
				aauth.WriteError(w, r, http.StatusForbidden, "denied", "the agent signs with another key than the resource token names")
				return
			}
		}
		s.claim(ctx, w, r, p.ID, statusApproved, statusDelivered, func() {
			// The binding is checked again, read fresh since the poll may
			// have waited: an agent whose owner changed since the request
			// is no longer that person's to act for.
			current, err := s.identities.GetIdentity(ctx, a.identity.ID, a.identity.AccountID, a.identity.ProjectID)
			if err != nil {
				serverError(w, r, "reading the agent's identity", err)
				s.reopen(ctx, p.ID)
				return
			}
			a.identity = current
			if a.identity.OwnerUserID != p.PersonUserID {
				aauth.WriteError(w, r, http.StatusForbidden, "revoked", "the agent's binding to the person was revoked: its person changed since the approval")
				return
			}
			// And the policy: one narrowed since no longer lets it ask.
			if ok, err := s.checkResource(w, r, a, p.Resource); !ok {
				if err != nil {
					s.reopen(ctx, p.ID)
				}
				return
			}
			req, ok, final := s.approvedRequest(ctx, w, r, p)
			if ok {
				// A denial recorded since the approval wins, as it would for
				// a new request: the person's at the resource or, for an
				// auth token, an overlapping scope's.
				var d decision
				var err error
				if req.auth != nil {
					d, err = s.authDecision(ctx, a, p.PersonUserID, req)
				} else {
					d, err = s.consent(ctx, a.identity.ID, p.PersonUserID, p.Resource)
				}
				switch {
				case err != nil:
					serverError(w, r, "reading the person's decisions", err)
					ok = false
				case d == decisionDeny:
					aauth.WriteError(w, r, http.StatusForbidden, "denied", "the person has since denied this request")
					ok, final = false, true
				}
			}
			if ok {
				ok = s.issue(w, r, a, p.PersonUserID, req)
			}
			// Unless it can never succeed, the agent may poll again.
			if !ok && !final {
				s.reopen(ctx, p.ID)
			}
		})
	case statusDenied:
		s.claim(ctx, w, r, p.ID, statusDenied, statusDelivered, func() {
			aauth.WriteError(w, r, http.StatusForbidden, "denied", "the person denied the request")
		})
	default:
		writeGone(w, r)
	}
}

// approvedRequest is the token approved pending request p issues, or why
// not, written with the polling error codes, and whether that is final. An
// auth token is issued from the tokens its request verified, so the token
// the agent presented must still stand: otherwise it never can be. The
// caller has checked that the agent signs with the key the resource named.
func (s *Server) approvedRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, p *Pending) (req tokenRequest, ok, final bool) {
	req = tokenRequest{resource: p.Resource, scope: p.Scope, auth: p.AuthRequest, polled: true}
	if req.auth == nil {
		return req, true, false
	}
	if !s.now().Before(req.auth.PresentedExp) {
		presentedExpired(w, r, true)
		return req, false, true
	}
	row, err := s.creds.CredentialByJTI(ctx, req.auth.PresentedJTI)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		serverError(w, r, "reading the presented token", err)
		return req, false, false
	case err != nil || row.IsRevoked:
		presentedRevoked(w, r, true)
		return req, false, true
	}
	return req, true, false
}

// maxWait bounds a poll's Prefer: wait, inside the server's write timeout
// (15 s by default).
const maxWait = 10 * time.Second

// preferWait is the wait a poll asks for (RFC 7240 Prefer: wait=N, protocol
// draft "Deferred Responses"), at most maxWait; 0 for none.
func preferWait(r *http.Request) time.Duration {
	for _, v := range r.Header.Values("Prefer") {
		for _, part := range strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ';' }) {
			k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "wait") {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
				return min(time.Duration(n)*time.Second, maxWait)
			}
		}
	}
	return 0
}

// awaitDecision holds a poll on a pending request for up to wait (and no
// later than its expiry), reading it again every half second, and returns
// it as soon as it is no longer pending or its person has arrived, or as
// it was last read at the end.
//
// ponytail: polls the row; a LISTEN/NOTIFY wake-up if many agents wait.
func (s *Server) awaitDecision(ctx context.Context, p *Pending, wait time.Duration) *Pending {
	deadline := s.now().Add(wait)
	if p.ExpiresAt.Before(deadline) {
		deadline = p.ExpiresAt
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for s.now().Before(deadline) {
		select {
		case <-ctx.Done():
			return p
		case <-tick.C:
		}
		var again Pending
		err := s.selectPending().Where("id = ?", p.ID).Scan(ctx, &again)
		if err != nil {
			return p
		}
		// Answered as soon as it is decided, or the person arrives with
		// the code (the agent then stops prompting them); the latest row
		// is kept either way.
		arrived := p.InteractingAt == nil && again.InteractingAt != nil
		p = &again
		if again.Status != statusPending || arrived {
			return p
		}
	}
	return p
}

// claim moves pending request id from status from to status to, then
// answers with respond. Of two concurrent calls one wins; the other is told
// 410.
func (s *Server) claim(ctx context.Context, w http.ResponseWriter, r *http.Request, id, from, to string, respond func()) {
	res, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", to).
		Where("id = ? AND status = ?", id, from).Exec(ctx)
	var n int64
	if err == nil {
		n, err = res.RowsAffected()
	}
	switch {
	case err != nil:
		serverError(w, r, "updating a pending request", err)
	case n != 1:
		writeGone(w, r)
	default:
		respond()
	}
}

// handleCancel is DELETE /ps/pending/{id}: the agent withdraws a request
// still waiting on its person.
func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	a, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p, ok := s.ownPending(ctx, w, r, a)
	if !ok {
		return
	}
	s.claim(ctx, w, r, p.ID, statusPending, statusCancelled, func() { w.WriteHeader(http.StatusNoContent) })
}

// reopen hands approved request id back to its agent's next poll, when its
// answer was not handed over.
func (s *Server) reopen(ctx context.Context, id string) {
	if _, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", statusApproved).
		Where("id = ? AND status = ?", id, statusDelivered).Exec(context.WithoutCancel(ctx)); err != nil {
		log.Warn().Err(err).Str("pending_id", id).Msg("aauth: person server: could not reopen an approved request")
	}
}

func writeGone(w http.ResponseWriter, r *http.Request) {
	aauth.WriteError(w, r, http.StatusGone, "invalid_request", "the request is no longer pending, or its answer was already delivered")
}
