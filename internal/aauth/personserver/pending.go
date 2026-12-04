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
	AuthRequest   *authGrant `bun:"auth_request,type:jsonb" json:"-"`
	Justification string     `bun:"justification" json:"justification"`
	Status        string     `bun:"status" json:"status"`
	CreatedAt     time.Time  `bun:"created_at" json:"created_at"`
	ExpiresAt     time.Time  `bun:"expires_at" json:"expires_at"`
}

// pendingColumns are Pending's columns, named rather than SELECT *: a column
// added to the table later is never scanned by accident.
var pendingColumns = []string{"id", "account_id", "project_id", "identity_id", "person_user_id",
	"kind", "resource", "scope", "auth_request", "justification", "status", "created_at", "expires_at"}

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
func (s *Server) ownPending(ctx context.Context, w http.ResponseWriter, r *http.Request, a *agent) (*Pending, bool) {
	var p Pending
	err := s.selectPending().
		Where("id = ? AND identity_id = ?", chi.URLParam(r, "id"), a.identity.ID).Scan(ctx, &p)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		aauth.WriteError(w, http.StatusNotFound, "invalid_request", "no such pending request")
		return nil, false
	case err != nil:
		serverError(w, "reading a pending request", err)
		return nil, false
	}
	return &p, true
}

// handlePoll is GET /ps/pending/{id} (protocol draft, "Deferred
// Responses"): still waiting (202), the person token once approved, denied
// (403) or expired (408), and 410 Gone once the answer was delivered or the
// agent cancelled.
func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	a, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if ok, wait := s.polls.Allow(r.Context(), "poll:"+chi.URLParam(r, "id")); !ok {
		aauth.WriteRateLimited(w, "slow_down", wait)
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
			aauth.WriteError(w, http.StatusRequestTimeout, "expired", "the person did not answer in time")
			return
		}
		// The requirement and its code were given once, in the first 202.
		writePending(w, p.ID)
	case statusApproved:
		s.claim(ctx, w, p.ID, statusApproved, statusDelivered, func() {
			// The binding is checked again: an agent whose owner changed
			// since the approval is no longer that person's to act for.
			if a.identity.OwnerUserID != p.PersonUserID {
				aauth.WriteError(w, http.StatusForbidden, "denied", "the agent's person changed since the approval")
				return
			}
			req, ok, final := s.approvedRequest(ctx, w, a, p)
			if ok {
				ok = s.issue(w, r, a, p.PersonUserID, req)
			}
			// Unless it can never succeed, the agent may poll again.
			if !ok && !final {
				if _, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", statusApproved).
					Where("id = ? AND status = ?", p.ID, statusDelivered).Exec(context.WithoutCancel(ctx)); err != nil {
					log.Warn().Err(err).Str("pending_id", p.ID).Msg("aauth: person server: could not reopen an approved request")
				}
			}
		})
	case statusDenied:
		s.claim(ctx, w, p.ID, statusDenied, statusDelivered, func() {
			aauth.WriteError(w, http.StatusForbidden, "denied", "the person denied the request")
		})
	default:
		writeGone(w)
	}
}

// approvedRequest is the token approved pending request p issues, or why
// not, written, and whether that is final. An auth token is issued from
// the tokens its request verified, so the agent must still sign with the
// key the resource named (it may poll again with it), and the token it
// presented must still stand: one since expired or revoked, an auth token
// as well as a person token, means it never can be.
func (s *Server) approvedRequest(ctx context.Context, w http.ResponseWriter, a *agent, p *Pending) (req tokenRequest, ok, final bool) {
	req = tokenRequest{resource: p.Resource, scope: p.Scope, auth: p.AuthRequest}
	if req.auth == nil {
		return req, true, false
	}
	if jkt, err := a.claims.Cnf.Thumbprint(); err != nil || jkt != req.auth.AgentJKT {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_resource_token", "the agent signs with another key than the resource token names")
		return req, false, false
	}
	if !s.now().Before(req.auth.PresentedExp) {
		aauth.WriteError(w, http.StatusBadRequest, "expired_presented_token", "the presented token has expired")
		return req, false, true
	}
	row, err := s.creds.CredentialByJTI(ctx, req.auth.PresentedJTI)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		serverError(w, "reading the presented token", err)
		return req, false, false
	case err != nil || row.IsRevoked:
		aauth.WriteError(w, http.StatusBadRequest, "revoked_presented_token", "the presented token was revoked")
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
// it as soon as it is no longer pending, or as it is at the end.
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
		if again.Status != statusPending {
			return &again
		}
	}
	return p
}

// claim moves pending request id from status from to status to, then
// answers with respond. Of two concurrent calls one wins; the other is told
// 410.
func (s *Server) claim(ctx context.Context, w http.ResponseWriter, id, from, to string, respond func()) {
	res, err := s.db.NewUpdate().Table("aauth_ps_pending").Set("status = ?", to).
		Where("id = ? AND status = ?", id, from).Exec(ctx)
	var n int64
	if err == nil {
		n, err = res.RowsAffected()
	}
	switch {
	case err != nil:
		serverError(w, "updating a pending request", err)
	case n != 1:
		writeGone(w)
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
	s.claim(ctx, w, p.ID, statusPending, statusCancelled, func() { w.WriteHeader(http.StatusNoContent) })
}

func writeGone(w http.ResponseWriter) {
	aauth.WriteError(w, http.StatusGone, "invalid_request", "the request is no longer pending, or its answer was already delivered")
}
