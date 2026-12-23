package personserver

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"
)

// The decisions the product makes for a person: it shows a pending request
// to the agent's person, whom it has authenticated, and records their
// decision. ZeroID never shows a consent page itself and accepts a decision
// only for the agent's bound person. The admin API (internal/handler)
// serves these to the deployer alone.

// Errors of the decision methods.
var (
	ErrPendingNotFound = errors.New("no such pending request")
	ErrNotThePerson    = errors.New("only the agent's person may decide this request")
	ErrNotPending      = errors.New("the request is no longer pending")
	// Interaction code lookups (AAuth 1.0 "Interaction Code Format"); each
	// message starts with the spec's code for the product to relay.
	ErrInvalidCode  = errors.New("invalid_code: the interaction code is not recognized or was already used")
	ErrCodeExpired  = errors.New("expired: the request this interaction code was for has expired")
	ErrCodeAttempts = errors.New("invalid_code: too many unrecognized interaction codes; try again in a minute")
)

// Pending looks up pending request id in a tenant.
func (s *Server) Pending(ctx context.Context, accountID, projectID, id string) (*Pending, error) {
	return s.tenantPending(ctx, accountID, projectID, "id = ?", id)
}

// maxCodeFailures is how many unrecognized interaction codes a tenant may
// present in a minute before every lookup is refused for the rest of it.
// An unrecognized code names no request, so attempts are counted per
// tenant: with 40-bit codes this leaves guessing hopeless.
const maxCodeFailures = 10

// PendingByCode finds the pending request an interaction code names, in a
// tenant, and consumes the code: it works once (AAuth 1.0 "Interaction
// Code Format"). The product keeps the request's id from then on. A code
// whose request has expired is ErrCodeExpired; one not recognized, already
// used or for a decided request is ErrInvalidCode, and counts against the
// tenant's attempts.
//
// A tenant's lookups are serialized (an advisory lock, held for the
// lookup's transaction), so the failure count is read, the code checked and
// a failure counted as one step: concurrent guesses cannot outrun the
// budget, and recognized codes never touch it.
// ponytail: one lock per tenant; per-tenant lookups are a person's page
// loads, a handful a minute.
func (s *Server) PendingByCode(ctx context.Context, accountID, projectID, code string) (*Pending, error) {
	key := "code:" + accountID + "/" + projectID
	now, h := s.now(), hashCode(code)
	var found *Pending
	var outcome error
	err := s.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewRaw("SELECT pg_advisory_xact_lock(hashtext(?))", key).Exec(ctx); err != nil {
			return err
		}
		var fails int
		err := tx.NewRaw(`SELECT count FROM aauth_ps_rate_limits
			WHERE key = ? AND window_start = date_trunc('minute', now())`, key).Scan(ctx, &fails)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if fails >= maxCodeFailures {
			outcome = ErrCodeAttempts
			return nil
		}
		var p Pending
		err = tx.NewUpdate().Table("aauth_ps_pending").Set("code_hash = NULL").Set("interacting_at = ?", now).
			Where("code_hash = ? AND account_id = ? AND project_id = ? AND status = ? AND expires_at > ?",
				h, accountID, projectID, statusPending, now).
			Returning(strings.Join(pendingColumns, ", ")).Scan(ctx, &p)
		switch {
		case err == nil:
			found = &p
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		// Still stored only on a request that expired before anyone arrived.
		n, err := tx.NewSelect().Table("aauth_ps_pending").
			Where("code_hash = ? AND account_id = ? AND project_id = ?", h, accountID, projectID).Count(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			outcome = ErrCodeExpired
			return nil
		}
		outcome = ErrInvalidCode
		_, err = tx.NewRaw(`INSERT INTO aauth_ps_rate_limits (key, window_start, count)
			VALUES (?, date_trunc('minute', now()), 1)
			ON CONFLICT (key, window_start) DO UPDATE SET count = aauth_ps_rate_limits.count + 1`, key).Exec(ctx)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case outcome != nil:
		return nil, outcome
	}
	return found, nil
}

func (s *Server) tenantPending(ctx context.Context, accountID, projectID, where string, arg any) (*Pending, error) {
	var p Pending
	err := s.selectPending().Where(where, arg).
		Where("account_id = ? AND project_id = ?", accountID, projectID).Scan(ctx, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPendingNotFound
	}
	return &p, err
}

// Decide records userID's decision on pending request id: only the agent's
// person may decide, and only while it is pending. An approval is
// remembered for the agent at that resource, for that kind of token and
// scope (consentTTL); a denial refuses its repeat requests for
// denialCooldown.
func (s *Server) Decide(ctx context.Context, accountID, projectID, id, userID string, approve bool) (*Pending, error) {
	p, err := s.Pending(ctx, accountID, projectID, id)
	if err != nil {
		return nil, err
	}
	if userID != p.PersonUserID {
		return nil, ErrNotThePerson
	}
	now := s.now()
	status := statusDenied
	if approve {
		status = statusApproved
	}
	err = s.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		res, err := tx.NewUpdate().Table("aauth_ps_pending").
			Set("status = ?", status).Set("decided_by = ?", userID).Set("decided_at = ?", now).Set("code_hash = NULL").
			Where("id = ? AND status = ? AND expires_at > ?", p.ID, statusPending, now).Exec(ctx)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotPending
		}
		until := now.Add(denialCooldown)
		if approve {
			ttl, err := s.consentTTL(ctx, p)
			if err != nil {
				return err
			}
			until = now.Add(ttl)
		}
		_, err = tx.NewRaw(`INSERT INTO aauth_ps_consents
			(identity_id, person_user_id, resource, kind, scope, account, account_id, project_id, approved, decided_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (identity_id, person_user_id, resource, kind, scope, account)
			DO UPDATE SET approved = EXCLUDED.approved, decided_at = EXCLUDED.decided_at, expires_at = EXCLUDED.expires_at`,
			p.IdentityID, p.PersonUserID, p.Resource, p.Kind, p.Scope, p.Account, p.AccountID, p.ProjectID, approve, now, until).Exec(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	log.Info().Str("pending_id", p.ID).Str("agent_identity_id", p.IdentityID).Str("resource", p.Resource).
		Str("decided_by", userID).Bool("approved", approve).Msg("aauth: person server: decision recorded")
	p.Status = status
	return p, nil
}

// consentTTL is how long an approval for p's agent is remembered: its
// credential policy's aauth_consent_ttl_seconds, else the server's.
func (s *Server) consentTTL(ctx context.Context, p *Pending) (time.Duration, error) {
	identity, err := s.identities.GetIdentity(ctx, p.IdentityID, p.AccountID, p.ProjectID)
	if err != nil {
		return 0, err
	}
	policy, err := s.identities.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return 0, err
	}
	if policy != nil && policy.AAuthConsentTTLSeconds > 0 {
		return time.Duration(policy.AAuthConsentTTLSeconds) * time.Second, nil
	}
	return s.cfg.ConsentTTL, nil
}
