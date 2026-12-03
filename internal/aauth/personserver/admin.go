package personserver

import (
	"context"
	"database/sql"
	"errors"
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
)

// Pending looks up pending request id in a tenant.
func (s *Server) Pending(ctx context.Context, accountID, projectID, id string) (*Pending, error) {
	return s.tenantPending(ctx, accountID, projectID, "id = ?", id)
}

// PendingByCode looks up the pending request an interaction code names, in
// a tenant. A code works until its request is decided.
func (s *Server) PendingByCode(ctx context.Context, accountID, projectID, code string) (*Pending, error) {
	return s.tenantPending(ctx, accountID, projectID, "code_hash = ? AND status = 'pending'", hashCode(code))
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
//
// A request from a remote agent that has no person yet (adopted ownerless
// under its Agent Provider's row) is decided by whoever the product
// authenticated: an approval binds the agent to them, once and atomically,
// and a later approver is refused. A denial binds no one; once bound, only
// the bound person may deny as well as approve.
func (s *Server) Decide(ctx context.Context, accountID, projectID, id, userID string, approve bool) (*Pending, error) {
	p, err := s.Pending(ctx, accountID, projectID, id)
	if err != nil {
		return nil, err
	}
	bind := p.PersonUserID == ""
	if !bind && userID != p.PersonUserID {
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
		if bind {
			// The agent may have been bound meanwhile, by this request's
			// sibling (a second request opened before the first approval):
			// then only its person decides, a denial as well as an approval.
			// Locked against a concurrent decision, so two first approvals
			// bind one person; NO KEY UPDATE lets credential inserts for the
			// agent (their foreign-key check) go on meanwhile.
			var owner string
			if err := tx.NewSelect().Table("identities").Column("owner_user_id").
				Where("id = ? AND account_id = ?", p.IdentityID, p.AccountID).For("NO KEY UPDATE").Scan(ctx, &owner); err != nil {
				return err
			}
			switch {
			case owner != "" && owner != userID:
				return ErrNotThePerson
			case owner == "" && !approve:
				return nil // no person to remember a denial for
			case owner == "":
				if _, err := tx.NewUpdate().Table("identities").Set("owner_user_id = ?", userID).
					Where("id = ? AND account_id = ?", p.IdentityID, p.AccountID).Exec(ctx); err != nil {
					return err
				}
			}
			if _, err := tx.NewUpdate().Table("aauth_ps_pending").Set("person_user_id = ?", userID).
				Where("id = ?", p.ID).Exec(ctx); err != nil {
				return err
			}
			p.PersonUserID = userID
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
			(identity_id, person_user_id, resource, kind, scope, account_id, project_id, approved, decided_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (identity_id, person_user_id, resource, kind, scope)
			DO UPDATE SET approved = EXCLUDED.approved, decided_at = EXCLUDED.decided_at, expires_at = EXCLUDED.expires_at`,
			p.IdentityID, p.PersonUserID, p.Resource, p.Kind, p.Scope, p.AccountID, p.ProjectID, approve, now, until).Exec(ctx)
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
