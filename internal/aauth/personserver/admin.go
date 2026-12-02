package personserver

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
)

// The decision API: the product shows a pending request to the agent's
// person, whom it has authenticated, and posts their decision. ZeroID never
// shows a consent page itself and accepts a decision only for the agent's
// bound person. Every route is tenant-scoped and refused to a calling
// identity: only the deployer decides.

type pendingInput struct {
	ID string `path:"id" doc:"Pending request id: the last segment of its pending URL"`
}

type codeInput struct {
	Body struct {
		Code string `json:"code" minLength:"1" maxLength:"32" doc:"The interaction code the person brought to the consent page"`
	}
}

type decisionInput struct {
	ID   string `path:"id" doc:"Pending request id"`
	Body struct {
		UserID  string `json:"user_id" minLength:"1" doc:"The person deciding, as the product authenticated them. Must be the agent's person."`
		Approve bool   `json:"approve" doc:"true approves the request; false denies it"`
	}
}

type pendingOutput struct {
	Body *pending
}

// RegisterAdmin registers the decision API on the admin router.
func (s *Server) RegisterAdmin(api huma.API) {
	tags := []string{"AAuth Person Server"}
	huma.Register(api, huma.Operation{
		OperationID: "get-aauth-pending-request",
		Method:      http.MethodGet,
		Path:        "/aauth/person-server/pending/{id}",
		Summary:     "Get a request waiting on a person",
		Description: "The agent, the resource and the agent's justification (its own words, unverified), for the product to show the agent's person. 404 outside the caller's tenant.",
		Tags:        tags,
	}, func(ctx context.Context, in *pendingInput) (*pendingOutput, error) {
		p, err := s.tenantPending(ctx, "id = ?", in.ID)
		return &pendingOutput{Body: p}, err
	})
	huma.Register(api, huma.Operation{
		OperationID: "find-aauth-pending-request",
		Method:      http.MethodPost,
		Path:        "/aauth/person-server/pending/lookup",
		Summary:     "Find a request waiting on a person by its interaction code",
		Description: "For the consent page the agent sent its person to. A code works until the request is decided. 404 for an unknown or used code.",
		Tags:        tags,
	}, func(ctx context.Context, in *codeInput) (*pendingOutput, error) {
		p, err := s.tenantPending(ctx, "code_hash = ? AND status = 'pending'", hashCode(in.Body.Code))
		return &pendingOutput{Body: p}, err
	})
	huma.Register(api, huma.Operation{
		OperationID: "decide-aauth-pending-request",
		Method:      http.MethodPost,
		Path:        "/aauth/person-server/pending/{id}/decision",
		Summary:     "Approve or deny a request waiting on a person",
		Description: "Accepted only from the agent's person (403 otherwise; the request stays pending) and only while the request is pending (409). " +
			"An approval is remembered for the agent at that resource, so its next request needs no prompt; a denial refuses its repeat requests for a short while.",
		Tags: tags,
	}, s.decide)
}

// tenantPending loads one pending request in the caller's tenant.
func (s *Server) tenantPending(ctx context.Context, where string, arg any) (*pending, error) {
	if _, ok := service.CallerIdentityFromContext(ctx); ok {
		return nil, huma.Error403Forbidden(service.ErrParentIdentityRefused.Error() + ": this route is not open to a calling identity")
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	var p pending
	err = s.db.NewSelect().Table("aauth_ps_pending").Column("*").Where(where, arg).
		Where("account_id = ? AND project_id = ?", tenant.AccountID, tenant.ProjectID).Scan(ctx, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, huma.Error404NotFound("no such pending request")
	}
	if err != nil {
		log.Error().Err(err).Msg("aauth: person server: reading a pending request")
		return nil, huma.Error500InternalServerError("")
	}
	return &p, nil
}

func (s *Server) decide(ctx context.Context, in *decisionInput) (*pendingOutput, error) {
	p, err := s.tenantPending(ctx, "id = ?", in.ID)
	if err != nil {
		return nil, err
	}
	if in.Body.UserID != p.PersonUserID {
		return nil, huma.Error403Forbidden("only the agent's person may decide this request")
	}
	now := s.now()
	status, until := statusDenied, now.Add(denialCooldown)
	if in.Body.Approve {
		status = statusApproved
		ttl, err := s.consentTTL(ctx, p)
		if err != nil {
			log.Error().Err(err).Msg("aauth: person server: resolving the consent lifetime")
			return nil, huma.Error500InternalServerError("")
		}
		until = now.Add(ttl)
	}
	err = s.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		res, err := tx.NewUpdate().Table("aauth_ps_pending").
			Set("status = ?", status).Set("decided_by = ?", in.Body.UserID).Set("decided_at = ?", now).Set("code_hash = NULL").
			Where("id = ? AND status = ? AND expires_at > ?", p.ID, statusPending, now).Exec(ctx)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotPending
		}
		_, err = tx.NewRaw(`INSERT INTO aauth_ps_consents
			(identity_id, person_user_id, resource, account_id, project_id, approved, decided_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (identity_id, person_user_id, resource)
			DO UPDATE SET approved = EXCLUDED.approved, decided_at = EXCLUDED.decided_at, expires_at = EXCLUDED.expires_at`,
			p.IdentityID, p.PersonUserID, p.Resource, p.AccountID, p.ProjectID, in.Body.Approve, now, until).Exec(ctx)
		return err
	})
	if errors.Is(err, errNotPending) {
		return nil, huma.Error409Conflict("the request is no longer pending")
	}
	if err != nil {
		log.Error().Err(err).Msg("aauth: person server: recording a decision")
		return nil, huma.Error500InternalServerError("")
	}
	log.Info().Str("pending_id", p.ID).Str("agent_identity_id", p.IdentityID).Str("resource", p.Resource).
		Str("decided_by", in.Body.UserID).Bool("approved", in.Body.Approve).Msg("aauth: person server: decision recorded")
	p.Status = status
	return &pendingOutput{Body: p}, nil
}

var errNotPending = errors.New("not pending")

// consentTTL is how long an approval for p's agent is remembered: its
// credential policy's aauth_consent_ttl_seconds, else the server's.
func (s *Server) consentTTL(ctx context.Context, p *pending) (time.Duration, error) {
	identity, err := s.ids.GetIdentity(ctx, p.IdentityID, p.AccountID, p.ProjectID)
	if err != nil {
		return 0, err
	}
	policy, err := s.ids.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return 0, err
	}
	if policy != nil && policy.AAuthConsentTTLSeconds > 0 {
		return time.Duration(policy.AAuthConsentTTLSeconds) * time.Second, nil
	}
	return s.cfg.ConsentTTL, nil
}
