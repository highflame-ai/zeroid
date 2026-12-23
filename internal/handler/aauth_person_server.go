package handler

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/aauth/personserver"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
)

// The AAuth Person Server's decision API (docs/aauth/person-server.md): the
// product shows a request waiting on an agent's person and posts their
// decision. Tenant-scoped, and refused to a calling identity: only the
// deployer decides for a person.

// SetPersonServer enables the decision API for ps; nil leaves it off.
func (a *API) SetPersonServer(ps *personserver.Server) { a.personServer = ps }

type aauthPendingInput struct {
	ID string `path:"id" doc:"Pending request id: the last segment of its pending URL"`
}

type aauthPendingCodeInput struct {
	Body struct {
		Code string `json:"code" minLength:"1" maxLength:"32" doc:"The interaction code the person brought to the consent page"`
	}
}

type aauthDecisionInput struct {
	ID   string `path:"id" doc:"Pending request id"`
	Body struct {
		UserID  string `json:"user_id" minLength:"1" doc:"The person deciding, as the product authenticated them. Must be the agent's person."`
		Approve bool   `json:"approve" doc:"true approves the request; false denies it"`
	}
}

type aauthPendingOutput struct {
	Body *personserver.Pending
}

func (a *API) registerAAuthPersonServerRoutes(api huma.API) {
	tags := []string{"AAuth Person Server"}
	huma.Register(api, huma.Operation{
		OperationID: "get-aauth-pending-request",
		Method:      http.MethodGet,
		Path:        "/aauth/person-server/pending/{id}",
		Summary:     "Get a request waiting on a person",
		Description: "The agent, the resource and the agent's justification (its own words, unverified), for the product to show the agent's person. 404 outside the caller's tenant.",
		Tags:        tags,
	}, func(ctx context.Context, in *aauthPendingInput) (*aauthPendingOutput, error) {
		return a.pendingOp(ctx, func(acct, proj string) (*personserver.Pending, error) {
			return a.personServer.Pending(ctx, acct, proj, in.ID)
		})
	})
	huma.Register(api, huma.Operation{
		OperationID: "find-aauth-pending-request",
		Method:      http.MethodPost,
		Path:        "/aauth/person-server/pending/lookup",
		Summary:     "Find a request waiting on a person by its interaction code",
		Description: "For the consent page the agent sent its person to. The code is consumed: it works once, so keep the request's id. " +
			"410 invalid_code for a code not recognized or already used, 408 expired for one whose request expired, and 429 after too many unrecognized codes in a minute.",
		Tags: tags,
	}, func(ctx context.Context, in *aauthPendingCodeInput) (*aauthPendingOutput, error) {
		return a.pendingOp(ctx, func(acct, proj string) (*personserver.Pending, error) {
			return a.personServer.PendingByCode(ctx, acct, proj, in.Body.Code)
		})
	})
	huma.Register(api, huma.Operation{
		OperationID: "decide-aauth-pending-request",
		Method:      http.MethodPost,
		Path:        "/aauth/person-server/pending/{id}/decision",
		Summary:     "Approve or deny a request waiting on a person",
		Description: "Accepted only from the agent's person (403 otherwise; the request stays pending) and only while the request is pending (409). " +
			"An approval is remembered for the agent at that resource, so its next request needs no prompt; a denial refuses its repeat requests for a short while.",
		Tags: tags,
	}, func(ctx context.Context, in *aauthDecisionInput) (*aauthPendingOutput, error) {
		return a.pendingOp(ctx, func(acct, proj string) (*personserver.Pending, error) {
			return a.personServer.Decide(ctx, acct, proj, in.ID, in.Body.UserID, in.Body.Approve)
		})
	})
}

// pendingOp runs op in the caller's tenant, for the deployer alone, and
// maps its errors.
func (a *API) pendingOp(ctx context.Context, op func(accountID, projectID string) (*personserver.Pending, error)) (*aauthPendingOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	p, err := op(tenant.AccountID, tenant.ProjectID)
	switch {
	case errors.Is(err, personserver.ErrPendingNotFound):
		return nil, huma.Error404NotFound(err.Error())
	case errors.Is(err, personserver.ErrNotThePerson):
		return nil, huma.Error403Forbidden(err.Error())
	case errors.Is(err, personserver.ErrNotPending):
		return nil, huma.Error409Conflict(err.Error())
	case errors.Is(err, personserver.ErrCodeAttempts):
		return nil, huma.Error429TooManyRequests(err.Error())
	case errors.Is(err, personserver.ErrInvalidCode):
		return nil, huma.Error410Gone(err.Error())
	case errors.Is(err, personserver.ErrCodeExpired):
		return nil, huma.NewError(http.StatusRequestTimeout, err.Error())
	case err != nil:
		log.Error().Err(err).Msg("aauth: person server decision API")
		return nil, huma.Error500InternalServerError("")
	}
	return &aauthPendingOutput{Body: p}, nil
}
