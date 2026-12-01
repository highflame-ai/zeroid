package handler

// Discovered identities across an account (ADR 0009 Amendment 2): adopt a
// discovered identity into another project, relocate an account's
// discovered identities into one project, and locate an agent's rows. The
// contract is docs/identity-lifecycle.md ("One discovered row per agent",
// "Adopting into a project").

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// moveProblem is an RFC 9457 problem with a stable machine-readable code.
type moveProblem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func (e *moveProblem) Error() string  { return e.Detail }
func (e *moveProblem) GetStatus() int { return e.Status }

// moveProblemFrom maps a refused inbox operation to its coded problem, or
// returns nil for any other error.
func moveProblemFrom(err error) error {
	var me *service.IdentityMoveError
	if errors.As(err, &me) {
		return &moveProblem{Status: me.Status, Title: http.StatusText(me.Status), Detail: me.Message, Code: me.Code}
	}
	return nil
}

func registerIdentityInboxRoutes(api huma.API, a *API) {
	huma.Register(api, huma.Operation{
		OperationID: "adopt-identity-into-project",
		Method:      http.MethodPost,
		Path:        "/identities/{id}/adopt-into-project",
		Summary:     "Adopt a discovered identity into another project of the account (discovered → pending, moved)",
		Description: "X-Project-ID is the identity's current project. In one transaction the identity moves to project_id (its WIMSE URI rebuilt for it), takes credential_policy_id (an active policy of the target) or the target's default policy, owner_user_id, status pending and adopted_at; an identity.adopted audit row records both projects. account_id never changes: the caller checks project_id belongs to the account. " +
			"Errors carry a code: 400 invalid_field (missing or same project_id, missing owner_user_id), 400 credential_policy_not_found (also when the policy is deleted while the request is applied), 403 caller_identity_not_allowed (a request authenticated as an identity), 403 for a policy (given, or the target's default) granting ciba:approve without a trusted write, 404 identity_not_found, 409 identity_not_discovered, identity_has_credentials, identity_has_relatives, identity_is_approval_channel (the identity is an approval channel and the write is not trusted), external_id_taken (the target already holds the external_id), identity_changed (a concurrent write won the row). The identity is checked before the target's default policy is resolved, so a refused request creates nothing in the target.",
		Tags: []string{"Identities"},
	}, a.adoptIdentityIntoProjectOp)

	huma.Register(api, huma.Operation{
		OperationID: "relocate-discovered-identities",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/relocate",
		Summary:     "Move the account's discovered identities into the request's project",
		Description: "X-Project-ID is the destination. For each external_id with a discovered identity outside it, in its own transaction: a discovered row whose agent is adopted elsewhere in the account (same origin, not discovered) is deleted with an identity.superseded audit row; otherwise the group's winner (most recently refreshed, then oldest, then lowest id; a discovered row already in the destination takes part) moves in, WIMSE URI rebuilt and the destination's default policy, and the others are merged into it. Rows of different origins are never merged: a group whose discovered rows span origins is skipped with external_id_taken. " +
			"Rows holding a credential, with relatives in the registration tree, with an enabled issuer binding or that are approval channels, groups whose external_id the destination holds on a governed row, and a group a concurrent write won (rolled back alone, listed with external_id_taken or identity_changed, counted in remaining; the next call retries it), are skipped and listed. A destination whose default policy grants ciba:approve is refused (409 identity_is_approval_channel). remaining counts the groups left beyond limit and the groups a race rolled back; repeat until it is 0. Idempotent. With dry_run nothing is written and the counts are what would happen.",
		Tags: []string{"Identities"},
	}, a.relocateDiscoveredOp)

	huma.Register(api, huma.Operation{
		OperationID: "locate-discovered-identities",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/locate",
		Summary:     "Find an agent's identities across the account, by external id or by source",
		Description: "Body {origin, external_ids} returns every identity of the account with that origin and one of the ids, in any project and status. Body {origin, source_ids} returns every adopted identity (pending, active or suspended, or adopted_at set; never discovered) of the account with that origin whose source_id is one of the ids. Exactly one of the two lists, 1 to 1000 ids (400 invalid_field otherwise). X-Project-ID is required by the management middleware and does not scope the result.",
		Tags:        []string{"Identities"},
	}, a.locateDiscoveredOp)
}

// AdoptIntoProjectInput is POST /identities/{id}/adopt-into-project.
type AdoptIntoProjectInput struct {
	ID   string `path:"id" doc:"Identity UUID"`
	Body struct {
		ProjectID          string `json:"project_id" required:"false" doc:"The project the identity moves into. Must differ from the current project (X-Project-ID)."`
		OwnerUserID        string `json:"owner_user_id" required:"false" doc:"Human owner made accountable for the adopted identity. Required (400 invalid_field when missing)."`
		CredentialPolicyID string `json:"credential_policy_id,omitempty" doc:"Optional: an active credential policy of the target project. Defaults to the target's default policy."`
	}
}

func (a *API) adoptIdentityIntoProjectOp(ctx context.Context, input *AdoptIntoProjectInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	identity, err := a.identitySvc.AdoptIntoProject(ctx, input.ID, tenant.AccountID, tenant.ProjectID, service.AdoptIntoProjectRequest{
		ProjectID:          input.Body.ProjectID,
		OwnerUserID:        input.Body.OwnerUserID,
		CredentialPolicyID: input.Body.CredentialPolicyID,
	})
	if err != nil {
		if herr := moveProblemFrom(err); herr != nil {
			return nil, herr
		}
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to adopt identity into project")
		return nil, mapErr(err)
	}
	return &IdentityOutput{Body: identity}, nil
}

// RelocateDiscoveredInput is POST /identities/discovered/relocate.
type RelocateDiscoveredInput struct {
	Body *struct {
		DryRun bool `json:"dry_run,omitempty" doc:"Write nothing; return what would happen."`
		Limit  int  `json:"limit,omitempty" doc:"Groups (external_ids) to change in this call. Default 500 (also for 0), at most 1000; outside 0 to 1000 is 400 invalid_field."`
	}
}

// RelocateDiscoveredOutput is the relocation result.
type RelocateDiscoveredOutput struct {
	Body *service.RelocateResult
}

func (a *API) relocateDiscoveredOp(ctx context.Context, input *RelocateDiscoveredInput) (*RelocateDiscoveredOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	dryRun, limit := false, 0
	if input.Body != nil {
		dryRun, limit = input.Body.DryRun, input.Body.Limit
	}
	result, err := a.identitySvc.RelocateDiscovered(ctx, tenant.AccountID, tenant.ProjectID, dryRun, limit)
	if err != nil {
		if herr := moveProblemFrom(err); herr != nil {
			return nil, herr
		}
		log.Error().Err(err).Str("account_id", tenant.AccountID).Msg("failed to relocate discovered identities")
		return nil, huma.Error500InternalServerError("failed to relocate discovered identities; the groups done so far are committed, repeat the request")
	}
	return &RelocateDiscoveredOutput{Body: result}, nil
}

// LocateDiscoveredInput is POST /identities/discovered/locate.
type LocateDiscoveredInput struct {
	Body struct {
		Origin      string   `json:"origin" required:"false" doc:"External ecosystem (e.g. okta). Must not be 'native'. Required (400 invalid_field when missing)."`
		ExternalIDs []string `json:"external_ids,omitempty" doc:"External ids to locate (1 to 1000): every row of the account with the origin and one of them, any status. Exactly one of external_ids and source_ids (400 invalid_field otherwise)."`
		SourceIDs   []string `json:"source_ids,omitempty" doc:"Source (connector) ids (1 to 1000): every adopted row of the account with the origin and one of them (status pending, active or suspended, or adopted_at set; never discovered)."`
	}
}

// LocateDiscoveredOutput lists where each agent lives.
type LocateDiscoveredOutput struct {
	Body struct {
		Items []postgres.LocatedIdentity `json:"items"`
	}
}

func (a *API) locateDiscoveredOp(ctx context.Context, input *LocateDiscoveredInput) (*LocateDiscoveredOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	items, err := a.identitySvc.LocateDiscovered(ctx, tenant.AccountID, domain.Origin(input.Body.Origin), input.Body.ExternalIDs, input.Body.SourceIDs)
	if err != nil {
		if herr := moveProblemFrom(err); herr != nil {
			return nil, herr
		}
		log.Error().Err(err).Str("account_id", tenant.AccountID).Msg("failed to locate identities")
		return nil, huma.Error500InternalServerError("failed to locate identities")
	}
	out := &LocateDiscoveredOutput{}
	out.Body.Items = items
	return out, nil
}
