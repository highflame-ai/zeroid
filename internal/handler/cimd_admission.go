package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
)

// Per-account CIMD admission: which Client ID Metadata Document clients the
// account's people may authorize. The account is always the caller's tenant.
// The contract is docs/cimd.md ("Per-account admission").

// SetCIMDAdmissionService wires the /cimd-admission routes and the policy
// check that /oauth2/authorize runs after sign-in. deploymentRestricted
// reports whether the deployment-wide cimd.allowed_domains list names any
// host, so an admin surface can say which list applies first.
func (a *API) SetCIMDAdmissionService(svc *service.CIMDAdmissionService, deploymentRestricted bool) {
	a.cimdAdmissionSvc = svc
	a.cimdDeploymentRestricted = deploymentRestricted
}

// cimdAdmissionProblem is an RFC 9457 problem with a stable code.
type cimdAdmissionProblem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func (e *cimdAdmissionProblem) Error() string  { return e.Detail }
func (e *cimdAdmissionProblem) GetStatus() int { return e.Status }

func cimdAdmissionProblemFrom(err error, what string) error {
	var inputErr *service.CIMDAdmissionError
	if errors.As(err, &inputErr) {
		return &cimdAdmissionProblem{Status: http.StatusBadRequest, Title: http.StatusText(http.StatusBadRequest),
			Detail: inputErr.Message, Code: inputErr.Code}
	}
	log.Error().Err(err).Msg("CIMD admission admin request failed: " + what)
	return &cimdAdmissionProblem{Status: http.StatusInternalServerError, Title: http.StatusText(http.StatusInternalServerError),
		Detail: "failed to " + what, Code: "internal_error"}
}

func cimdAdmissionTenant(ctx context.Context) (string, string, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil || tenant.AccountID == "" {
		return "", "", &cimdAdmissionProblem{Status: http.StatusUnauthorized, Title: "Unauthorized",
			Detail: "missing tenant context", Code: "unauthorized"}
	}
	return tenant.AccountID, internalMiddleware.GetCallerName(ctx), nil
}

// ── Types ────────────────────────────────────────────────────────────────────

// CIMDAdmissionView is the account's policy and the deployment facts an admin
// surface shows beside it.
type CIMDAdmissionView struct {
	Mode      domain.CIMDAdmissionMode `json:"mode" enum:"any,listed" doc:"any admits a client from any domain (the default). listed admits only the domains below; with none listed, no client."`
	Domains   []string                 `json:"domains" doc:"Normalized entries: lower-case hosts, and *.domain wildcards that match every host below the domain but not the domain itself."`
	UpdatedBy string                   `json:"updated_by,omitempty"`
	UpdatedAt *time.Time               `json:"updated_at,omitempty" doc:"Absent when the account has never stored a policy."`
	// Deployment facts, not account settings.
	CIMDEnabled          bool `json:"cimd_enabled" doc:"Whether this deployment resolves Client ID Metadata Documents at all."`
	DeploymentRestricted bool `json:"deployment_restricted" doc:"Whether the deployment-wide allow-list names any host. A client must pass that list, before its document is fetched, and then this account's policy."`
}

type cimdAdmissionOutput struct {
	Body CIMDAdmissionView
}

// CIMDAdmissionUpdateBody is PUT /cimd-admission. It replaces the policy.
type CIMDAdmissionUpdateBody struct {
	Mode    string   `json:"mode" required:"true" enum:"any,listed"`
	Domains []string `json:"domains" required:"false" maxItems:"100" doc:"Hosts or *.domain wildcards. No scheme, port, path or IP address. A wildcard on a public suffix (*.com, *.github.io) is refused. Kept when mode is any."`
}

// CIMDAdmissionCheckBody is POST /cimd-admission/check.
type CIMDAdmissionCheckBody struct {
	ClientID    string `json:"client_id" required:"true" maxLength:"2048"`
	RedirectURI string `json:"redirect_uri,omitempty" required:"false" maxLength:"2048" doc:"The redirect_uri of the authorization request. Omit to check the client_id host alone."`
}

// CIMDAdmissionCheckView is the result of a check.
type CIMDAdmissionCheckView struct {
	Admitted    bool                     `json:"admitted"`
	Mode        domain.CIMDAdmissionMode `json:"mode"`
	Reason      string                   `json:"reason,omitempty" doc:"Set when admitted is false: client_id_invalid, no_domains_listed, client_id_host_not_listed, redirect_host_not_listed or redirect_uri_invalid."`
	RefusedHost string                   `json:"refused_host,omitempty"`
	Description string                   `json:"description,omitempty"`
}

type cimdAdmissionCheckOutput struct {
	Body CIMDAdmissionCheckView
}

// ── Routes ───────────────────────────────────────────────────────────────────

func (a *API) registerCIMDAdmissionRoutes(api huma.API) {
	tags := []string{"CIMD Admission"}
	huma.Register(api, huma.Operation{OperationID: "get-cimd-admission", Method: http.MethodGet,
		Path: "/cimd-admission", Summary: "Get the account's CIMD admission policy", Tags: tags}, a.getCIMDAdmissionOp)
	huma.Register(api, huma.Operation{OperationID: "update-cimd-admission", Method: http.MethodPut,
		Path: "/cimd-admission", Summary: "Replace the account's CIMD admission policy", Tags: tags,
		Description: "Sets which Client ID Metadata Document clients the account's people may authorize. " +
			"Checked after sign-in at /oauth2/authorize and on every refresh_token grant.",
		DefaultStatus: http.StatusOK}, a.updateCIMDAdmissionOp)
	huma.Register(api, huma.Operation{OperationID: "check-cimd-admission", Method: http.MethodPost,
		Path: "/cimd-admission/check", Summary: "Check a client against the account's CIMD admission policy", Tags: tags,
		Description: "Evaluates the policy exactly as /oauth2/authorize does after sign-in, without fetching the " +
			"client's document, so a consent screen can explain a refusal before the person approves.",
		DefaultStatus: http.StatusOK}, a.checkCIMDAdmissionOp)
}

func (a *API) cimdAdmissionView(p *domain.CIMDAdmissionPolicy) CIMDAdmissionView {
	v := CIMDAdmissionView{
		Mode:                 p.Mode,
		Domains:              p.Domains,
		UpdatedBy:            p.UpdatedBy,
		CIMDEnabled:          a.cimdEnabled,
		DeploymentRestricted: a.cimdDeploymentRestricted,
	}
	if v.Domains == nil {
		v.Domains = []string{}
	}
	if !p.UpdatedAt.IsZero() {
		t := p.UpdatedAt
		v.UpdatedAt = &t
	}
	return v
}

func (a *API) getCIMDAdmissionOp(ctx context.Context, _ *struct{}) (*cimdAdmissionOutput, error) {
	account, _, err := cimdAdmissionTenant(ctx)
	if err != nil {
		return nil, err
	}
	p, err := a.cimdAdmissionSvc.Policy(ctx, account)
	if err != nil {
		return nil, cimdAdmissionProblemFrom(err, "read the CIMD admission policy")
	}
	return &cimdAdmissionOutput{Body: a.cimdAdmissionView(p)}, nil
}

func (a *API) updateCIMDAdmissionOp(ctx context.Context, input *struct {
	Body CIMDAdmissionUpdateBody
}) (*cimdAdmissionOutput, error) {
	account, actor, err := cimdAdmissionTenant(ctx)
	if err != nil {
		return nil, err
	}
	p, err := a.cimdAdmissionSvc.SetPolicy(ctx, account, domain.CIMDAdmissionMode(input.Body.Mode), input.Body.Domains, actor)
	if err != nil {
		return nil, cimdAdmissionProblemFrom(err, "store the CIMD admission policy")
	}
	log.Info().
		Str("account_id", account).
		Str("mode", string(p.Mode)).
		Int("domains", len(p.Domains)).
		Str("caller", actor).
		Msg("CIMD admission policy updated")
	return &cimdAdmissionOutput{Body: a.cimdAdmissionView(p)}, nil
}

func (a *API) checkCIMDAdmissionOp(ctx context.Context, input *struct {
	Body CIMDAdmissionCheckBody
}) (*cimdAdmissionCheckOutput, error) {
	account, _, err := cimdAdmissionTenant(ctx)
	if err != nil {
		return nil, err
	}
	d, err := a.cimdAdmissionSvc.Check(ctx, account, input.Body.ClientID, input.Body.RedirectURI)
	if err != nil {
		return nil, cimdAdmissionProblemFrom(err, "read the CIMD admission policy")
	}
	return &cimdAdmissionCheckOutput{Body: CIMDAdmissionCheckView{
		Admitted:    d.Admitted,
		Mode:        d.Mode,
		Reason:      d.Reason,
		RefusedHost: d.RefusedHost,
		Description: d.Description(),
	}}, nil
}
