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

// Trusted issuers and credential bindings. The
// account is always the caller's tenant; another account's rows are 404.
// The contract is docs/external-issuers.md.

// SetExternalIssuerService wires the /external-issuers routes.
func (a *API) SetExternalIssuerService(svc *service.ExternalIssuerService) {
	a.externalIssuerSvc = svc
}

// issuerProblem is an RFC 9457 problem with a stable machine-readable code.
type issuerProblem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func (e *issuerProblem) Error() string  { return e.Detail }
func (e *issuerProblem) GetStatus() int { return e.Status }

func issuerProblemFrom(err error, what string) error {
	var apiErr *service.IssuerAPIError
	if errors.As(err, &apiErr) {
		return &issuerProblem{Status: apiErr.Status, Title: http.StatusText(apiErr.Status), Detail: apiErr.Message, Code: apiErr.Code}
	}
	log.Error().Err(err).Msg("external issuer admin request failed: " + what)
	return &issuerProblem{Status: http.StatusInternalServerError, Title: http.StatusText(http.StatusInternalServerError),
		Detail: "failed to " + what, Code: "internal_error"}
}

func issuerTenant(ctx context.Context) (string, string, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return "", "", &issuerProblem{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "missing tenant context", Code: "unauthorized"}
	}
	return tenant.AccountID, internalMiddleware.GetCallerName(ctx), nil
}

// ── Types ────────────────────────────────────────────────────────────────────

// ExternalIssuerCreateBody is POST /external-issuers.
type ExternalIssuerCreateBody struct {
	Preset                         string              `json:"preset,omitempty" enum:"entra,okta,gcp,generic" doc:"Check the issuer's shape and fill IdP-fixed fields: entra (RS256, user key oid, email_verified from xms_edov, tid pinned), okta (RS256, user key sub), or gcp (a workload row for Google-signed ID tokens: issuer https://accounts.google.com, RS256, max token age 3600 s; claim_constraints.email must list the service accounts it trusts). Never overrides a field the request sets. jwks_uri always comes from the issuer's discovery document. Neither needs audiences: bind each agent's app id instead."`
	Kind                           string              `json:"kind" enum:"person,workload,aauth_agent_provider" doc:"person: an IdP whose ID-JAGs and ID tokens name people. workload: a client-assertion issuer. aauth_agent_provider: a remote AAuth Agent Provider whose agents ZeroID's Person Server acts for (keys from {issuer}/.well-known/aauth-agent.json, Ed25519 only, no audiences or claim settings); deployer-only."`
	Issuer                         string              `json:"issuer" doc:"The iss value tokens carry, matched exactly. https. Its {issuer}/.well-known/openid-configuration must name this issuer and the jwks_uri ZeroID uses."`
	DisplayName                    string              `json:"display_name,omitempty"`
	Audiences                      []string            `json:"audiences,omitempty" doc:"Optional on a person row, required on a workload row. Extra accepted aud values: on the ID-token exchange an enabled binding already admits the presenting client's client_id, and an ID-JAG's aud must be ZeroID's issuer."`
	Algorithms                     []string            `json:"algorithms,omitempty" doc:"Subset of RS256, ES256, ES384, PS256. Default all four."`
	ClaimMapping                   map[string]string   `json:"claim_mapping,omitempty" doc:"ZeroID name to token claim. user_id (the person's user key, required for person), email, email_verified, name, scope, trust_level, groups (the claim listing the person's groups, copied to the issued token's groups claim). role and privilege_scope are reserved (claim_mapping_reserved)."`
	PropagateClaims                []string            `json:"propagate_claims,omitempty" doc:"Subset of auth_time, acr, amr."`
	ClaimConstraints               map[string][]string `json:"claim_constraints,omitempty" doc:"claim to accepted values; every listed claim must match. Required for a shared issuer."`
	MaxTokenAgeSeconds             int                 `json:"max_token_age_seconds,omitempty" doc:"1-3600, default 600."`
	JWKSCacheTTLSeconds            int                 `json:"jwks_cache_ttl_seconds,omitempty" doc:"30-86400, default 300."`
	AcceptedAudience               string              `json:"accepted_audience,omitempty" doc:"Workload issuers only (invalid_accepted_audience otherwise). One exact aud value a workload token verified under this row may carry in place of ZeroID's issuer or token endpoint, for a platform that cannot mint a token for a chosen audience. aud must still be a single value. At most 512 bytes, no whitespace, control characters or wildcards. Accepting it trusts every token the issuer mints for that audience: set it only for an issuer whose tokens are already bound to one tenant. Default none."`
	TrustEmail                     bool                `json:"trust_email,omitempty" doc:"Person issuers only. The issuer vouches for its own email claim: a token with an email and no email_verified claim counts as verified (an explicit false stays false). For an organization's own directory, whose ID tokens leave email_verified to the UserInfo endpoint (OIDC Core 5.4). Default false."`
	Source                         string              `json:"source,omitempty" enum:"admin,connector" doc:"Default admin."`
	SourceRef                      string              `json:"source_ref,omitempty" doc:"The connector that created the row; only with source connector."`
	Enabled                        *bool               `json:"enabled,omitempty" doc:"Default true."`
	FirstContact                   string              `json:"first_contact,omitempty" enum:"off,discover,adopt" doc:"What a credential that verified under this row does when no binding maps its subject key yet (a federated client assertion's sub on a workload row, an ID-JAG's act.sub on a person row). off (default): refused. discover: registers a discovered identity in first_contact_project_id with a disabled binding, labelled discovered_via:first_contact, then refuses. adopt: registers an active identity in first_contact_project_id owned by first_contact_owner_user_id, governed by first_contact_credential_policy_id when set, with an enabled binding, and serves the request. Stored on a disabled row, but acts only once the row is enabled."`
	FirstContactProjectID          string              `json:"first_contact_project_id,omitempty" doc:"The project first contact registers agents into. Required for discover and adopt (first_contact_mapping_required). ZeroID checks its shape, not that the project exists."`
	FirstContactOwnerUserID        string              `json:"first_contact_owner_user_id,omitempty" doc:"The owner of the agents first contact adopts. Required for adopt (first_contact_mapping_required), optional for discover."`
	FirstContactCredentialPolicyID string              `json:"first_contact_credential_policy_id,omitempty" doc:"Adopt only: the credential policy every agent the row adopts is assigned as its own, whether registered on first contact or adopted by standing adoption. Must be an active, unexpired credential policy in first_contact_project_id (first_contact_policy_invalid). Empty (default): none, so the project's default policy governs the agents."`
}

// ExternalIssuerPatchBody is PATCH /external-issuers/{id}. Absent fields are
// unchanged; issuer, kind and source never change.
type ExternalIssuerPatchBody struct {
	DisplayName                    *string              `json:"display_name,omitempty"`
	Audiences                      *[]string            `json:"audiences,omitempty"`
	Algorithms                     *[]string            `json:"algorithms,omitempty"`
	ClaimMapping                   *map[string]string   `json:"claim_mapping,omitempty"`
	PropagateClaims                *[]string            `json:"propagate_claims,omitempty"`
	ClaimConstraints               *map[string][]string `json:"claim_constraints,omitempty"`
	MaxTokenAgeSeconds             *int                 `json:"max_token_age_seconds,omitempty"`
	JWKSCacheTTLSeconds            *int                 `json:"jwks_cache_ttl_seconds,omitempty"`
	TrustEmail                     *bool                `json:"trust_email,omitempty"`
	AcceptedAudience               *string              `json:"accepted_audience,omitempty" doc:"See the create body. An empty string clears it. A patch that sets it re-validates the whole row."`
	Enabled                        *bool                `json:"enabled,omitempty"`
	FirstContact                   *string              `json:"first_contact,omitempty" enum:"off,discover,adopt" doc:"See the create body. Validated with the stored mapping fields this patch leaves unchanged. off or discover also clears first_contact_credential_policy_id."`
	FirstContactProjectID          *string              `json:"first_contact_project_id,omitempty" doc:"See the create body. An empty string clears it. A row that keeps a first_contact_credential_policy_id moves only to a project that policy belongs to (first_contact_policy_invalid): name one from the new project in the same patch."`
	FirstContactOwnerUserID        *string              `json:"first_contact_owner_user_id,omitempty" doc:"See the create body. An empty string clears it."`
	FirstContactCredentialPolicyID *string              `json:"first_contact_credential_policy_id,omitempty" doc:"See the create body. An empty string clears it."`
	IfUpdatedAt                    *time.Time           `json:"if_updated_at,omitempty" doc:"Apply the patch only if the row's updated_at still equals this (409 issuer_changed otherwise)."`
}

// ExternalIssuerView is an issuer row, with the JWKS probe made by the write
// when there was one.
type ExternalIssuerView struct {
	ID                             string              `json:"id"`
	AccountID                      string              `json:"account_id"`
	Issuer                         string              `json:"issuer"`
	Kind                           string              `json:"kind"`
	DisplayName                    string              `json:"display_name"`
	JWKSURI                        string              `json:"jwks_uri"`
	Audiences                      []string            `json:"audiences"`
	Algorithms                     []string            `json:"algorithms"`
	ClaimMapping                   map[string]string   `json:"claim_mapping"`
	PropagateClaims                []string            `json:"propagate_claims"`
	ClaimConstraints               map[string][]string `json:"claim_constraints"`
	MaxTokenAgeSeconds             int                 `json:"max_token_age_seconds"`
	JWKSCacheTTLSeconds            int                 `json:"jwks_cache_ttl_seconds"`
	TrustEmail                     bool                `json:"trust_email"`
	AcceptedAudience               string              `json:"accepted_audience" doc:"A workload row's one further accepted aud value. Empty when the row accepts none."`
	AcceptedAudienceUpdatedBy      string              `json:"accepted_audience_updated_by" doc:"Who last changed accepted_audience. Read-only."`
	AcceptedAudienceUpdatedAt      *time.Time          `json:"accepted_audience_updated_at,omitempty" doc:"When accepted_audience last changed. Read-only."`
	Source                         string              `json:"source"`
	SourceRef                      string              `json:"source_ref"`
	Enabled                        bool                `json:"enabled"`
	FirstContact                   string              `json:"first_contact"`
	FirstContactProjectID          string              `json:"first_contact_project_id"`
	FirstContactOwnerUserID        string              `json:"first_contact_owner_user_id"`
	FirstContactCredentialPolicyID string              `json:"first_contact_credential_policy_id" doc:"The credential policy an adopt row assigns to the agents it adopts. Empty when the row names none."`
	FirstContactUpdatedBy          string              `json:"first_contact_updated_by" doc:"Who last changed first_contact or its mapping. Read-only."`
	FirstContactUpdatedAt          *time.Time          `json:"first_contact_updated_at,omitempty" doc:"When first_contact or its mapping last changed. Read-only."`
	CreatedBy                      string              `json:"created_by"`
	UpdatedBy                      string              `json:"updated_by"`
	CreatedAt                      time.Time           `json:"created_at"`
	UpdatedAt                      time.Time           `json:"updated_at"`
	JWKSCheck                      *service.JWKSCheck  `json:"jwks_check,omitempty"`
}

func issuerView(r *domain.ExternalIssuer, check *service.JWKSCheck) ExternalIssuerView {
	return ExternalIssuerView{
		ID: r.ID, AccountID: r.AccountID, Issuer: r.Issuer, Kind: string(r.Kind), DisplayName: r.DisplayName,
		JWKSURI: r.JWKSURI, Audiences: nonNil(r.Audiences), Algorithms: nonNil(r.Algorithms),
		ClaimMapping: r.ClaimMapping, PropagateClaims: nonNil(r.PropagateClaims), ClaimConstraints: r.ClaimConstraints,
		MaxTokenAgeSeconds: r.MaxTokenAgeSeconds, JWKSCacheTTLSeconds: r.JWKSCacheTTLSeconds, TrustEmail: r.TrustEmail,
		Source: string(r.Source), SourceRef: r.SourceRef, Enabled: r.Enabled,
		FirstContact: string(r.FirstContact), FirstContactProjectID: r.FirstContactProjectID,
		FirstContactOwnerUserID: r.FirstContactOwnerUserID, FirstContactCredentialPolicyID: r.FirstContactCredentialPolicyID,
		FirstContactUpdatedBy: r.FirstContactUpdatedBy, FirstContactUpdatedAt: r.FirstContactUpdatedAt,
		AcceptedAudience: r.AcceptedAudience, AcceptedAudienceUpdatedBy: r.AcceptedAudienceUpdatedBy, AcceptedAudienceUpdatedAt: r.AcceptedAudienceUpdatedAt,
		CreatedBy: r.CreatedBy, UpdatedBy: r.UpdatedBy, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		JWKSCheck: check,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type externalIssuerOutput struct {
	Body ExternalIssuerView
}

type externalIssuerListOutput struct {
	Body struct {
		IssuerStore string               `json:"issuer_store" doc:"db: rows are writable. config: static entries, read-only (source config)."`
		Items       []ExternalIssuerView `json:"items"`
	}
}

type externalIssuerIDInput struct {
	ID string `path:"id" doc:"Issuer row id"`
}

type externalIssuerCheckInput struct {
	Body struct {
		Issuer string `json:"issuer" doc:"The issuer to probe: its discovery document, then the key set it names."`
		Kind   string `json:"kind,omitempty" enum:"person,workload,aauth_agent_provider" doc:"The kind of row it would be: aauth_agent_provider reads aauth-agent.json and counts Ed25519 keys; the others read openid-configuration. Default person."`
	}
}

type externalIssuerCheckOutput struct {
	Body *service.JWKSCheck
}

// BindingCreateBody is POST /external-issuers/{id}/bindings.
type BindingCreateBody struct {
	SubjectKey  string `json:"subject_key" doc:"The value the credential carries at runtime: the ID-JAG act.sub (P1b), the presenting client_id (P1c), the assertion sub (P2)."`
	IdentityID  string `json:"identity_id" doc:"An identity in this account."`
	Enabled     *bool  `json:"enabled,omitempty" doc:"Default true. A binding for an identity that is not active is created disabled."`
	OAuthClient *struct {
		ClientID string `json:"client_id,omitempty" doc:"Default subject_key."`
	} `json:"oauth_client,omitempty" doc:"Also create (or confirm) the OAuth client the agent presents: private_key_jwt with the identity's registered key, linked to the identity. The client authenticates with the key the identity has at that moment, so a replaced key stops authenticating it at once. Confirming an existing client brings its copy of the key up to date; a client registered with keys of its own keeps them."`
}

// BindingView is a binding, with the presenting client when one was created
// or confirmed.
type BindingView struct {
	ID         string `json:"id"`
	AccountID  string `json:"account_id"`
	IssuerID   string `json:"issuer_id"`
	SubjectKey string `json:"subject_key"`
	IdentityID string `json:"identity_id"`
	Enabled    bool   `json:"enabled"`
	// ExplicitlyDisabled: an admin disabled it (or created it disabled). The
	// deployer enables at adoption only bindings where this is false.
	ExplicitlyDisabled bool                         `json:"explicitly_disabled"`
	CreatedBy          string                       `json:"created_by"`
	UpdatedBy          string                       `json:"updated_by"`
	CreatedAt          time.Time                    `json:"created_at"`
	UpdatedAt          time.Time                    `json:"updated_at"`
	OAuthClient        *service.BindingClientResult `json:"oauth_client,omitempty"`
}

func bindingView(b *domain.IssuerBinding, client *service.BindingClientResult) BindingView {
	return BindingView{
		ID: b.ID, AccountID: b.AccountID, IssuerID: b.IssuerID, SubjectKey: b.SubjectKey, IdentityID: b.IdentityID,
		Enabled: b.Enabled, ExplicitlyDisabled: b.ExplicitlyDisabled, CreatedBy: b.CreatedBy, UpdatedBy: b.UpdatedBy, CreatedAt: b.CreatedAt, UpdatedAt: b.UpdatedAt,
		OAuthClient: client,
	}
}

type bindingOutput struct {
	Body BindingView
}

type bindingListOutput struct {
	Body struct {
		Items []BindingView `json:"items"`
	}
}

type bindingListInput struct {
	ID         string `path:"id" doc:"Issuer row id"`
	IdentityID string `query:"identity_id" doc:"Only this identity's bindings"`
}

type accountBindingListInput struct {
	IdentityID string `query:"identity_id" doc:"Only this identity's bindings"`
}

type bindingIDInput struct {
	ID        string `path:"id" doc:"Issuer row id"`
	BindingID string `path:"binding_id" doc:"Binding id"`
}

// ── Routes ───────────────────────────────────────────────────────────────────

func (a *API) registerExternalIssuerRoutes(api huma.API) {
	tags := []string{"External Issuers"}
	huma.Register(api, huma.Operation{OperationID: "list-external-issuers", Method: http.MethodGet,
		Path: "/external-issuers", Summary: "List the account's trusted issuers", Tags: tags}, a.listExternalIssuersOp)
	huma.Register(api, huma.Operation{OperationID: "create-external-issuer", Method: http.MethodPost,
		Path: "/external-issuers", Summary: "Trust an issuer for the account", Tags: tags,
		DefaultStatus: http.StatusCreated}, a.createExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "check-external-issuer-jwks", Method: http.MethodPost,
		Path: "/external-issuers/check", Summary: "Probe an issuer's JWKS", Tags: tags}, a.checkExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "get-external-issuer", Method: http.MethodGet,
		Path: "/external-issuers/{id}", Summary: "Get a trusted issuer", Tags: tags}, a.getExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "update-external-issuer", Method: http.MethodPatch,
		Path: "/external-issuers/{id}", Summary: "Update a trusted issuer", Tags: tags}, a.updateExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "refresh-external-issuer", Method: http.MethodPost,
		Path: "/external-issuers/{id}/refresh", Summary: "Re-read an issuer's discovery document and keys", Tags: tags}, a.refreshExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "delete-external-issuer", Method: http.MethodDelete,
		Path: "/external-issuers/{id}", Summary: "Stop trusting an issuer", Tags: tags,
		DefaultStatus: http.StatusNoContent}, a.deleteExternalIssuerOp)
	huma.Register(api, huma.Operation{OperationID: "get-external-issuer-discovery", Method: http.MethodGet,
		Path: "/external-issuers/{id}/discovery", Summary: "Read a person issuer's sign-in endpoints from its discovery document", Tags: tags}, a.externalIssuerDiscoveryOp)
	huma.Register(api, huma.Operation{OperationID: "verify-external-issuer-id-token", Method: http.MethodPost,
		Path: "/external-issuers/{id}/verify-id-token", Summary: "Verify an ID token under a person issuer, as the ID-token exchange would", Tags: tags,
		MaxBodyBytes: maxVerifyIDTokenBodyBytes}, a.verifyExternalIssuerIDTokenOp)
	huma.Register(api, huma.Operation{OperationID: "verify-external-issuer-workload-token", Method: http.MethodPost,
		Path: "/external-issuers/{id}/verify-workload-token", Summary: "Verify a challenge or platform token under a workload issuer, as a federated client assertion would be", Tags: tags,
		MaxBodyBytes: maxVerifyWorkloadTokenBodyBytes}, a.verifyExternalIssuerWorkloadTokenOp)

	huma.Register(api, huma.Operation{OperationID: "list-account-issuer-bindings", Method: http.MethodGet,
		Path: "/external-issuers/bindings", Summary: "List the account's credential bindings across issuers", Tags: tags}, a.listAccountBindingsOp)
	huma.Register(api, huma.Operation{OperationID: "list-issuer-bindings", Method: http.MethodGet,
		Path: "/external-issuers/{id}/bindings", Summary: "List an issuer's credential bindings", Tags: tags}, a.listBindingsOp)
	huma.Register(api, huma.Operation{OperationID: "create-issuer-binding", Method: http.MethodPost,
		Path: "/external-issuers/{id}/bindings", Summary: "Bind a credential subject to an identity", Tags: tags,
		DefaultStatus: http.StatusCreated}, a.createBindingOp)
	huma.Register(api, huma.Operation{OperationID: "get-issuer-binding", Method: http.MethodGet,
		Path: "/external-issuers/{id}/bindings/{binding_id}", Summary: "Get a credential binding", Tags: tags}, a.getBindingOp)
	huma.Register(api, huma.Operation{OperationID: "update-issuer-binding", Method: http.MethodPatch,
		Path: "/external-issuers/{id}/bindings/{binding_id}", Summary: "Enable or disable a credential binding", Tags: tags}, a.updateBindingOp)
	huma.Register(api, huma.Operation{OperationID: "delete-issuer-binding", Method: http.MethodDelete,
		Path: "/external-issuers/{id}/bindings/{binding_id}", Summary: "Delete a credential binding", Tags: tags,
		DefaultStatus: http.StatusNoContent}, a.deleteBindingOp)
}

func (a *API) listExternalIssuersOp(ctx context.Context, _ *struct{}) (*externalIssuerListOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	items, err := a.externalIssuerSvc.List(ctx, account)
	if err != nil {
		return nil, issuerProblemFrom(err, "list external issuers")
	}
	out := &externalIssuerListOutput{}
	out.Body.IssuerStore = string(a.externalIssuerSvc.Store())
	out.Body.Items = make([]ExternalIssuerView, 0, len(items))
	for _, r := range items {
		out.Body.Items = append(out.Body.Items, issuerView(r, nil))
	}
	return out, nil
}

func (a *API) createExternalIssuerOp(ctx context.Context, input *struct {
	Body ExternalIssuerCreateBody
}) (*externalIssuerOutput, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	b := input.Body
	if err := refuseCallerOnAgentProvider(ctx, domain.IssuerKind(b.Kind)); err != nil {
		return nil, err
	}
	row, check, err := a.externalIssuerSvc.Create(ctx, account, actor, service.IssuerInput{
		Preset: b.Preset, Kind: domain.IssuerKind(b.Kind), Issuer: b.Issuer, DisplayName: b.DisplayName,
		Audiences: b.Audiences, Algorithms: b.Algorithms, ClaimMapping: b.ClaimMapping,
		PropagateClaims: b.PropagateClaims, ClaimConstraints: b.ClaimConstraints,
		MaxTokenAge: b.MaxTokenAgeSeconds, JWKSCacheTTL: b.JWKSCacheTTLSeconds, TrustEmail: b.TrustEmail,
		Source: domain.IssuerSource(b.Source), SourceRef: b.SourceRef, Enabled: b.Enabled, AcceptedAudience: b.AcceptedAudience,
		FirstContact: domain.FirstContactMode(b.FirstContact), FirstContactProjectID: b.FirstContactProjectID,
		FirstContactOwnerUserID: b.FirstContactOwnerUserID, FirstContactCredentialPolicyID: b.FirstContactCredentialPolicyID,
	})
	if err != nil {
		return nil, issuerProblemFrom(err, "create external issuer")
	}
	return &externalIssuerOutput{Body: issuerView(row, check)}, nil
}

func (a *API) checkExternalIssuerOp(ctx context.Context, input *externalIssuerCheckInput) (*externalIssuerCheckOutput, error) {
	if _, _, err := issuerTenant(ctx); err != nil {
		return nil, err
	}
	check, err := a.externalIssuerSvc.Check(ctx, input.Body.Issuer, domain.IssuerKind(input.Body.Kind))
	if err != nil {
		return nil, issuerProblemFrom(err, "check external issuer")
	}
	return &externalIssuerCheckOutput{Body: check}, nil
}

func (a *API) getExternalIssuerOp(ctx context.Context, input *externalIssuerIDInput) (*externalIssuerOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	row, err := a.externalIssuerSvc.Get(ctx, account, input.ID)
	if err != nil {
		return nil, issuerProblemFrom(err, "get external issuer")
	}
	return &externalIssuerOutput{Body: issuerView(row, nil)}, nil
}

func (a *API) updateExternalIssuerOp(ctx context.Context, input *struct {
	ID   string `path:"id"`
	Body ExternalIssuerPatchBody
}) (*externalIssuerOutput, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	b := input.Body
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	row, check, err := a.externalIssuerSvc.Update(ctx, account, input.ID, actor, service.IssuerPatch{
		DisplayName: b.DisplayName, Audiences: b.Audiences, Algorithms: b.Algorithms,
		ClaimMapping: b.ClaimMapping, PropagateClaims: b.PropagateClaims, ClaimConstraints: b.ClaimConstraints,
		MaxTokenAge: b.MaxTokenAgeSeconds, JWKSCacheTTL: b.JWKSCacheTTLSeconds, TrustEmail: b.TrustEmail,
		AcceptedAudience: b.AcceptedAudience, Enabled: b.Enabled, IfUpdatedAt: b.IfUpdatedAt,
		FirstContact: (*domain.FirstContactMode)(b.FirstContact), FirstContactProjectID: b.FirstContactProjectID,
		FirstContactOwnerUserID: b.FirstContactOwnerUserID, FirstContactCredentialPolicyID: b.FirstContactCredentialPolicyID,
	})
	if err != nil {
		return nil, issuerProblemFrom(err, "update external issuer")
	}
	return &externalIssuerOutput{Body: issuerView(row, check)}, nil
}

func (a *API) refreshExternalIssuerOp(ctx context.Context, input *externalIssuerIDInput) (*externalIssuerOutput, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	row, check, err := a.externalIssuerSvc.Refresh(ctx, account, input.ID, actor)
	if err != nil {
		return nil, issuerProblemFrom(err, "refresh external issuer")
	}
	return &externalIssuerOutput{Body: issuerView(row, check)}, nil
}

func (a *API) deleteExternalIssuerOp(ctx context.Context, input *externalIssuerIDInput) (*struct{}, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	if err := a.externalIssuerSvc.Delete(ctx, account, input.ID, actor); err != nil {
		return nil, issuerProblemFrom(err, "delete external issuer")
	}
	return nil, nil
}

type externalIssuerDiscoveryOutput struct {
	Body *service.IssuerDiscovery
}

func (a *API) externalIssuerDiscoveryOp(ctx context.Context, input *externalIssuerIDInput) (*externalIssuerDiscoveryOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	doc, err := a.externalIssuerSvc.Discovery(ctx, account, input.ID)
	if err != nil {
		return nil, issuerProblemFrom(err, "read issuer discovery")
	}
	return &externalIssuerDiscoveryOutput{Body: doc}, nil
}

// VerifyIDTokenBody is POST /external-issuers/{id}/verify-id-token. The
// fields carry no length tags on purpose: a schema refusal echoes the value,
// and the token must never be echoed. The service caps them.
type VerifyIDTokenBody struct {
	IDToken  string `json:"id_token" doc:"The ID token from the person's sign-in. At most 16384 bytes."`
	ClientID string `json:"client_id" doc:"The app the token was issued to: it must be in aud, and equal azp when present. At most 512 bytes."`
	Nonce    string `json:"nonce" doc:"The nonce sent on the authorization request; the token's nonce claim must equal it. At most 512 bytes."`
}

// maxVerifyIDTokenBodyBytes bounds the verify-id-token body huma reads (its
// default is 1 MiB). It is over the sum of the service's field caps, so an
// over-cap field still gets the precise 400 and only a body no caller sends
// is a 413.
const maxVerifyIDTokenBodyBytes = 32 << 10

type verifyIDTokenOutput struct {
	Body *service.IDTokenVerification
}

func (a *API) verifyExternalIssuerIDTokenOp(ctx context.Context, input *struct {
	ID   string `path:"id" doc:"Issuer row id"`
	Body VerifyIDTokenBody
}) (*verifyIDTokenOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	out, err := a.externalIssuerSvc.VerifyIDToken(ctx, account, input.ID, service.VerifyIDTokenInput{
		IDToken: input.Body.IDToken, ClientID: input.Body.ClientID, Nonce: input.Body.Nonce,
	})
	if err != nil {
		return nil, issuerProblemFrom(err, "verify id_token")
	}
	return &verifyIDTokenOutput{Body: out}, nil
}

// VerifyWorkloadTokenBody is POST /external-issuers/{id}/verify-workload-token.
// No length tags, for the reason VerifyIDTokenBody has none; the service caps
// the fields.
type VerifyWorkloadTokenBody struct {
	Token    string `json:"token" doc:"A token from the workload issuer. In challenge mode its aud is exactly the challenge; in platform_token mode it is a token minted for the row's accepted_audience at most 5 minutes ago, which this call spends. At most 16384 bytes."`
	Audience string `json:"audience,omitempty" doc:"Challenge mode: the one-time challenge the token was minted for, required, at most 512 bytes. platform_token mode: not sent."`
	Mode     string `json:"mode,omitempty" enum:"challenge,platform_token" doc:"challenge (default): a token minted for a one-time audience the deployer chose. platform_token: for a row with an accepted_audience, a fresh token minted for it, spent in the same single-use store as a sign-in, so it can neither be a proof twice nor sign in afterwards. Refusals: 422 token_too_old, token_already_used, no_accepted_audience, audience_mismatch."`
}

// maxVerifyWorkloadTokenBodyBytes bounds the verify-workload-token body, over
// the sum of the service's field caps.
const maxVerifyWorkloadTokenBodyBytes = 32 << 10

type verifyWorkloadTokenOutput struct {
	Body *service.WorkloadTokenVerification
}

func (a *API) verifyExternalIssuerWorkloadTokenOp(ctx context.Context, input *struct {
	ID   string `path:"id" doc:"Issuer row id"`
	Body VerifyWorkloadTokenBody
}) (*verifyWorkloadTokenOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	out, err := a.externalIssuerSvc.VerifyWorkloadToken(ctx, account, input.ID, service.VerifyWorkloadTokenInput{
		Token: input.Body.Token, Audience: input.Body.Audience, Mode: input.Body.Mode,
	})
	if err != nil {
		return nil, issuerProblemFrom(err, "verify workload token")
	}
	return &verifyWorkloadTokenOutput{Body: out}, nil
}

func (a *API) listBindingsOp(ctx context.Context, input *bindingListInput) (*bindingListOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	items, err := a.externalIssuerSvc.ListBindings(ctx, account, input.ID, input.IdentityID)
	if err != nil {
		return nil, issuerProblemFrom(err, "list bindings")
	}
	return bindingList(items), nil
}

func (a *API) listAccountBindingsOp(ctx context.Context, input *accountBindingListInput) (*bindingListOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	items, err := a.externalIssuerSvc.ListAccountBindings(ctx, account, input.IdentityID)
	if err != nil {
		return nil, issuerProblemFrom(err, "list bindings")
	}
	return bindingList(items), nil
}

func bindingList(items []*domain.IssuerBinding) *bindingListOutput {
	out := &bindingListOutput{}
	out.Body.Items = make([]BindingView, 0, len(items))
	for _, b := range items {
		out.Body.Items = append(out.Body.Items, bindingView(b, nil))
	}
	return out
}

func (a *API) createBindingOp(ctx context.Context, input *struct {
	ID   string `path:"id"`
	Body BindingCreateBody
}) (*bindingOutput, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	in := service.BindingInput{SubjectKey: input.Body.SubjectKey, IdentityID: input.Body.IdentityID, Enabled: input.Body.Enabled}
	if input.Body.OAuthClient != nil {
		in.Client = &service.BindingClientInput{ClientID: input.Body.OAuthClient.ClientID}
	}
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	b, client, err := a.externalIssuerSvc.CreateBinding(ctx, account, input.ID, actor, in)
	if err != nil {
		return nil, issuerProblemFrom(err, "create binding")
	}
	return &bindingOutput{Body: bindingView(b, client)}, nil
}

func (a *API) getBindingOp(ctx context.Context, input *bindingIDInput) (*bindingOutput, error) {
	account, _, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	b, err := a.externalIssuerSvc.GetBinding(ctx, account, input.ID, input.BindingID)
	if err != nil {
		return nil, issuerProblemFrom(err, "get binding")
	}
	return &bindingOutput{Body: bindingView(b, nil)}, nil
}

func (a *API) updateBindingOp(ctx context.Context, input *struct {
	ID        string `path:"id"`
	BindingID string `path:"binding_id"`
	Body      struct {
		Enabled bool `json:"enabled"`
		// OnlyIfNotExplicitlyDisabled makes an enable conditional and atomic:
		// it applies only if no admin disabled the binding (409
		// binding_explicitly_disabled otherwise). For enabling at adoption.
		OnlyIfNotExplicitlyDisabled bool `json:"only_if_not_explicitly_disabled,omitempty"`
	}
}) (*bindingOutput, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	b, err := a.externalIssuerSvc.SetBindingEnabled(ctx, account, input.ID, input.BindingID, actor,
		input.Body.Enabled, input.Body.OnlyIfNotExplicitlyDisabled)
	if err != nil {
		return nil, issuerProblemFrom(err, "update binding")
	}
	return &bindingOutput{Body: bindingView(b, nil)}, nil
}

func (a *API) deleteBindingOp(ctx context.Context, input *bindingIDInput) (*struct{}, error) {
	account, actor, err := issuerTenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.refuseCallerOnAgentProviderRow(ctx, account, input.ID); err != nil {
		return nil, err
	}
	if err := a.externalIssuerSvc.DeleteBinding(ctx, account, input.ID, input.BindingID, actor); err != nil {
		return nil, issuerProblemFrom(err, "delete binding")
	}
	return nil, nil
}

// refuseCallerOnAgentProvider refuses, with 403, a calling identity writing
// an AAuth Agent Provider row: trusting an Agent Provider decides whose
// agents the Person Server acts for, so only the deployer may.
func refuseCallerOnAgentProvider(ctx context.Context, kind domain.IssuerKind) error {
	if kind != domain.IssuerKindAAuthAgentProvider {
		return nil
	}
	return refuseCallerIdentity(ctx)
}

// refuseCallerOnAgentProviderRow is refuseCallerOnAgentProvider for an
// existing row, and its bindings. A row it cannot read is left to the call
// that follows to answer.
func (a *API) refuseCallerOnAgentProviderRow(ctx context.Context, account, id string) error {
	if callerIdentity(ctx) == nil {
		return nil
	}
	row, err := a.externalIssuerSvc.Get(ctx, account, id)
	if err != nil {
		return nil //nolint:nilerr // the write that follows answers it
	}
	return refuseCallerOnAgentProvider(ctx, row.Kind)
}
