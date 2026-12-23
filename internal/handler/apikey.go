package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
)

// ── API key types ────────────────────────────────────────────────────────────

type CreateAPIKeyInput struct {
	Body struct {
		Name               string          `json:"name" required:"true" minLength:"1" doc:"Human-readable key name"`
		Description        string          `json:"description,omitempty" doc:"Key description"`
		IdentityID         string          `json:"identity_id,omitempty" doc:"Identity to link this key to. Required unless product is supplied"`
		CredentialPolicyID string          `json:"credential_policy_id,omitempty" doc:"Optional credential policy of the key's own, within its identity's policy; the key is held to both. Omitted, or the identity's own policy: the key stores none (credential_policy_id is empty) and follows its identity's current policy, also after the identity moves to another policy"`
		Product            string          `json:"product,omitempty" doc:"Product namespace for key scoping. Required unless identity_id is supplied — a service identity is provisioned for the product"`
		Scopes             []string        `json:"scopes,omitempty" doc:"Allowed scopes. For an identity registered by another identity, each must be listed in its allowed_scopes; an empty allowed_scopes lists none"`
		Environment        string          `json:"environment,omitempty" enum:"live,test" doc:"Environment (default: live)"`
		ExpiresInDays      *int            `json:"expires_in_days,omitempty" doc:"Expiry in days (nil = never)"`
		Metadata           json.RawMessage `json:"metadata,omitempty" doc:"Arbitrary JSON metadata for extensions"`
	}
}

type CreateAPIKeyOutput struct {
	Body *service.CreateAPIKeyResponse
}

type APIKeyIDInput struct {
	ID string `path:"id" doc:"API key UUID"`
}

// Resolve refuses a created_by that is present but empty: as a filter it
// would match nothing, and silently dropping it would list every key to a
// caller that meant to narrow the list.
func (i *APIKeyListInput) Resolve(ctx huma.Context) []error {
	u := ctx.URL()
	if v, present := u.Query()["created_by"]; present && (len(v) == 0 || v[0] == "") {
		return []error{&huma.ErrorDetail{Location: "query.created_by", Message: "created_by must not be empty", Value: ""}}
	}
	return nil
}

type APIKeyOutput struct {
	Body *domain.APIKey
}

type APIKeyListInput struct {
	Product       string `query:"product" doc:"Filter by product namespace"`
	ApplicationID string `query:"application_id" doc:"Filter by owning identity ID (any identity type)"`
	IdentityID    string `query:"identity_id" doc:"Filter by owning identity ID. Alias of application_id"`
	IdentityType  string `query:"identity_type" doc:"Filter by the type of the key's identity: agent, application, mcp_server or service. Shared product keys belong to the product's service identity"`
	CreatedBy     string `query:"created_by" doc:"Filter by the user a key is attributed to: its creator, or for a rotated identity key the identity's owner. Must not be empty when given"`
	State         string `query:"state" enum:"active,revoked,expired" doc:"Filter by key state (active, revoked, expired)"`
	Label         string `query:"label" doc:"Filter by identity label (key:value, e.g. env:production)"`
	Page          int    `query:"page" default:"1" doc:"Page number"`
	Limit         int    `query:"limit" default:"20" doc:"Items per page (max 100)"`
}

type APIKeyListOutput struct {
	Body struct {
		Keys  []*domain.APIKey `json:"keys"`
		Total int              `json:"total"`
		Page  int              `json:"page"`
		Limit int              `json:"limit"`
	}
}

type RevokeAPIKeyInput struct {
	ID   string `path:"id" doc:"API key UUID"`
	Body struct {
		Reason string `json:"reason,omitempty" doc:"Revocation reason"`
	}
}

type RevokeAPIKeyOutput struct {
	Body struct {
		Message string `json:"message"`
	}
}

// ── API key routes ───────────────────────────────────────────────────────────

func (a *API) registerAPIKeyRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-api-key",
		Method:        http.MethodPost,
		Path:          "/api-keys",
		Summary:       "Create a new API key",
		Tags:          []string{"API Keys"},
		DefaultStatus: http.StatusCreated,
	}, a.createAPIKeyOp)

	huma.Register(api, huma.Operation{
		OperationID: "get-api-key",
		Method:      http.MethodGet,
		Path:        "/api-keys/{id}",
		Summary:     "Get an API key by ID",
		Tags:        []string{"API Keys"},
	}, a.getAPIKeyOp)

	huma.Register(api, huma.Operation{
		OperationID: "list-api-keys",
		Method:      http.MethodGet,
		Path:        "/api-keys",
		Summary:     "List API keys for the current tenant",
		Tags:        []string{"API Keys"},
	}, a.listAPIKeysOp)

	huma.Register(api, huma.Operation{
		OperationID: "revoke-api-key",
		Method:      http.MethodPost,
		Path:        "/api-keys/{id}/revoke",
		Summary:     "Revoke an API key",
		Tags:        []string{"API Keys"},
	}, a.revokeAPIKeyOp)
}

func (a *API) createAPIKeyOp(ctx context.Context, input *CreateAPIKeyInput) (*CreateAPIKeyOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	createdBy := internalMiddleware.GetCallerName(ctx)

	resp, err := a.apiKeySvc.CreateKey(ctx, service.CreateAPIKeyRequest{
		AccountID:          tenant.AccountID,
		ProjectID:          tenant.ProjectID,
		CreatedBy:          createdBy,
		Name:               input.Body.Name,
		Description:        input.Body.Description,
		IdentityID:         input.Body.IdentityID,
		CredentialPolicyID: input.Body.CredentialPolicyID,
		Product:            input.Body.Product,
		Scopes:             input.Body.Scopes,
		Environment:        input.Body.Environment,
		ExpiresInDays:      input.Body.ExpiresInDays,
		Metadata:           input.Body.Metadata,
	})
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrReservedScopeWriteNotTrusted) {
			return nil, huma.Error403Forbidden(err.Error())
		}
		if errors.Is(err, service.ErrScopeHasWhitespace) || errors.Is(err, service.ErrKeyScopeOutsideIdentityCeiling) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		// Neither identity_id nor product supplied — the key has no identity to
		// link. A caller-side omission, so return 400 naming both fields
		// instead of a 500 from the failed UUID cast at insert time.
		if errors.Is(err, service.ErrIdentityLinkRequired) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		// Caller-supplied credential_policy_id that doesn't exist in this tenant
		// is a client error, not a server error — return 400 so the caller can
		// correct the request.
		if errors.Is(err, service.ErrPolicyNotFound) {
			return nil, huma.Error400BadRequest("credential policy not found in this tenant")
		}
		// Subset invariant violation — the requested key policy is broader
		// than the owning identity's policy. Surface the precise reason so
		// the caller knows which axis to narrow.
		if errors.Is(err, service.ErrPolicySubsetViolation) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Str("name", input.Body.Name).Msg("failed to create API key")
		return nil, huma.Error500InternalServerError("failed to create API key")
	}

	return &CreateAPIKeyOutput{Body: resp}, nil
}

func (a *API) getAPIKeyOp(ctx context.Context, input *APIKeyIDInput) (*APIKeyOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	sk, err := a.apiKeySvc.GetKey(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, huma.Error404NotFound("API key not found")
	}

	return &APIKeyOutput{Body: sk}, nil
}

func (a *API) listAPIKeysOp(ctx context.Context, input *APIKeyListInput) (*APIKeyListOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	// identity_id was silently dropped before #391, returning every key.
	ownerID := input.ApplicationID
	if input.IdentityID != "" {
		if ownerID != "" && ownerID != input.IdentityID {
			return nil, huma.Error400BadRequest("identity_id and application_id must match when both are set")
		}
		ownerID = input.IdentityID
	}
	if ownerID != "" {
		if _, err := uuid.Parse(ownerID); err != nil {
			return nil, huma.Error400BadRequest("identity_id must be a UUID")
		}
	}

	identityType := domain.IdentityType(input.IdentityType)
	if identityType != "" && !identityType.Valid() {
		return nil, huma.Error400BadRequest("identity_type must be agent, application, mcp_server or service")
	}

	page, limit := service.KeyListPage(input.Page, input.Limit)
	keys, total, err := a.apiKeySvc.ListKeys(ctx, tenant.AccountID, tenant.ProjectID, domain.APIKeyListFilter{
		IdentityID:   ownerID,
		IdentityType: identityType,
		CreatedBy:    input.CreatedBy,
		Product:      input.Product,
		State:        input.State,
		Label:        input.Label,
	}, page, limit)
	if err != nil {
		log.Error().Err(err).Msg("failed to list API keys")
		return nil, huma.Error500InternalServerError("failed to list API keys")
	}

	if keys == nil {
		keys = []*domain.APIKey{}
	}

	out := &APIKeyListOutput{}
	out.Body.Keys = keys
	out.Body.Total = total
	out.Body.Page = page
	out.Body.Limit = limit
	return out, nil
}

func (a *API) revokeAPIKeyOp(ctx context.Context, input *RevokeAPIKeyInput) (*RevokeAPIKeyOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	revokedBy := internalMiddleware.GetCallerName(ctx)

	n, err := a.apiKeySvc.RevokeKey(ctx, input.ID, tenant.AccountID, tenant.ProjectID, revokedBy, input.Body.Reason)
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		log.Error().Err(err).Str("key_id", input.ID).Msg("failed to revoke API key")
		return nil, huma.Error500InternalServerError("failed to revoke API key")
	}
	// Zero rows affected means the key either doesn't exist in this tenant
	// or is already revoked. Return 404 so cross-tenant callers see the same
	// response as hitting a truly missing key — avoids existence disclosure.
	if n == 0 {
		return nil, huma.Error404NotFound("API key not found")
	}

	out := &RevokeAPIKeyOutput{}
	out.Body.Message = "API key revoked"
	return out, nil
}
