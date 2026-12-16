package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
)

// ── OAuth Client types ──────────────────────────────────────────────────────

type CreateOAuthClientInput struct {
	Body struct {
		// Core
		ClientID    string `json:"client_id" required:"true" minLength:"1" doc:"Globally unique client identifier. Must not contain '#', which is reserved for federated client ids (<iss>#<sub>)."`
		Name        string `json:"name" required:"true" minLength:"1" doc:"Client display name"`
		Description string `json:"description,omitempty" doc:"Human-readable description"`

		// Classification
		Confidential            bool   `json:"confidential,omitempty" doc:"If true, generates a client_secret for M2M flows"`
		TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty" doc:"Auth method: none, client_secret_basic, client_secret_post, private_key_jwt"`

		// OAuth configuration
		GrantTypes   []string `json:"grant_types,omitempty" doc:"Permitted OAuth grant types"`
		Scopes       []string `json:"scopes,omitempty" doc:"Permitted OAuth scopes"`
		RedirectURIs []string `json:"redirect_uris,omitempty" doc:"Allowed redirect URIs (required for authorization_code clients)"`

		// Token lifetime (0 = server default)
		AccessTokenTTL  int `json:"access_token_ttl,omitempty" doc:"Access token lifetime in seconds"`
		RefreshTokenTTL int `json:"refresh_token_ttl,omitempty" doc:"Refresh token lifetime in seconds"`

		// Key material (for private_key_jwt)
		JWKSURI string          `json:"jwks_uri,omitempty" doc:"URL to client's public JWK Set"`
		JWKS    json.RawMessage `json:"jwks,omitempty" doc:"Inline JWK Set (when no URI available)"`

		// Software identity (RFC 7591)
		SoftwareID      string `json:"software_id,omitempty" doc:"Identifies the client software"`
		SoftwareVersion string `json:"software_version,omitempty" doc:"Client software version"`

		// Ownership
		Contacts []string `json:"contacts,omitempty" doc:"Email addresses of responsible parties"`

		// Extensibility
		Metadata json.RawMessage `json:"metadata,omitempty" doc:"Arbitrary JSON metadata"`

		// IdentityID optionally binds this client to an agent identity.
		// When set, authorization_code and refresh_token grants gate token
		// issuance on the linked identity's status + expires_at, and the
		// link decides the identity AND tenant that client_credentials and
		// ID-JAG tokens are minted for (a request naming another tenant is
		// refused). The identity must exist in the caller's tenant
		// (validated below).
		IdentityID string `json:"identity_id,omitempty" doc:"Optional identity UUID to bind this client to. Gates authorization_code and refresh_token grants on the linked identity's status and expires_at, and decides the identity and tenant (account_id/project_id) that client_credentials and ID-JAG tokens are minted for: such a request may omit account_id/project_id, and one that names a different tenant is refused"`

		// CIBA (OpenID CIBA Core 1.0) — registered callback for ping/push notifications.
		// Must be HTTPS. Empty when the client only uses polling mode.
		ClientNotificationEndpoint string `json:"client_notification_endpoint,omitempty" doc:"HTTPS callback URL for CIBA ping/push mode"`
		// CIBA token delivery mode: poll (default), ping, or push. ping/push
		// require client_notification_endpoint.
		BackchannelTokenDeliveryMode string `json:"backchannel_token_delivery_mode,omitempty" enum:"poll,ping,push" doc:"CIBA token delivery mode"`
	}
}

type OAuthClientCreatedOutput struct {
	Body struct {
		Client       *domain.OAuthClient `json:"client"`
		ClientSecret string              `json:"client_secret" doc:"Save now — will not be shown again"`
		Note         string              `json:"note"`
	}
}

type OAuthClientIDInput struct {
	ID string `path:"id" doc:"OAuth client UUID"`
}

type OAuthClientOutput struct {
	Body *domain.OAuthClient
}

type OAuthClientListOutput struct {
	Body struct {
		Clients []*domain.OAuthClient `json:"clients"`
		Total   int                   `json:"total"`
	}
}

type DeleteOAuthClientOutput struct {
	Body struct {
		Deleted bool   `json:"deleted"`
		ID      string `json:"id"`
	}
}

// ── OAuth Client routes ─────────────────────────────────────────────────────

func (a *API) registerOAuthClientRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-oauth-client",
		Method:        http.MethodPost,
		Path:          "/oauth/clients",
		Summary:       "Register an OAuth2 client",
		Tags:          []string{"OAuth Clients"},
		DefaultStatus: http.StatusCreated,
	}, a.createOAuthClientOp)

	huma.Register(api, huma.Operation{
		OperationID: "get-oauth-client",
		Method:      http.MethodGet,
		Path:        "/oauth/clients/{id}",
		Summary:     "Get an OAuth2 client by ID",
		Tags:        []string{"OAuth Clients"},
	}, a.getOAuthClientOp)

	huma.Register(api, huma.Operation{
		OperationID: "list-oauth-clients",
		Method:      http.MethodGet,
		Path:        "/oauth/clients",
		Summary:     "List all registered OAuth2 clients",
		Tags:        []string{"OAuth Clients"},
	}, a.listOAuthClientsOp)

	huma.Register(api, huma.Operation{
		OperationID: "rotate-oauth-client-secret",
		Method:      http.MethodPost,
		Path:        "/oauth/clients/{id}/rotate-secret",
		Summary:     "Rotate an OAuth2 client secret",
		Tags:        []string{"OAuth Clients"},
	}, a.rotateOAuthClientSecretOp)

	huma.Register(api, huma.Operation{
		OperationID: "delete-oauth-client",
		Method:      http.MethodDelete,
		Path:        "/oauth/clients/{id}",
		Summary:     "Delete an OAuth2 client",
		Tags:        []string{"OAuth Clients"},
	}, a.deleteOAuthClientOp)
}

func (a *API) createOAuthClientOp(ctx context.Context, input *CreateOAuthClientInput) (*OAuthClientCreatedOutput, error) {
	// Tenant-scoped IDOR guard on identity_id: a caller who tries to bind
	// the new client to an identity outside their tenant gets a 400 with
	// "not found in this tenant" — same response shape we use for any
	// caller-supplied foreign reference. Performed at the handler
	// boundary so the service layer stays tenant-agnostic. The insert then
	// locks the identity in this tenant again (linkAccount, linkProject), so
	// a move to another project between the check and the insert refuses it.
	var linkAccount, linkProject string
	if input.Body.IdentityID != "" {
		tenant, terr := internalMiddleware.GetTenant(ctx)
		if terr != nil {
			return nil, huma.Error401Unauthorized("missing tenant context")
		}
		linkAccount, linkProject = tenant.AccountID, tenant.ProjectID
		bound, err := a.identitySvc.GetIdentity(ctx, input.Body.IdentityID, tenant.AccountID, tenant.ProjectID)
		if err == nil {
			// A client bound to an approval channel is a credential for it.
			if err := a.identitySvc.RequireTrustedCredentialWrite(ctx, bound); err != nil {
				return nil, oauthClientWriteError(err)
			}
		}
		if err != nil {
			// Distinguish caller-fixable not-found-in-tenant (400) from
			// transient DB errors (500). The repo wraps sql.ErrNoRows in
			// its "failed to get identity" string, so unwrap to get the
			// underlying sentinel.
			if errors.Is(err, sql.ErrNoRows) {
				return nil, huma.Error400BadRequest("identity_id not found in this tenant")
			}
			log.Error().Err(err).Str("identity_id", input.Body.IdentityID).Msg("identity lookup failed during oauth client create")
			return nil, huma.Error500InternalServerError("failed to validate identity_id")
		}
	}

	// client_credentials resolves the identity whose external_id equals the
	// client_id, so a client named after an approval channel in the caller's
	// tenant is a credential for it. Only the caller's tenant is checked
	// here.
	if tenant, terr := internalMiddleware.GetTenant(ctx); terr == nil && input.Body.ClientID != "" {
		named, err := a.identitySvc.GetIdentityByExternalID(ctx, input.Body.ClientID, tenant.AccountID, tenant.ProjectID)
		if err == nil {
			if err := a.identitySvc.RequireTrustedCredentialWrite(ctx, named); err != nil {
				return nil, oauthClientWriteError(err)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			log.Error().Err(err).Msg("identity lookup failed during oauth client create")
			return nil, huma.Error500InternalServerError("failed to validate client_id")
		}
	}

	client, plainSecret, err := a.oauthClientSvc.RegisterClient(ctx, service.RegisterClientRequest{
		ClientID:                     input.Body.ClientID,
		Name:                         input.Body.Name,
		Description:                  input.Body.Description,
		Confidential:                 input.Body.Confidential,
		TokenEndpointAuthMethod:      input.Body.TokenEndpointAuthMethod,
		GrantTypes:                   input.Body.GrantTypes,
		Scopes:                       input.Body.Scopes,
		RedirectURIs:                 input.Body.RedirectURIs,
		AccessTokenTTL:               input.Body.AccessTokenTTL,
		RefreshTokenTTL:              input.Body.RefreshTokenTTL,
		JWKSURI:                      input.Body.JWKSURI,
		JWKS:                         input.Body.JWKS,
		SoftwareID:                   input.Body.SoftwareID,
		SoftwareVersion:              input.Body.SoftwareVersion,
		Contacts:                     input.Body.Contacts,
		Metadata:                     input.Body.Metadata,
		IdentityID:                   input.Body.IdentityID,
		IdentityAccountID:            linkAccount,
		IdentityProjectID:            linkProject,
		ClientNotificationEndpoint:   input.Body.ClientNotificationEndpoint,
		BackchannelTokenDeliveryMode: input.Body.BackchannelTokenDeliveryMode,
	})
	if err != nil {
		if errors.Is(err, service.ErrOAuthClientAlreadyExists) {
			return nil, huma.Error409Conflict("oauth client with this client_id already exists")
		}
		if errors.Is(err, service.ErrLinkedIdentityNotInTenant) {
			return nil, huma.Error400BadRequest("identity_id not found in this tenant")
		}
		// Caller's metadata is bad — a 400 carrying the reason, not a 500 that
		// blames the server and hides the actionable message in a log line.
		if errors.Is(err, service.ErrInvalidClientMetadata) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Msg("failed to register oauth client")
		return nil, huma.Error500InternalServerError("failed to register oauth client")
	}

	out := &OAuthClientCreatedOutput{}
	out.Body.Client = client
	if input.Body.Confidential {
		out.Body.ClientSecret = plainSecret
		out.Body.Note = "Save client_secret now — it will not be shown again."
	} else {
		out.Body.Note = "Public PKCE client registered — no client_secret (use PKCE code_challenge instead)."
	}
	return out, nil
}

func (a *API) getOAuthClientOp(ctx context.Context, input *OAuthClientIDInput) (*OAuthClientOutput, error) {
	client, err := a.tenantScopedClient(ctx, input.ID)
	if err != nil {
		if errors.Is(err, service.ErrOAuthClientNotFound) {
			return nil, huma.Error404NotFound("oauth client not found")
		}
		log.Error().Err(err).Str("client_id", input.ID).Msg("failed to get oauth client")
		return nil, huma.Error500InternalServerError("failed to get oauth client")
	}

	return &OAuthClientOutput{Body: client}, nil
}

func (a *API) listOAuthClientsOp(ctx context.Context, _ *struct{}) (*OAuthClientListOutput, error) {
	clients, err := a.oauthClientSvc.ListClients(ctx)
	if err != nil {
		log.Error().Err(err).Msg("failed to list oauth clients")
		return nil, huma.Error500InternalServerError("failed to list oauth clients")
	}

	clients, err = a.filterClientsToTenant(ctx, clients)
	if err != nil {
		log.Error().Err(err).Msg("failed to scope oauth clients to tenant")
		return nil, huma.Error500InternalServerError("failed to list oauth clients")
	}
	if clients == nil {
		clients = []*domain.OAuthClient{}
	}
	out := &OAuthClientListOutput{}
	out.Body.Clients = clients
	out.Body.Total = len(clients)
	return out, nil
}

func (a *API) rotateOAuthClientSecretOp(ctx context.Context, input *OAuthClientIDInput) (*OAuthClientCreatedOutput, error) {
	if _, err := a.tenantScopedClient(ctx, input.ID); err != nil {
		if errors.Is(err, service.ErrOAuthClientNotFound) {
			return nil, huma.Error404NotFound("oauth client not found")
		}
		log.Error().Err(err).Str("client_id", input.ID).Msg("failed to get oauth client")
		return nil, huma.Error500InternalServerError("failed to rotate secret")
	}
	client, plainSecret, err := a.oauthClientSvc.RotateSecret(ctx, input.ID)
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrOAuthClientNotFound) {
			return nil, huma.Error404NotFound("oauth client not found")
		}
		if errors.Is(err, service.ErrOAuthClientConflict) {
			// Re-keyed or rotated concurrently; nothing was written.
			return nil, huma.Error409Conflict("oauth client changed concurrently; read it again and retry")
		}
		log.Error().Err(err).Str("client_id", input.ID).Msg("failed to rotate oauth client secret")
		return nil, huma.Error500InternalServerError("failed to rotate secret")
	}

	out := &OAuthClientCreatedOutput{}
	out.Body.Client = client
	out.Body.ClientSecret = plainSecret
	out.Body.Note = "Save client_secret now — it will not be shown again."
	return out, nil
}

func (a *API) deleteOAuthClientOp(ctx context.Context, input *OAuthClientIDInput) (*DeleteOAuthClientOutput, error) {
	// Deleting a client that does not exist answers 200 without doing anything.
	// A client hidden from the caller's tenant is answered the same way, so a
	// tenant cannot tell "not yours" from "not there", and is left untouched.
	_, err := a.tenantScopedClient(ctx, input.ID)
	switch {
	case errors.Is(err, service.ErrOAuthClientNotFound):
		out := &DeleteOAuthClientOutput{}
		out.Body.Deleted = true
		out.Body.ID = input.ID
		return out, nil
	case err != nil:
		log.Error().Err(err).Str("client_id", input.ID).Msg("failed to get oauth client")
		return nil, huma.Error500InternalServerError("failed to delete oauth client")
	}
	if err := a.oauthClientSvc.DeleteClient(ctx, input.ID); err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		log.Error().Err(err).Str("client_id", input.ID).Msg("failed to delete oauth client")
		return nil, huma.Error500InternalServerError("failed to delete oauth client")
	}

	out := &DeleteOAuthClientOutput{}
	out.Body.Deleted = true
	out.Body.ID = input.ID
	return out, nil
}

// oauthClientWriteError maps a refused approval-channel write to 403 and any
// other failure of the check to 500.
func oauthClientWriteError(err error) error {
	if herr := approvalChannelWriteError(err); herr != nil {
		return herr
	}
	log.Error().Err(err).Msg("approval-channel check failed during oauth client create")
	return huma.Error500InternalServerError("failed to validate the client's identity")
}

// Clients are global: an oauth_clients row has no tenant columns. A client
// linked to an identity (identity_id) takes that identity's tenant, though,
// and that link decides which tenant client_credentials and ID-JAG tokens are
// minted into, so the admin routes must not let one tenant act on a client
// linked into another.
//
// The rule: a caller with a tenant in context sees a client only when its
// linked identity is in that tenant. An unlinked client belongs to no tenant;
// it is the operator's, so only a caller with no tenant in context (the
// operator, or a trusted internal service) sees, rotates or deletes it, and
// that caller sees every client, as before.

// tenantScopedClient loads a client by UUID and returns
// service.ErrOAuthClientNotFound for one the caller's tenant may not see, so
// tenants cannot probe each other's clients.
func (a *API) tenantScopedClient(ctx context.Context, id string) (*domain.OAuthClient, error) {
	client, err := a.oauthClientSvc.GetClient(ctx, id)
	if err != nil {
		return nil, err
	}
	tenant, terr := internalMiddleware.GetTenant(ctx)
	if terr != nil {
		return client, nil
	}
	// An unlinked client belongs to no tenant: it is the operator's (a seeded
	// first-party client, say), so a caller acting for a tenant may not read,
	// rotate or delete it.
	if client.IdentityID == nil {
		// Logged because a deployment that sends tenant headers on every
		// admin call stops reaching its unlinked clients on upgrade, and the
		// 404 alone does not say why.
		log.Info().Str("client_id", client.ClientID).Str("account_id", tenant.AccountID).
			Msg("oauth client hidden from a tenant-scoped caller: it is unlinked; manage it without X-Account-ID/X-Project-ID")
		return nil, service.ErrOAuthClientNotFound
	}
	if _, err := a.identitySvc.GetIdentity(ctx, *client.IdentityID, tenant.AccountID, tenant.ProjectID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, service.ErrOAuthClientNotFound
		}
		return nil, err
	}
	return client, nil
}

// filterClientsToTenant drops the clients tenantScopedClient would hide,
// unlinked ones included, using one identity lookup for the whole list.
func (a *API) filterClientsToTenant(ctx context.Context, clients []*domain.OAuthClient) ([]*domain.OAuthClient, error) {
	tenant, terr := internalMiddleware.GetTenant(ctx)
	if terr != nil {
		return clients, nil
	}
	var linked []string
	for _, c := range clients {
		if c.IdentityID != nil {
			linked = append(linked, *c.IdentityID)
		}
	}
	if len(linked) == 0 {
		return []*domain.OAuthClient{}, nil
	}
	identities, err := a.identitySvc.GetIdentitiesByIDs(ctx, linked, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, err
	}
	inTenant := make(map[string]struct{}, len(identities))
	for _, id := range identities {
		inTenant[id.ID] = struct{}{}
	}
	visible := make([]*domain.OAuthClient, 0, len(clients))
	for _, c := range clients {
		if c.IdentityID == nil {
			continue
		}
		if _, ok := inTenant[*c.IdentityID]; !ok {
			continue
		}
		visible = append(visible, c)
	}
	return visible, nil
}
