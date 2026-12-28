package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// approvalChannelWriteError maps a write refused for lacking a trusted
// approval-channel context to 403, or returns nil for any other error.
func approvalChannelWriteError(err error) error {
	if errors.Is(err, service.ErrApprovalChannelWriteNotTrusted) {
		return huma.Error403Forbidden(err.Error())
	}
	return nil
}

// callerIdentity returns the identity the embedder's admin authentication
// marked this request as made by (zeroid.WithCallerIdentity), or nil. It is
// the only source of a new identity's parent: never the body or a header.
func callerIdentity(ctx context.Context) *service.CallerIdentity {
	if c, ok := service.CallerIdentityFromContext(ctx); ok {
		return &c
	}
	return nil
}

// refuseCallerIdentity refuses, with 403, a request marked as made by a
// registered identity on a route that is the deployer's alone: discovery
// ingest and its source maintenance write identities no identity registered,
// so no calling identity may reach them (docs/identity-tree.md).
func refuseCallerIdentity(ctx context.Context) error {
	if callerIdentity(ctx) != nil {
		return huma.Error403Forbidden(service.ErrParentIdentityRefused.Error() + ": this route is not open to a calling identity")
	}
	return nil
}

// treeWriteError maps the registration-tree refusals: a registration or
// change the calling identity may not make, or an owner change outside the
// trusted path (403); a tree limit, an activation below an inactive
// identity or while a cascade is pending, or a write that raced a status
// change (409); and a deactivation that did not reach every identity below
// the target (500, with a message that says the request can be repeated).
// It returns nil for any other error.
func treeWriteError(err error) error {
	switch {
	case errors.Is(err, service.ErrParentIdentityRefused), errors.Is(err, service.ErrOwnerWriteNotTrusted):
		return huma.Error403Forbidden(err.Error())
	case errors.Is(err, service.ErrIdentityTreeLimit), errors.Is(err, service.ErrAncestorNotActive),
		errors.Is(err, service.ErrCascadeStillPending), errors.Is(err, service.ErrIdentityChanged):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, service.ErrCascadeIncomplete):
		log.Error().Err(err).Msg("identity deactivation did not reach every identity below it")
		return huma.Error500InternalServerError("the identity was deactivated, but not every identity it registered was; repeat the request to finish")
	}
	return nil
}

// mapErr converts service-layer errors to huma errors with proper HTTP status codes.
// Internal details are logged server-side; only generic messages are returned to clients.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if herr := approvalChannelWriteError(err); herr != nil {
		return herr
	}
	if herr := treeWriteError(err); herr != nil {
		return herr
	}
	// A refusal with a stable code (409 external_id_taken, say) keeps it.
	if herr := moveProblemFrom(err); herr != nil {
		return herr
	}
	// Typed sentinels first. Service-layer callers wrap with these so
	// callers see a 400 instead of a 500 on caller-fixable states.
	if errors.Is(err, domain.ErrIdentityExpired) || errors.Is(err, domain.ErrIdentityNotUsable) {
		return huma.Error400BadRequest(err.Error())
	}
	// Malformed owner/account on the owner-scoped destructive paths: a 400
	// tells the SCIM outbox worker the event is a data bug to surface, not a
	// transient fault to retry forever.
	if errors.Is(err, service.ErrInvalidOwnerArgument) {
		return huma.Error400BadRequest(err.Error())
	}
	// Caller-fixable field validation (e.g. an unsupported public_key_pem on
	// PATCH /agents/registry/{id}). Checked before the substring fallbacks so a
	// reason that happens to contain "not found" cannot turn it into a 404.
	if errors.Is(err, service.ErrInvalidIdentityField) {
		return huma.Error400BadRequest(err.Error())
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "no rows in result set"), strings.Contains(msg, "not found"):
		return huma.Error404NotFound("resource not found")
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "duplicate"):
		return huma.Error409Conflict("resource already exists")
	case strings.Contains(msg, "invalid status transition"):
		return huma.Error400BadRequest("invalid status transition")
	default:
		log.Error().Err(err).Msg("unexpected agent service error")
		return huma.Error500InternalServerError("internal server error")
	}
}

// ── Agent registration types ─────────────────────────────────────────────────

type RegisterAgentInput struct {
	Body struct {
		Name                     string          `json:"name" required:"true" minLength:"1" doc:"Human-readable name"`
		ExternalID               string          `json:"external_id" required:"true" minLength:"1" doc:"Unique identifier within this project"`
		IdentityType             string          `json:"identity_type,omitempty" enum:"agent,application,mcp_server,service" doc:"Identity type (defaults to agent)"`
		SubType                  string          `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy,evaluator,chatbot,assistant,api_service,custom,code_agent,approval_channel" doc:"Operational role. approval_channel (identity_type service only) marks a CIBA approval channel."`
		TrustLevel               string          `json:"trust_level,omitempty" enum:"unverified,verified_third_party,first_party" doc:"Trust level (defaults to unverified). When the request is authenticated as an identity, the agent is its child and may not be above the parent's trust level."`
		Framework                string          `json:"framework,omitempty" doc:"Agent framework (e.g. langchain, autogen, crewai)"`
		Version                  string          `json:"version,omitempty" doc:"Agent version string"`
		Publisher                string          `json:"publisher,omitempty" doc:"Agent publisher or organization"`
		Description              string          `json:"description,omitempty" doc:"Human-readable description"`
		Capabilities             json.RawMessage `json:"capabilities,omitempty" doc:"JSON array of capabilities"`
		Labels                   json.RawMessage `json:"labels,omitempty" doc:"JSON object of key-value labels"`
		Metadata                 json.RawMessage `json:"metadata,omitempty" doc:"JSON object of opaque product-specific metadata"`
		AllowedScopes            []string        `json:"allowed_scopes,omitempty" doc:"The identity's absolute scope ceiling: no token for this identity carries a scope outside it. Credential policies narrow within it. Empty places no ceiling. When the request is authenticated as an identity, the agent is its child: empty takes the scopes both the parent's ceiling and the calling token hold, which may be none, every scope must be within them, and a child's empty allowed_scopes means it holds no scope."`
		CreatedBy                string          `json:"created_by,omitempty" doc:"User ID of the creator, who becomes the owner. Ignored when the request is authenticated as an identity: the agent is its child and takes the parent's owner."`
		PublicKeyPEM             string          `json:"public_key_pem,omitempty" doc:"PEM-encoded SPKI public key for JWT bearer and token_exchange grants: EC P-256 (ES256), EC P-384 (ES384), RSA of 3072 bits or more (RS256), ML-DSA-65 or ML-DSA-87"`
		CredentialPolicyID       string          `json:"credential_policy_id,omitempty" doc:"Identity policy — authority ceiling. Also governs the auto-created API key, which follows the identity's current policy. Defaults to the tenant default policy, or, when the request is authenticated as an identity, to that parent identity's policy."`
		APIKeyCredentialPolicyID string          `json:"api_key_credential_policy_id,omitempty" doc:"Optional narrower policy of the auto-created API key's own. Must be a subset of the identity policy (scopes, TTL, grant types, delegation depth, trust level, attestation); the key is held to both. When empty, the key stores no policy and follows the identity's current policy."`
		// ExpiresAt time-bounds the grant of authority and propagates to the
		// auto-created API key. RFC3339. Omit for no expiry.
		ExpiresAt *time.Time `json:"expires_at,omitempty" doc:"RFC3339 timestamp after which the agent and its bootstrap API key are auto-deactivated"`
		// Fields injected by management API from trusted headers (overridden server-side):
		AccountID string `json:"account_id,omitempty"`
		ProjectID string `json:"project_id,omitempty"`
	}
}

type RegisterAgentOutput struct {
	Body *service.AgentRegistrationResponse
}

type GetAgentInput struct {
	ID string `path:"id" doc:"Agent identity UUID"`
}

type GetAgentOutput struct {
	Body *service.AgentResponse
}

// splitCSV expands comma-separated values in a []string slice so callers can
// use either ?status=a,b or ?status=a&status=b.
//
// This only holds if the query tag carries `explode`. huma disables explode by
// default for query params, and its non-explode slice path reads
// strings.Split(ctx.Query(name), ",") — ctx.Query returns the FIRST occurrence
// only, so a repeated ?status=a&status=b silently binds to just ["a"] before
// this function ever sees it. Every multi-value filter below is therefore
// tagged `,explode`, which makes huma collect all occurrences and leaves the
// comma form to splitCSV. Both spellings then reach the repo intact.
func splitCSV(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// metadataTermFilter validates the repeated metadata_any / metadata_none
// key:value list filters. Values are taken as sent (no comma splitting, unlike
// splitCSV): an IdP group name or id may legitimately contain a comma.
func metadataTermFilter(anyRaw, noneRaw []string) (domain.MetadataTermFilter, error) {
	var f domain.MetadataTermFilter
	var err error
	if f.Any, err = domain.ParseMetadataTerms("metadata_any", anyRaw); err != nil {
		return f, metadataTermProblem("metadata_any", err)
	}
	if f.None, err = domain.ParseMetadataTerms("metadata_none", noneRaw); err != nil {
		return f, metadataTermProblem("metadata_none", err)
	}
	return f, nil
}

// metadataTermProblem is the coded problem shape of the inbox routes, so a
// caller can branch on body.code rather than parse the detail text.
func metadataTermProblem(param string, err error) error {
	code := "invalid_" + param
	if errors.Is(err, domain.ErrTooManyMetadataTerms) {
		code = "too_many_" + param + "_values"
	}
	return &moveProblem{Status: http.StatusBadRequest, Title: http.StatusText(http.StatusBadRequest), Detail: err.Error(), Code: code}
}

// parentFilter validates a parent_identity_id list filter and returns it in
// canonical form. Anything but an identity id would otherwise reach the uuid
// column and fail as a 500.
func parentFilter(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return "", huma.Error400BadRequest("invalid parent_identity_id filter: must be an identity id (UUID)")
	}
	return id.String(), nil
}

// listParentFilter is the parent_identity_id filter a registry list applies.
// A request made by a calling identity (zeroid.WithCallerIdentity) lists only
// the identities that identity registered: with no filter it gets its own
// children, and a filter naming any other parent is refused with 403, never
// widened. Every other request keeps the filter it sent.
func (a *API) listParentFilter(ctx context.Context, accountID, projectID, raw string) (string, error) {
	parentID, herr := parentFilter(raw)
	if herr != nil {
		return "", herr
	}
	caller := callerIdentity(ctx)
	if caller == nil {
		return parentID, nil
	}
	self, err := a.identitySvc.CallerIdentityID(ctx, *caller, accountID, projectID)
	if err != nil {
		if herr := treeWriteError(err); herr != nil {
			return "", herr
		}
		return "", mapErr(err)
	}
	if parentID != "" && parentID != self {
		return "", huma.Error403Forbidden(service.ErrParentIdentityRefused.Error() + ": a calling identity lists only the identities it registered")
	}
	return self, nil
}

// callerMayRead reports whether a read of one identity may proceed. An
// unmarked request always may; a request marked with a calling identity only
// for an identity that caller registered (its direct child, under an active
// chain). Callers answer false with a 404, as if the identity did not exist.
// The caller is first resolved as a list resolves it, so a caller the list
// refuses (inactive, or presenting a revoked key) is refused here too. The
// error is a 500 for a parent check that could not run.
func (a *API) callerMayRead(ctx context.Context, identityID, accountID, projectID string) (bool, error) {
	caller := callerIdentity(ctx)
	if caller == nil {
		return true, nil
	}
	if _, err := a.identitySvc.CallerIdentityID(ctx, *caller, accountID, projectID); err != nil {
		if herr := treeWriteError(err); herr != nil {
			return false, herr
		}
		return false, mapErr(err)
	}
	ok, err := a.identitySvc.IsRegisteredBy(ctx, identityID, *caller, accountID, projectID)
	if err != nil {
		log.Error().Err(err).Str("identity_id", identityID).Msg("calling identity read: parent check failed")
		return false, huma.Error500InternalServerError("cannot verify the identity's parent")
	}
	return ok, nil
}

type ListAgentsInput struct {
	AgentType      string   `query:"agent_type" doc:"Filter by agent type"`
	IdentityType   []string `query:"identity_type,explode" doc:"Filter by identity type. Repeat or comma-separate for multiple (e.g. agent,application)."`
	Label          string   `query:"label" doc:"Filter by label (key:value, e.g. product:guardrails)"`
	TrustLevel     []string `query:"trust_level,explode" doc:"Filter by trust level. Repeat or comma-separate for multiple."`
	IsActive       string   `query:"is_active" doc:"Filter by active status"`
	Search         string   `query:"search" doc:"Search by name or external_id"`
	Metadata       string   `query:"metadata" doc:"Filter by metadata: \"key\" (key present) or \"key:value\" (containment), e.g. redteam_target"`
	MetadataAny    []string `query:"metadata_any,explode" doc:"Any-of metadata filter. Repeat as metadata_any=key:value (not comma-separated: a value may contain commas). Keeps identities where, for at least one term, metadata[key] is the string value or an array containing it. Terms are OR'ed together; the group is AND'ed with every other filter. At most 1000 terms (400 too_many_metadata_any_values); a term without a non-empty key and value, or with invalid UTF-8 or a NUL byte, is 400 invalid_metadata_any."`
	MetadataNone   []string `query:"metadata_none,explode" doc:"None-of metadata filter. Repeat as metadata_none=key:value. Drops identities where, for any term, metadata[key] is the string value or an array containing it (same matching as metadata_any). AND'ed with every other filter, metadata_any included. At most 1000 terms (400 too_many_metadata_none_values); a term without a non-empty key and value, or with invalid UTF-8 or a NUL byte, is 400 invalid_metadata_none."`
	IdentityClass  string   `query:"identity_class" doc:"Filter by identity class: \"custom\" (user-created) or \"code_agent\" (auto-registered by hooks)"`
	Origin         string   `query:"origin" doc:"Filter by provenance: an exact ecosystem (e.g. okta) or \"external\" for any discovered (non-native) identity"`
	Status         []string `query:"status,explode" doc:"Filter by lifecycle status. Repeat or comma-separate for multiple."`
	OwnerUserID    string   `query:"owner_user_id" doc:"Filter by owner user ID"`
	Ownerless      string   `query:"ownerless" doc:"Filter for identities with no owner (true or false)"`
	ParentID       string   `query:"parent_identity_id" doc:"Filter to the identities registered by this identity (its direct children)"`
	Limit          int      `query:"limit" default:"20" doc:"Items per page (max 100)"`
	Offset         int      `query:"offset" default:"0" doc:"Offset for pagination"`
	IncludeParents bool     `query:"include_parents" doc:"Also return, in \"parents\", the parent agents of any sub-agents on this page whose parent is not itself on the page, so a paginated caller can nest them. Context only: not counted in total/limit/offset."`
}

type ListAgentsOutput struct {
	Body *service.AgentListResponse
}

type AgentFacetsOutput struct {
	Body *postgres.IdentityFacets
}

type UpdateAgentInput struct {
	ID   string `path:"id" doc:"Agent identity UUID"`
	Body struct {
		Name         *string         `json:"name,omitempty" doc:"Human-readable name"`
		SubType      *string         `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy" doc:"Agent role"`
		TrustLevel   *string         `json:"trust_level,omitempty" enum:"unverified,verified_third_party,first_party" doc:"Trust level. An agent registered by another identity cannot be raised above its parent's."`
		Framework    *string         `json:"framework,omitempty" doc:"Framework"`
		Version      *string         `json:"version,omitempty" doc:"Version"`
		Publisher    *string         `json:"publisher,omitempty" doc:"Publisher"`
		Description  *string         `json:"description,omitempty" doc:"Description"`
		Capabilities json.RawMessage `json:"capabilities,omitempty" doc:"Capabilities"`
		Labels       json.RawMessage `json:"labels,omitempty" doc:"Key-value labels"`
		Metadata     json.RawMessage `json:"metadata,omitempty" doc:"Product-specific metadata"`
		Status       *string         `json:"status,omitempty" enum:"active,suspended,deactivated" doc:"Identity status"`
		UpdatedBy    string          `json:"updated_by,omitempty" doc:"User ID of the updater"`
		// PublicKeyPEM force-sets the actor-assertion key without proof-of-
		// possession — the admin recovery path. This route is secret-gated
		// (management API), so admin authority is the authorization. Agents
		// rotate their own key via POST /agents/self/public-key with proofs.
		PublicKeyPEM *string `json:"public_key_pem,omitempty" doc:"Force-set the agent's actor-assertion public key, a PEM-encoded SPKI key, EC P-256 (ES256), EC P-384 (ES384), RSA of 3072 bits or more (RS256), ML-DSA-65 or ML-DSA-87, (admin recovery; no proof-of-possession). Empty leaves the key unchanged."`
	}
}

type AgentActionInput struct {
	ID string `path:"id" doc:"Agent identity UUID"`
}

type AgentActionOutput struct {
	Body *service.AgentResponse
}

type RotateKeyOutput struct {
	Body *service.AgentRegistrationResponse
}

// ── Agent routes ─────────────────────────────────────────────────────────────

func (a *API) registerAgentRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "register-agent",
		Method:        http.MethodPost,
		Path:          "/agents/register",
		Summary:       "Register a new agent (creates identity + API key atomically)",
		Tags:          []string{"Agents"},
		DefaultStatus: http.StatusCreated,
	}, a.registerAgentOp)

	huma.Register(api, huma.Operation{
		OperationID: "get-agent",
		Method:      http.MethodGet,
		Path:        "/agents/registry/{id}",
		Summary:     "Get an agent by identity ID",
		Tags:        []string{"Agents"},
	}, a.getAgentOp)

	huma.Register(api, huma.Operation{
		OperationID: "list-agents",
		Method:      http.MethodGet,
		Path:        "/agents/registry",
		Summary:     "List agents for the current tenant",
		Tags:        []string{"Agents"},
	}, a.listAgentsOp)

	huma.Register(api, huma.Operation{
		OperationID: "agent-facets",
		Method:      http.MethodGet,
		Path:        "/agents/registry/facets",
		Summary:     "Get aggregated filter counts for identity dimensions",
		Tags:        []string{"Agents"},
	}, a.agentFacetsOp)

	huma.Register(api, huma.Operation{
		OperationID: "update-agent",
		Method:      http.MethodPatch,
		Path:        "/agents/registry/{id}",
		Summary:     "Update mutable fields of an agent",
		Tags:        []string{"Agents"},
	}, a.updateAgentOp)

	huma.Register(api, huma.Operation{
		OperationID:   "delete-agent",
		Method:        http.MethodDelete,
		Path:          "/agents/registry/{id}",
		Summary:       "Deactivate an agent (soft delete) and revoke its keys",
		Description:   "Every identity registered below the agent is deactivated too, with the same key and credential revocation.",
		Tags:          []string{"Agents"},
		DefaultStatus: http.StatusOK,
	}, a.deleteAgentOp)

	huma.Register(api, huma.Operation{
		OperationID: "activate-agent",
		Method:      http.MethodPost,
		Path:        "/agents/registry/{id}/activate",
		Summary:     "Activate a previously deactivated agent",
		Tags:        []string{"Agents"},
	}, a.activateAgentOp)

	huma.Register(api, huma.Operation{
		OperationID: "deactivate-agent",
		Method:      http.MethodPost,
		Path:        "/agents/registry/{id}/deactivate",
		Summary:     "Deactivate an agent without deleting it",
		Description: "Every identity registered below the agent is deactivated too, with the same key and credential revocation. Reactivating the agent does not reactivate them.",
		Tags:        []string{"Agents"},
	}, a.deactivateAgentOp)

	huma.Register(api, huma.Operation{
		OperationID: "rotate-agent-key",
		Method:      http.MethodPost,
		Path:        "/agents/registry/{id}/rotate-key",
		Summary:     "Rotate an agent's API key (revokes old, issues new)",
		Tags:        []string{"Agents"},
	}, a.rotateAgentKeyOp)
}

// registerAgentSelfServiceRoute registers the agent self-service actor-key
// endpoint. It MUST be mounted on the public router behind AgentAuthMiddleware
// (not the secret-gated admin group) so an agent can reach it directly with its
// own access token. The identity is taken from the validated token claims, never
// from the path — an agent can only set its own key.
func (a *API) registerAgentSelfServiceRoute(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "set-own-public-key",
		Method:      http.MethodPost,
		Path:        "/agents/self/public-key",
		Summary:     "Enroll or rotate the calling agent's actor-assertion public key",
		Tags:        []string{"Agents"},
	}, a.setOwnPublicKeyOp)
}

// SetOwnPublicKeyInput is the body for POST /agents/self/public-key. The target
// identity is the authenticated caller (from its access token), so there is no
// id in the path or body.
type SetOwnPublicKeyInput struct {
	Body struct {
		NewPublicKeyPEM string `json:"new_public_key_pem" required:"true" minLength:"1" doc:"SPKI public key (PEM) to enroll or rotate to: EC P-256 (ES256), EC P-384 (ES384), RSA of 3072 bits or more (RS256), ML-DSA-65 or ML-DSA-87."`
		NewKeyProof     string `json:"new_key_proof" required:"true" minLength:"1" doc:"Compact JWS signed by the NEW key with that key's algorithm (ES256, ES384 or RS256), proving control of it. Claims: aud=<issuer>/agents/self/public-key, sub=<caller WIMSE URI>, plus jti, iat, exp (lifetime <= 2m)."`
		CurrentKeyProof string `json:"current_key_proof,omitempty" doc:"Required only when rotating an already-enrolled key: compact JWS signed by the CURRENT key with that key's algorithm, same claims plus nkt=base64url(SHA-256(new SPKI DER)) binding it to the new key."`
	}
}

type SetOwnPublicKeyOutput struct {
	Body *service.AgentResponse
}

// selfKeyGrantTypes are the grants that issue an agent a token for itself.
// Every other token is refused: exchanged and CIBA tokens are held for a
// delegation chain; proof tokens carry no grant_type and are meant for the
// third party named in their audience; person grants act for a human.
var selfKeyGrantTypes = map[string]bool{
	string(domain.GrantTypeAPIKey):            true,
	string(domain.GrantTypeClientCredentials): true,
	string(domain.GrantTypeJWTBearer):         true,
}

// selfKeyTokenRefusal returns why a token may not set its agent's key, or ""
// when it may. Setting a first key is trust-on-first-use, authorized by the
// token alone, so only the agent's own credential qualifies.
func selfKeyTokenRefusal(c internalMiddleware.AgentClaims) string {
	if !selfKeyGrantTypes[c.GrantType] {
		return "key enrollment needs the agent's own token (api_key, client_credentials or jwt-bearer)"
	}
	// jwt_bearer also redeems an IdP's ID-JAG, which acts for a person.
	if c.PrincipalType == "user" || c.UserIDIssuer != "" {
		return "key enrollment needs the agent's own token, not one acting for a person"
	}
	// A token minted from a federated client assertion is held by whatever
	// runs the agent's credential provider, for an agent meant to hold no
	// secret. It must not become a durable key either.
	if c.ClientAuth == service.ClientAuthFederatedAssertion {
		return "key enrollment needs the agent's own token, not one minted from a federated client assertion"
	}
	// A token bound to another audience (a gateway, an RFC 8707 resource) is
	// held by that audience too. It must not become a durable key: whoever
	// holds it could otherwise enroll one on an agent that has none.
	if !internalMiddleware.OnlyForIssuer(c.Audience, c.Issuer) {
		return "key enrollment needs a token whose audience is this issuer, not one bound to another audience"
	}
	return ""
}

// setOwnPublicKeyOp enrolls or rotates the actor-assertion public key for the
// authenticated agent identity (self-service). Identity + tenant come from the
// agent's own access-token claims (AgentAuthMiddleware), never from caller input.
func (a *API) setOwnPublicKeyOp(ctx context.Context, input *SetOwnPublicKeyInput) (*SetOwnPublicKeyOutput, error) {
	claims, ok := internalMiddleware.GetAgentClaims(ctx)
	if !ok || claims.Subject == "" {
		return nil, huma.Error401Unauthorized("missing or invalid agent token")
	}
	if reason := selfKeyTokenRefusal(claims); reason != "" {
		return nil, huma.Error403Forbidden(reason)
	}
	// The deployment's own service identities never hold a key of their own:
	// a service authenticates as its seeded client, and a key enrolled here
	// would outlive that client's credential. A workload token, good for
	// minutes, must not become a key that never expires.
	if a.oauthSvc != nil && a.oauthSvc.InServiceTenant(claims.AccountID) {
		return nil, huma.Error403Forbidden("key enrollment is not available to the deployment's service identities")
	}
	// Whatever tenant it names, a token issued to a workload_token client was
	// obtained with a platform token good for minutes; it must not become a
	// durable key either. Keyed on the client, not on tenant config, so it
	// holds while service tokens are reconfigured.
	if claims.ClientID != "" && a.oauthClientSvc != nil {
		client, err := a.oauthClientSvc.GetClientByClientID(ctx, claims.ClientID)
		switch {
		case err == nil && client.TokenEndpointAuthMethod == service.ClientAuthMethodWorkloadToken:
			return nil, huma.Error403Forbidden("key enrollment is not available to the deployment's service identities")
		case err != nil && !errors.Is(err, service.ErrOAuthClientNotFound):
			return nil, huma.Error500InternalServerError("could not check the token's client")
		}
	}

	// The token must still be live: a revoked token could otherwise bind a
	// key that outlives the revocation.
	if _, active, err := a.credSvc.IntrospectToken(ctx, claims.JTI); err != nil || !active {
		return nil, huma.Error401Unauthorized("missing or invalid agent token")
	}

	// The agent is the token's subject (the current actor under the rfc8693
	// profile), looked up in the token's tenant. ZeroID sets no identity_id
	// claim, and reserves it so a caller cannot supply one. A token whose
	// subject is not a registered identity, such as one issued to a person,
	// finds nothing.
	identity, err := a.identitySvc.GetIdentityByWIMSEURI(ctx, claims.Subject, claims.AccountID, claims.ProjectID)
	if err != nil {
		if errors.Is(err, service.ErrIdentityNotFound) {
			return nil, huma.Error401Unauthorized("missing or invalid agent token")
		}
		return nil, mapErr(err)
	}

	// Attribute the key change to the agent itself in the audit trail (this
	// endpoint runs outside TenantContextMiddleware, so modified_by is otherwise
	// unset).
	ctx = internalMiddleware.SetCallerName(ctx, claims.Subject)

	resp, err := a.agentSvc.SetPublicKey(ctx, identity.ID, claims.AccountID, claims.ProjectID, service.SetPublicKeyRequest{
		NewPublicKeyPEM: input.Body.NewPublicKeyPEM,
		NewKeyProof:     input.Body.NewKeyProof,
		CurrentKeyProof: input.Body.CurrentKeyProof,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrKeyProofInvalid):
			return nil, huma.Error403Forbidden(err.Error())
		case errors.Is(err, service.ErrInvalidIdentityField):
			return nil, huma.Error400BadRequest(err.Error())
		default:
			// mapErr maps not-found to 404, domain.ErrIdentityExpired /
			// ErrIdentityNotUsable to 400, and logs + 500s anything unexpected —
			// keeping status codes consistent with the other agent handlers.
			return nil, mapErr(err)
		}
	}
	return &SetOwnPublicKeyOutput{Body: resp}, nil
}

func (a *API) registerAgentOp(ctx context.Context, input *RegisterAgentInput) (*RegisterAgentOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	createdBy := input.Body.CreatedBy
	if createdBy == "" {
		createdBy = internalMiddleware.GetCallerName(ctx)
	}

	resp, err := a.agentSvc.RegisterAgent(ctx, service.RegisterAgentRequest{
		AccountID:                tenant.AccountID,
		ProjectID:                tenant.ProjectID,
		Name:                     input.Body.Name,
		ExternalID:               input.Body.ExternalID,
		IdentityType:             domain.IdentityType(input.Body.IdentityType),
		SubType:                  domain.SubType(input.Body.SubType),
		TrustLevel:               domain.TrustLevel(input.Body.TrustLevel),
		Framework:                input.Body.Framework,
		Version:                  input.Body.Version,
		Publisher:                input.Body.Publisher,
		Description:              input.Body.Description,
		Capabilities:             input.Body.Capabilities,
		Labels:                   input.Body.Labels,
		Metadata:                 input.Body.Metadata,
		AllowedScopes:            input.Body.AllowedScopes,
		CreatedBy:                createdBy,
		PublicKeyPEM:             input.Body.PublicKeyPEM,
		CredentialPolicyID:       input.Body.CredentialPolicyID,
		APIKeyCredentialPolicyID: input.Body.APIKeyCredentialPolicyID,
		ExpiresAt:                input.Body.ExpiresAt,
		RegisteredBy:             callerIdentity(ctx),
	})
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if herr := treeWriteError(err); herr != nil {
			return nil, herr
		}
		// A collision with a soft-deleted identity is actionable — surface the
		// existing id so the caller can reactivate it instead of being stuck
		// behind an opaque 409 for a row hidden from the active registry view.
		var deactErr *service.IdentityDeactivatedConflictError
		if errors.As(err, &deactErr) {
			return nil, huma.Error409Conflict(deactErr.Error(), &huma.ErrorDetail{
				Message:  "reactivate the deactivated identity (POST /agents/registry/{id}/activate) or register with a different external_id",
				Location: "body.external_id",
				Value:    deactErr.ExistingID,
			})
		}
		if errors.Is(err, service.ErrIdentityAlreadyExists) {
			return nil, huma.Error409Conflict("identity with this external_id already exists")
		}
		// Caller-supplied credential_policy_id that doesn't exist in this tenant
		// is a client error, not a server error.
		if errors.Is(err, service.ErrPolicyNotFound) {
			return nil, huma.Error400BadRequest("credential policy not found in this tenant")
		}
		// Subset invariant violation — the requested key policy is broader
		// than the owning identity's policy along at least one axis.
		if errors.Is(err, service.ErrPolicySubsetViolation) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		// SPIFFE path-segment validation failures are caller-fixable.
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Str("external_id", input.Body.ExternalID).Msg("failed to register agent")
		return nil, huma.Error500InternalServerError("failed to register agent")
	}

	return &RegisterAgentOutput{Body: resp}, nil
}

func (a *API) getAgentOp(ctx context.Context, input *GetAgentInput) (*GetAgentOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	if ok, err := a.callerMayRead(ctx, input.ID, tenant.AccountID, tenant.ProjectID); err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, huma.Error404NotFound("resource not found")
	}

	resp, err := a.agentSvc.GetAgent(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &GetAgentOutput{Body: resp}, nil
}

func (a *API) listAgentsOp(ctx context.Context, input *ListAgentsInput) (*ListAgentsOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	if input.IdentityClass != "" && input.IdentityClass != "custom" && input.IdentityClass != "code_agent" {
		return nil, huma.Error400BadRequest("invalid identity_class: must be custom or code_agent")
	}
	// "external" is the sentinel for any non-native provenance; otherwise the
	// origin must be a syntactically valid ecosystem identifier.
	if input.Origin != "" && input.Origin != "external" && !domain.ValidOrigin(input.Origin) {
		return nil, huma.Error400BadRequest("invalid origin: must be \"external\" or a lowercase ecosystem identifier (e.g. okta)")
	}
	identityTypes := splitCSV(input.IdentityType)
	statuses := splitCSV(input.Status)
	trustLevels := splitCSV(input.TrustLevel)

	for _, s := range statuses {
		if !domain.IdentityStatus(s).Valid() {
			return nil, huma.Error400BadRequest("invalid status filter")
		}
	}
	for _, tl := range trustLevels {
		if !domain.TrustLevel(tl).Valid() {
			return nil, huma.Error400BadRequest("invalid trust_level filter")
		}
	}
	if input.Ownerless != "" && input.Ownerless != "true" && input.Ownerless != "false" {
		return nil, huma.Error400BadRequest("invalid ownerless filter: must be true or false")
	}
	metadataTerms, err := metadataTermFilter(input.MetadataAny, input.MetadataNone)
	if err != nil {
		return nil, err
	}
	parentID, herr := a.listParentFilter(ctx, tenant.AccountID, tenant.ProjectID, input.ParentID)
	if herr != nil {
		return nil, herr
	}
	// include_parents nests by the parent_external_id a registrant writes into
	// metadata, so a calling identity's child could name any agent in the
	// tenant and pull its record into the response.
	if input.IncludeParents && callerIdentity(ctx) != nil {
		return nil, huma.Error403Forbidden(service.ErrParentIdentityRefused.Error() + ": include_parents is not open to a calling identity")
	}

	resp, err := a.agentSvc.ListAgents(ctx, tenant.AccountID, tenant.ProjectID, identityTypes, input.Label, trustLevels, input.IsActive, input.Search, input.Metadata, metadataTerms, input.IdentityClass, input.Origin, statuses, input.OwnerUserID, input.Ownerless, parentID, input.Limit, input.Offset, input.IncludeParents)
	if err != nil {
		return nil, mapErr(err)
	}

	return &ListAgentsOutput{Body: resp}, nil
}

func (a *API) agentFacetsOp(ctx context.Context, input *struct{}) (*AgentFacetsOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	// Facets count the whole tenant, which a calling identity may not see.
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	facets, err := a.agentSvc.GetIdentityFacets(ctx, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &AgentFacetsOutput{Body: facets}, nil
}

func (a *API) updateAgentOp(ctx context.Context, input *UpdateAgentInput) (*GetAgentOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	resp, err := a.agentSvc.UpdateAgent(ctx, input.ID, tenant.AccountID, tenant.ProjectID, service.UpdateAgentRequest{
		Name:         input.Body.Name,
		SubType:      input.Body.SubType,
		TrustLevel:   input.Body.TrustLevel,
		Framework:    input.Body.Framework,
		Version:      input.Body.Version,
		Publisher:    input.Body.Publisher,
		Description:  input.Body.Description,
		Capabilities: input.Body.Capabilities,
		Labels:       input.Body.Labels,
		Metadata:     input.Body.Metadata,
		Status:       input.Body.Status,
		PublicKeyPEM: input.Body.PublicKeyPEM,
	})
	if err != nil {
		return nil, mapErr(err)
	}

	return &GetAgentOutput{Body: resp}, nil
}

func (a *API) deleteAgentOp(ctx context.Context, input *AgentActionInput) (*AgentActionOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	resp, err := a.agentSvc.DeleteAgent(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &AgentActionOutput{Body: resp}, nil
}

func (a *API) activateAgentOp(ctx context.Context, input *AgentActionInput) (*AgentActionOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	resp, err := a.agentSvc.ActivateAgent(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &AgentActionOutput{Body: resp}, nil
}

func (a *API) deactivateAgentOp(ctx context.Context, input *AgentActionInput) (*AgentActionOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	resp, err := a.agentSvc.DeactivateAgent(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &AgentActionOutput{Body: resp}, nil
}

func (a *API) rotateAgentKeyOp(ctx context.Context, input *AgentActionInput) (*RotateKeyOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	resp, err := a.agentSvc.RotateKey(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, mapErr(err)
	}

	return &RotateKeyOutput{Body: resp}, nil
}
