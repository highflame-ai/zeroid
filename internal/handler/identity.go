package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	internalMiddleware "github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/service"
)

// ── Identity types ───────────────────────────────────────────────────────────

type CreateIdentityInput struct {
	Body struct {
		ExternalID         string          `json:"external_id" required:"true" minLength:"1" doc:"Unique identifier within this project"`
		Name               string          `json:"name,omitempty" doc:"Human-readable identity name"`
		TrustLevel         string          `json:"trust_level,omitempty" enum:"unverified,verified_third_party,first_party" doc:"Trust level (defaults to unverified). When the request is authenticated as an identity, the new identity is its child and may not be above the parent's trust level."`
		IdentityType       string          `json:"identity_type,omitempty" enum:"agent,application,mcp_server,service" doc:"Identity type"`
		SubType            string          `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy,evaluator,chatbot,assistant,api_service,custom,code_agent,approval_channel" doc:"Sub-type within identity type"`
		OwnerUserID        string          `json:"owner_user_id" required:"true" minLength:"1" doc:"User ID of the identity owner. Ignored when the request is authenticated as an identity: the new identity is its child and takes the parent's owner."`
		AllowedScopes      []string        `json:"allowed_scopes,omitempty" doc:"The identity's absolute scope ceiling: no token for this identity carries a scope outside it. Credential policies narrow within it. Empty places no ceiling. When the request is authenticated as an identity, the new identity is its child: empty takes the scopes both the parent's ceiling and the calling token hold, which may be none, every scope must be within them, and a child's empty allowed_scopes means it holds no scope."`
		CredentialPolicyID string          `json:"credential_policy_id,omitempty" doc:"Identity policy — authority ceiling for this identity. Defaults to tenant default policy, or, when the request is authenticated as an identity, to that parent identity's policy."`
		PublicKeyPEM       string          `json:"public_key_pem,omitempty" doc:"Public key in PEM format (SPKI) for jwt_bearer grant: EC P-256 (ES256), EC P-384 (ES384), RSA of 3072 bits or more (RS256), ML-DSA-65 or ML-DSA-87"`
		Framework          string          `json:"framework,omitempty" doc:"Agent framework (e.g. langchain, autogen, crewai)"`
		Version            string          `json:"version,omitempty" doc:"Agent version string"`
		Publisher          string          `json:"publisher,omitempty" doc:"Agent publisher or organization"`
		Description        string          `json:"description,omitempty" doc:"Human-readable description of the identity"`
		Capabilities       json.RawMessage `json:"capabilities,omitempty" doc:"JSON array of capabilities"`
		Labels             json.RawMessage `json:"labels,omitempty" doc:"JSON object of key-value labels"`
		// CoSAI §3.2 capability–risk classification + NIST SP 800-63 IAL.
		// Empty string is the default ("unclassified"); future default-policy
		// selection will key off these.
		CapabilityTier string `json:"capability_tier,omitempty" enum:"low,high" doc:"CoSAI §3.2 capability tier"`
		RiskTier       string `json:"risk_tier,omitempty" enum:"low,high" doc:"CoSAI §3.2 risk tier"`
		IAL            string `json:"ial,omitempty" enum:"ial1,ial2,ial3" doc:"NIST SP 800-63 Identity Assurance Level"`
		// ExpiresAt time-bounds the grant of authority. RFC3339. Omit for
		// no expiry (the historical default).
		ExpiresAt *time.Time `json:"expires_at,omitempty" doc:"RFC3339 timestamp after which the identity is auto-deactivated"`
	}
}

type IdentityOutput struct {
	Body *domain.Identity
}

type IdentityIDInput struct {
	ID string `path:"id" doc:"Identity UUID"`
}

// OffboardByOwnerInput is the request for POST /identities/offboard-by-owner.
// account_id comes from tenant context, never the body — the payload cannot
// steer tenancy (the tenant comes from the caller, never the request, on the
// admin surface too).
type OffboardByOwnerInput struct {
	Body struct {
		OwnerUserID string `json:"owner_user_id" required:"true" minLength:"1" doc:"Stable user ID of the offboarded human (identities.owner_user_id)"`
		Reason      string `json:"reason,omitempty" maxLength:"256" doc:"Audit reason recorded on the revocations (defaults to owner_deactivated)"`
	}
}

type OffboardByOwnerOutput struct {
	Body struct {
		IdentitiesDeactivated int   `json:"identities_deactivated" doc:"Identities deactivated this call — the field to key offboarding evidence and zero-alerts on"`
		CredentialsRevoked    int64 `json:"credentials_revoked" doc:"Stragglers caught by the final owner-scoped sweep only; ~0 on a healthy run because each identity's deactivation already cascade-revoked its credentials and descendants"`
		// Unlike CredentialsRevoked, a non-zero value here is the normal,
		// healthy case whenever the person had live sessions: nothing else in
		// the offboarding path reaches these rows. Report this one as
		// "sessions revoked".
		ChainsRevokedActingFor int64    `json:"chains_revoked_acting_for" doc:"Credentials revoked because their PRINCIPAL was this person: chains acting FOR them, as opposed to agents they own. Non-zero is the healthy case when the person had live sessions."`
		PrincipalIssuers       []string `json:"principal_issuers" doc:"Issuers the per-principal cascade covered, in the order revoked. Empty means the person held no live chains, not that the cascade was skipped."`
	}
}

// RevokeUserChainsInput is the request for POST /users/{id}/revoke.
//
// {id} is the principal SUBJECT — the person a chain acts for — not an
// identity id and not an owner. account_id comes from tenant context, never
// the body, like every other route on this surface.
type RevokeUserChainsInput struct {
	ID   string `path:"id" doc:"Principal subject: the person whose chains to revoke (the token sub, not an identity id)"`
	Body struct {
		Issuer string `json:"issuer,omitempty" doc:"Issuer of the principal. Supply it to revoke exactly one issuer's chains. Omit it to revoke every issuer this subject holds live chains under — correct for offboarding, but it over-revokes if two issuers use the same subject string in one account."`
		Reason string `json:"reason,omitempty" maxLength:"256" doc:"Audit reason recorded on the revocations (defaults to principal_revoked)"`
	}
}

type RevokeUserChainsOutput struct {
	Body struct {
		CredentialsRevoked int64    `json:"credentials_revoked" doc:"Credentials revoked, including delegated descendants"`
		Issuers            []string `json:"issuers" doc:"Issuers actually covered, in the order revoked. Empty means the person held no live chains, not that the call was skipped."`
	}
}

// GetIdentityByWIMSEInput is the query for GET /identities/by-wimse.
// The URI is supplied as a query param (rather than a path segment) because
// SPIFFE URIs contain slashes that would conflict with route segmentation
// and the trust-domain host that wouldn't survive path encoding without
// loss-of-fidelity surprises.
type GetIdentityByWIMSEInput struct {
	URI string `query:"uri" required:"true" doc:"WIMSE/SPIFFE URI to resolve (e.g. spiffe://highflame.io/acme/prod/agent/claude-bot)"`
}

// Multi-value filters are tagged `,explode` for the reason documented on
// splitCSV in agent.go: without it huma reads only the first occurrence of a
// repeated param, so ?status=a&status=b silently narrows to ["a"]. Kept in
// lockstep with ListAgentsInput — these two list surfaces are the same filter
// contract and drift between them is invisible until a caller picks the wrong
// spelling.
type ListIdentitiesInput struct {
	IdentityType  []string `query:"identity_type,explode" doc:"Filter by identity type. Repeat or comma-separate for multiple (e.g. agent,application)."`
	Label         string   `query:"label" doc:"Filter by label (key:value, e.g. product:guardrails)"`
	TrustLevel    []string `query:"trust_level,explode" doc:"Filter by trust level. Repeat or comma-separate for multiple (e.g. unverified,verified_third_party)."`
	IsActive      string   `query:"is_active" doc:"Filter by active status"`
	Search        string   `query:"search" doc:"Search by name or external_id"`
	Metadata      string   `query:"metadata" doc:"Filter by metadata: \"key\" (key present) or \"key:value\" (containment), e.g. redteam_target"`
	MetadataAny   []string `query:"metadata_any,explode" doc:"Any-of metadata filter. Repeat as metadata_any=key:value (not comma-separated: a value may contain commas). Keeps identities where, for at least one term, metadata[key] is the string value or an array containing it. Terms are OR'ed together; the group is AND'ed with every other filter. At most 1000 terms (400 too_many_metadata_any_values); a term without a non-empty key and value, or with invalid UTF-8 or a NUL byte, is 400 invalid_metadata_any."`
	MetadataNone  []string `query:"metadata_none,explode" doc:"None-of metadata filter. Repeat as metadata_none=key:value. Drops identities where, for any term, metadata[key] is the string value or an array containing it (same matching as metadata_any). AND'ed with every other filter, metadata_any included. At most 1000 terms (400 too_many_metadata_none_values); a term without a non-empty key and value, or with invalid UTF-8 or a NUL byte, is 400 invalid_metadata_none."`
	IdentityClass string   `query:"identity_class" doc:"Filter by identity class: \"custom\" (user-created) or \"code_agent\" (auto-registered by hooks)"`
	Origin        string   `query:"origin" doc:"Filter by provenance: an exact ecosystem (e.g. okta) or \"external\" for any discovered (non-native) identity"`
	Status        []string `query:"status,explode" doc:"Filter by exact lifecycle status. Repeat or comma-separate for multiple (e.g. discovered,pending,active)."`
	OwnerUserID   string   `query:"owner_user_id" doc:"Filter by owner user ID"`
	Ownerless     string   `query:"ownerless" doc:"Filter for identities with no owner (true or false)"`
	ParentID      string   `query:"parent_identity_id" doc:"Filter to the identities registered by this identity (its direct children)"`
	Limit         int      `query:"limit" default:"20" doc:"Items per page (max 100)"`
	Offset        int      `query:"offset" default:"0" doc:"Offset for pagination"`
}

type IdentityListOutput struct {
	Body struct {
		Identities []*domain.Identity `json:"identities"`
		Total      int                `json:"total"`
		Limit      int                `json:"limit"`
		Offset     int                `json:"offset"`
	}
}

type UpdateIdentityInput struct {
	ID   string `path:"id" doc:"Identity UUID"`
	Body struct {
		Name               string          `json:"name,omitempty" doc:"Human-readable identity name"`
		TrustLevel         string          `json:"trust_level,omitempty" enum:"unverified,verified_third_party,first_party" doc:"Trust level. An identity registered by another identity cannot be raised above its parent's."`
		IdentityType       string          `json:"identity_type,omitempty" enum:"agent,application,mcp_server,service" doc:"Identity type"`
		SubType            string          `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy,evaluator,chatbot,assistant,api_service,custom,code_agent" doc:"Sub-type"`
		OwnerUserID        string          `json:"owner_user_id,omitempty" doc:"Owner user ID"`
		AllowedScopes      []string        `json:"allowed_scopes,omitempty" doc:"The identity's absolute scope ceiling: no token for this identity carries a scope outside it. Credential policies narrow within it. Empty places no ceiling, except on an identity registered by another identity, where empty means it holds no scope. For an identity registered by another identity, it must stay within the parent's ceiling."`
		CredentialPolicyID *string         `json:"credential_policy_id,omitempty" doc:"Identity policy — authority ceiling. Empty string resets to tenant default (for an identity registered by another identity, to its parent's policy); omit to leave unchanged."`
		PublicKeyPEM       string          `json:"public_key_pem,omitempty" doc:"PEM-encoded SPKI public key: EC P-256 (ES256), EC P-384 (ES384), RSA of 3072 bits or more (RS256), ML-DSA-65 or ML-DSA-87. Empty or omitted leaves the key unchanged; this field cannot clear an enrolled key."`
		Framework          *string         `json:"framework,omitempty" doc:"Agent framework"`
		Version            *string         `json:"version,omitempty" doc:"Agent version"`
		Publisher          *string         `json:"publisher,omitempty" doc:"Agent publisher"`
		Description        *string         `json:"description,omitempty" doc:"Agent description"`
		Capabilities       json.RawMessage `json:"capabilities,omitempty" doc:"Capabilities"`
		Labels             json.RawMessage `json:"labels,omitempty" doc:"Key-value labels"`
		Metadata           json.RawMessage `json:"metadata,omitempty" doc:"Product-specific metadata"`
		Status             *string         `json:"status,omitempty" enum:"pending,active,suspended,deactivated" doc:"Identity status. pending adopts a discovered identity (requires owner_user_id); discovered is entry-only (not settable here)."`
		// CoSAI §3.2 + NIST SP 800-63. Pointer so callers can distinguish
		// "not set" (omit) from "clear to unclassified" (explicit "").
		CapabilityTier *string `json:"capability_tier,omitempty" enum:"low,high" doc:"CoSAI §3.2 capability tier"`
		RiskTier       *string `json:"risk_tier,omitempty" enum:"low,high" doc:"CoSAI §3.2 risk tier"`
		IAL            *string `json:"ial,omitempty" enum:"ial1,ial2,ial3" doc:"NIST SP 800-63 Identity Assurance Level"`
		// ExpiresAt tri-state: omit to leave unchanged, "" to clear (remove
		// expiry), RFC3339 timestamp to set. The "Extend access" flow PATCHes
		// a new RFC3339 value here.
		ExpiresAt *string `json:"expires_at,omitempty" doc:"RFC3339 expiry, or empty string to clear"`
		// AAuthPersonServer tri-state: omit to leave unchanged, "" to clear.
		AAuthPersonServer *string `json:"aauth_person_server,omitempty" doc:"This agent's AAuth person server (https, host only), which wins over its credential policy's: the ps claim of its agent tokens and where ZeroID revokes them. Empty string clears it. Not settable by a calling identity."`
	}
}

// ── Identity routes ──────────────────────────────────────────────────────────

func (a *API) registerIdentityRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "identity-schema",
		Method:      http.MethodGet,
		Path:        "/identities/schema",
		Summary:     "Get the identity type schema (valid types, sub-types, trust levels, statuses)",
		Tags:        []string{"Identities"},
	}, a.identitySchemaOp)

	huma.Register(api, huma.Operation{
		OperationID:   "create-identity",
		Method:        http.MethodPost,
		Path:          "/identities",
		Summary:       "Register a new identity",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusCreated,
	}, a.createIdentityOp)

	// Registered before /identities/{id} so the literal `by-wimse` segment
	// is matched before falling into the {id} wildcard. chi handles this
	// fine in either order, but keeping the literal first makes the
	// precedence obvious from the registration order.
	huma.Register(api, huma.Operation{
		OperationID: "get-identity-by-wimse",
		Method:      http.MethodGet,
		Path:        "/identities/by-wimse",
		Summary:     "Resolve an identity by its WIMSE/SPIFFE URI",
		Description: "Lookup endpoint used by downstream gateways to verify a JWT's sub claim still resolves to an active identity row in the caller's tenant before forwarding the request.",
		Tags:        []string{"Identities"},
	}, a.getIdentityByWIMSEOp)

	// Literal segment, registered before /identities/{id} like by-wimse above.
	huma.Register(api, huma.Operation{
		OperationID: "offboard-identities-by-owner",
		Method:      http.MethodPost,
		Path:        "/identities/offboard-by-owner",
		Summary:     "Offboard a human: deactivate every identity they own and cascade-revoke credentials",
		Description: "Human-offboarding composition: deactivates every " +
			"identity owned by the given user in the caller's account — across ALL projects; the " +
			"X-Project-ID header is required by the admin surface but not used to scope this sweep — " +
			"sweeping each identity's API keys and credentials and emitting retirement CAE signals, " +
			"then runs the owner-scoped credential cascade to catch delegated descendants. Idempotent: " +
			"safe to retry until 200. Intended caller: admin's SCIM deactivation outbox worker.",
		Tags: []string{"Identities"},
	}, a.offboardByOwnerOp)

	huma.Register(api, huma.Operation{
		OperationID: "revoke-user-chains",
		Method:      http.MethodPost,
		Path:        "/users/{id}/revoke",
		Summary:     "Revoke every chain acting for a person",
		Description: "Revokes every live credential whose PRINCIPAL is the given person in the caller's account, " +
			"cascading through delegated descendants, and revokes their refresh families. This is the companion " +
			"to /identities/offboard-by-owner, which revokes the agents a person OWNS: a different set that " +
			"misses every chain rooted in the person's own session. Supply `issuer` to revoke one issuer exactly; " +
			"omit it to cover every issuer the subject holds live chains under. Idempotent: safe to retry until 200. " +
			"Emits one CAEP session-revoked event per issuer covered, alongside the per-JTI revocation stream.",
		Tags: []string{"Identities"},
	}, a.revokeUserChainsOp)

	huma.Register(api, huma.Operation{
		OperationID: "get-identity",
		Method:      http.MethodGet,
		Path:        "/identities/{id}",
		Summary:     "Get an identity by ID",
		Tags:        []string{"Identities"},
	}, a.getIdentityOp)

	huma.Register(api, huma.Operation{
		OperationID: "list-identities",
		Method:      http.MethodGet,
		Path:        "/identities",
		Summary:     "List all identities for the current tenant",
		Tags:        []string{"Identities"},
	}, a.listIdentitiesOp)

	huma.Register(api, huma.Operation{
		OperationID: "update-identity",
		Method:      http.MethodPatch,
		Path:        "/identities/{id}",
		Summary:     "Update mutable fields of an identity",
		Tags:        []string{"Identities"},
	}, a.updateIdentityOp)

	huma.Register(api, huma.Operation{
		OperationID: "delete-identity",
		Method:      http.MethodDelete,
		Path:        "/identities/{id}",
		Summary:     "Deactivate an identity and every identity registered below it (soft delete)",
		Description: "Soft-deletes the identity and returns the deactivated record. The published SDKs (highflame on PyPI, @highflame/sdk on npm) parse the response as an Identity, so this must stay 200 + body — a 204 breaks them.",
		Tags:        []string{"Identities"},
	}, a.deleteIdentityOp)

	huma.Register(api, huma.Operation{
		OperationID: "expire-identity",
		Method:      http.MethodPost,
		Path:        "/identities/{id}/expire",
		Summary:     "Expire an active identity (time-bound authority lapsed)",
		Description: "Transitions an active identity to expired status and runs cleanup (revoke credentials, API keys, emit CAE signal). Used to end a subagent's session.",
		Tags:        []string{"Identities"},
	}, a.expireIdentityOp)

	// Discovery: ingestion + lifecycle (see docs/identity-lifecycle.md).
	// The discovery connector service (a separate service) writes discovered
	// identities into this one registry; adopt/dismiss drive them out of the
	// pre-authoritative `discovered` state.
	huma.Register(api, huma.Operation{
		OperationID: "ingest-discovered-identity",
		Method:      http.MethodPost,
		Path:        "/identities/discovered",
		Summary:     "Ingest (idempotent upsert) an identity discovered in an external IdP",
		Description: "Reconciled across the account on (origin, external_id): if the agent has rows that are not `discovered` in any project, all of them are refreshed (descriptive fields only) and nothing is created; else its one `discovered` row is refreshed where it is; else the per-project lookup by external_id applies. Only a new agent is created, in the `discovered` state (owner-optional, credential-less, not usable), in the request's project. 409 when the ingest keeps losing races with concurrent writes of the same agent (the connector retries on its next sync), or when external_id belongs to a native identity of the project. Called by the discovery connector framework, not end users.",
		Tags:        []string{"Identities"},
	}, a.ingestDiscoveredIdentityOp)

	huma.Register(api, huma.Operation{
		OperationID: "adopt-identity",
		Method:      http.MethodPost,
		Path:        "/identities/{id}/adopt",
		Summary:     "Adopt a discovered identity (assign an owner; discovered → pending)",
		Description: "Assigns the accountable human owner (and optionally a credential policy) and moves the identity from `discovered` to `pending`. Owner is mandatory — adoption is the act of making an external agent accountable. The identity remains non-usable until activated.",
		Tags:        []string{"Identities"},
	}, a.adoptIdentityOp)

	huma.Register(api, huma.Operation{
		OperationID: "dismiss-identity",
		Method:      http.MethodPost,
		Path:        "/identities/{id}/dismiss",
		Summary:     "Dismiss a discovered identity (discovered → deactivated) or revert an adoption (pending → discovered)",
		Description: "On a `discovered` identity: archives it as out of scope (audit-retained, never hard-deleted); any body is ignored. Idempotent. On a `pending` identity: reverts the adoption (owner and adopted_at cleared, the project's default policy). With `return_to_project_id` set and different from the current project (X-Project-ID), the identity also moves there in the same transaction, WIMSE URI rebuilt and that project's default policy, refused with 409 identity_has_credentials, identity_has_relatives, identity_is_approval_channel or external_id_taken as adopt-into-project is, and 400 invalid_field for a return_to_project_id that is not a WIMSE path segment. Another discovered identity of the same agent in the account is merged into the returning one; one that holds a credential, has relatives, has an enabled issuer binding or is an approval channel refuses the dismiss (409 identity_has_credentials, identity_has_relatives, identity_has_enabled_binding, identity_is_approval_channel). A policy deleted meanwhile is 400 credential_policy_not_found; a concurrent change is 409 identity_changed. A pending approval channel (sub_type approval_channel) is reverted only on a trusted write, and nothing is merged into it (409 identity_is_approval_channel). A request authenticated as an identity is refused (403 caller_identity_not_allowed) when the dismiss would move the identity or merge another row. Active, suspended and expired identities are refused.",
		Tags:        []string{"Identities"},
	}, a.dismissIdentityOp)

	// Connector-sync write path: bulk ingest + stale prune. A discovery sync
	// upserts everything it enumerated (batch), then prunes the rows it no longer
	// sees (prune) — the two halves of a reconcile.
	huma.Register(api, huma.Operation{
		OperationID: "ingest-discovered-identities-batch",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/batch",
		Summary:     "Bulk idempotent upsert of discovered identities (one connector sync)",
		Description: "Best-effort: each agent is upserted independently (same idempotency + no-clobber-native guard as the single ingest); per-agent failures are reported, not fatal. Capped per request — page larger syncs.",
		Tags:        []string{"Identities"},
	}, a.ingestDiscoveredBatchOp)

	huma.Register(api, huma.Operation{
		OperationID: "prune-stale-discovered",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/prune",
		Summary:     "Deactivate discovered identities a sync no longer sees (offboarding)",
		Description: "Scoped to one (origin, source_id), in every project of the account: deactivates only still-`discovered` rows last seen before `not_seen_since`. Never touches adopted/active identities, and never another connector's rows. The offboarding half of a connector reconcile.",
		Tags:        []string{"Identities"},
	}, a.pruneStaleDiscoveredOp)

	huma.Register(api, huma.Operation{
		OperationID: "release-discovered-source",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/release-source",
		Summary:     "Unclaim a deleted connector's discovered identities so another can adopt them",
		Description: "Scoped to one (origin, source_id), in every project of the account: clears source_id on still-`discovered` rows so a future connector's reconcile can claim them. Called when a connector is DELETED — otherwise its rows stay bound to a source that never syncs again, and prune (which is source-scoped) can never reach them. Does NOT deactivate: adopt/dismiss remains a human decision. Adopted and dismissed rows keep their source_id as provenance.",
		Tags:        []string{"Identities"},
	}, a.releaseDiscoveredSourceOp)

	huma.Register(api, huma.Operation{
		OperationID: "purge-discovered-source",
		Method:      http.MethodPost,
		Path:        "/identities/discovered/purge-source",
		Summary:     "Remove a deleted connector's discovered identities",
		Description: "Scoped to one (origin, source_id), in every project of the account: hard-deletes still-`discovered` rows so no stale agents remain visible after a connector is removed. Identities a human has acted on — pending/active/suspended — are left alone; retiring those is a deliberate identity decision. A delete rather than a deactivation because `deactivated` is terminal, so a deactivated row could never be rediscovered if the connector were re-added. The audit trigger records the removal.",
		Tags:        []string{"Identities"},
	}, a.purgeDiscoveredSourceOp)

	registerIdentityInboxRoutes(api, a)
}

type IdentitySchemaOutput struct {
	Body *domain.IdentitySchema
}

func (a *API) identitySchemaOp(_ context.Context, _ *struct{}) (*IdentitySchemaOutput, error) {
	return &IdentitySchemaOutput{Body: domain.GetIdentitySchema()}, nil
}

func (a *API) createIdentityOp(ctx context.Context, input *CreateIdentityInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	trustLevel := domain.TrustLevel(input.Body.TrustLevel)
	if trustLevel != "" && !trustLevel.Valid() {
		return nil, huma.Error400BadRequest("invalid trust_level: must be unverified, verified_third_party, or first_party")
	}

	identityType := domain.IdentityType(input.Body.IdentityType)
	if identityType != "" && !identityType.Valid() {
		return nil, huma.Error400BadRequest("invalid identity_type: must be agent, application, mcp_server, or service")
	}

	subType := domain.SubType(input.Body.SubType)
	if subType != "" && !subType.ValidForIdentityType(identityType) {
		return nil, huma.Error400BadRequest("invalid sub_type for the given identity_type")
	}

	createdBy := internalMiddleware.GetCallerName(ctx)

	identity, err := a.identitySvc.RegisterIdentity(ctx, service.RegisterIdentityRequest{
		AccountID:          tenant.AccountID,
		ProjectID:          tenant.ProjectID,
		ExternalID:         input.Body.ExternalID,
		Name:               input.Body.Name,
		TrustLevel:         trustLevel,
		IdentityType:       identityType,
		SubType:            subType,
		OwnerUserID:        input.Body.OwnerUserID,
		AllowedScopes:      input.Body.AllowedScopes,
		PublicKeyPEM:       input.Body.PublicKeyPEM,
		Framework:          input.Body.Framework,
		Version:            input.Body.Version,
		Publisher:          input.Body.Publisher,
		Description:        input.Body.Description,
		Capabilities:       input.Body.Capabilities,
		Labels:             input.Body.Labels,
		CreatedBy:          createdBy,
		CredentialPolicyID: input.Body.CredentialPolicyID,
		CapabilityTier:     input.Body.CapabilityTier,
		RiskTier:           input.Body.RiskTier,
		IAL:                input.Body.IAL,
		ExpiresAt:          input.Body.ExpiresAt,
		RegisteredBy:       callerIdentity(ctx),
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
				Message:  "reactivate the deactivated identity (PUT /identities/{id} with status=active) or register with a different external_id",
				Location: "body.external_id",
				Value:    deactErr.ExistingID,
			})
		}
		if errors.Is(err, service.ErrIdentityAlreadyExists) {
			return nil, huma.Error409Conflict("identity with this external_id already exists")
		}
		// Caller-supplied credential_policy_id that doesn't exist in this
		// tenant is a client error, not a server error.
		if errors.Is(err, service.ErrPolicyNotFound) {
			return nil, huma.Error400BadRequest("credential policy not found in this tenant")
		}
		// SPIFFE path-segment + risk/IAL enum validation failures are
		// caller-fixable. Service layer wraps both with ErrInvalidIdentityField.
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Str("external_id", input.Body.ExternalID).Msg("failed to register identity")
		return nil, huma.Error500InternalServerError("failed to create identity")
	}

	return &IdentityOutput{Body: identity}, nil
}

func (a *API) getIdentityOp(ctx context.Context, input *IdentityIDInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	if ok, err := a.callerMayRead(ctx, input.ID, tenant.AccountID, tenant.ProjectID); err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, huma.Error404NotFound("identity not found")
	}

	identity, err := a.identitySvc.GetIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		return nil, huma.Error404NotFound("identity not found")
	}

	return &IdentityOutput{Body: identity}, nil
}

// getIdentityByWIMSEOp resolves an identity by its WIMSE/SPIFFE URI within
// the caller's tenant. Used by downstream gateways to gate
// forwarding on identity status — a signature-valid, unexpired JWT for a
// deactivated identity must still be rejected, and only the identity row
// carries that signal.
//
// On 400 / 404 the body follows huma's RFC 9457 ProblemDetails shape with
// the failure code in `detail` ("invalid_wimse_uri" / "identity_not_found")
// and the offending URI echoed back in `errors[0].value` so callers can log
// it without round-tripping the query string.
func (a *API) getIdentityByWIMSEOp(ctx context.Context, input *GetIdentityByWIMSEInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	if vErr := domain.ValidateWIMSEURI(input.URI); vErr != nil {
		return nil, huma.Error400BadRequest("invalid_wimse_uri", &huma.ErrorDetail{
			Message:  vErr.Error(),
			Location: "query.uri",
			Value:    input.URI,
		})
	}

	identity, err := a.identitySvc.GetIdentityByWIMSEURI(ctx, input.URI, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		if errors.Is(err, service.ErrIdentityNotFound) {
			return nil, huma.Error404NotFound("identity_not_found", &huma.ErrorDetail{
				Message:  "no identity matches the supplied WIMSE URI in this tenant",
				Location: "query.uri",
				Value:    input.URI,
			})
		}
		log.Error().Err(err).Str("wimse_uri", input.URI).Msg("failed to resolve identity by wimse uri")
		return nil, huma.Error500InternalServerError("failed to resolve identity")
	}
	if ok, err := a.callerMayRead(ctx, identity.ID, tenant.AccountID, tenant.ProjectID); err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, huma.Error404NotFound("identity_not_found", &huma.ErrorDetail{
			Message:  "no identity matches the supplied WIMSE URI in this tenant",
			Location: "query.uri",
			Value:    input.URI,
		})
	}

	return &IdentityOutput{Body: identity}, nil
}

func (a *API) listIdentitiesOp(ctx context.Context, input *ListIdentitiesInput) (*IdentityListOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	limit := input.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	offset := max(input.Offset, 0)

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

	identities, total, err := a.identitySvc.ListIdentities(ctx, tenant.AccountID, tenant.ProjectID, identityTypes, input.Label, trustLevels, input.IsActive, input.Search, input.Metadata, metadataTerms, input.IdentityClass, input.Origin, statuses, input.OwnerUserID, input.Ownerless, parentID, limit, offset)
	if err != nil {
		log.Error().Err(err).Msg("failed to list identities")
		return nil, huma.Error500InternalServerError("failed to list identities")
	}

	if identities == nil {
		identities = []*domain.Identity{}
	}
	out := &IdentityListOutput{}
	out.Body.Identities = identities
	out.Body.Total = total
	out.Body.Limit = limit
	out.Body.Offset = offset
	return out, nil
}

func (a *API) updateIdentityOp(ctx context.Context, input *UpdateIdentityInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	trustLevel := domain.TrustLevel(input.Body.TrustLevel)
	if trustLevel != "" && !trustLevel.Valid() {
		return nil, huma.Error400BadRequest("invalid trust_level")
	}
	identityType := domain.IdentityType(input.Body.IdentityType)
	if identityType != "" && !identityType.Valid() {
		return nil, huma.Error400BadRequest("invalid identity_type")
	}
	subType := domain.SubType(input.Body.SubType)
	if subType != "" && !subType.ValidForIdentityType(identityType) {
		return nil, huma.Error400BadRequest("invalid sub_type")
	}

	var status *domain.IdentityStatus
	if input.Body.Status != nil {
		s := domain.IdentityStatus(*input.Body.Status)
		if !s.Valid() {
			return nil, huma.Error400BadRequest("invalid status")
		}
		status = &s
	}

	identity, err := a.identitySvc.UpdateIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID, service.UpdateIdentityRequest{
		Name:               input.Body.Name,
		TrustLevel:         trustLevel,
		IdentityType:       identityType,
		SubType:            subType,
		OwnerUserID:        input.Body.OwnerUserID,
		AllowedScopes:      input.Body.AllowedScopes,
		PublicKeyPEM:       input.Body.PublicKeyPEM,
		Framework:          input.Body.Framework,
		Version:            input.Body.Version,
		Publisher:          input.Body.Publisher,
		Description:        input.Body.Description,
		Capabilities:       input.Body.Capabilities,
		Labels:             input.Body.Labels,
		Metadata:           input.Body.Metadata,
		Status:             status,
		CredentialPolicyID: input.Body.CredentialPolicyID,
		CapabilityTier:     input.Body.CapabilityTier,
		RiskTier:           input.Body.RiskTier,
		IAL:                input.Body.IAL,
		ExpiresAt:          input.Body.ExpiresAt,
		AAuthPersonServer:  input.Body.AAuthPersonServer,
	})
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if herr := treeWriteError(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrPolicyNotFound) {
			return nil, huma.Error400BadRequest("credential policy not found in this tenant")
		}
		// Field validation failures (SPIFFE path segments + risk/IAL enums)
		// are caller-fixable. Service layer wraps them with ErrInvalidIdentityField.
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to update identity")
		return nil, huma.Error500InternalServerError("failed to update identity")
	}

	return &IdentityOutput{Body: identity}, nil
}

func (a *API) deleteIdentityOp(ctx context.Context, input *IdentityIDInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	// Soft delete: deactivate rather than hard-delete. Matches the route's
	// "Deactivate an identity (soft delete)" summary and the platform "never
	// hard DELETE" convention, and avoids the non-cascading service_keys FK
	// that 500s a hard delete on existing deployments. mapErr
	// surfaces a missing identity as 404 rather than a blanket 500.
	identity, err := a.identitySvc.DeactivateIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to deactivate identity")
		return nil, mapErr(err)
	}

	return &IdentityOutput{Body: identity}, nil
}

// offboardByOwnerOp drives IdentityService.OffboardOwner. Failure mapping is
// retry-oriented for the SCIM outbox worker: a partial application (some
// identities failed to deactivate, or the credential cascade errored after
// some deactivations) returns 502 so the worker retries the idempotent
// operation; only a fully-applied offboarding returns 200.
func (a *API) offboardByOwnerOp(ctx context.Context, input *OffboardByOwnerInput) (*OffboardByOwnerOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	result, err := a.identitySvc.OffboardOwner(ctx, input.Body.OwnerUserID, tenant.AccountID, input.Body.Reason)
	if err != nil {
		log.Error().Err(err).
			Str("owner_user_id", input.Body.OwnerUserID).
			Str("account_id", tenant.AccountID).
			Msg("owner offboarding failed or partially applied")
		if result == nil {
			// Nothing applied: argument guard or list failure.
			return nil, mapErr(err)
		}
		// Partially applied — the worker must retry until it gets a 200.
		// Fixed message: the wrapped chain can carry DB driver text, and this
		// surface's convention (mapErr) is generic client messages with
		// details logged server-side.
		return nil, huma.Error502BadGateway("offboarding partially applied; retry (the operation is idempotent)")
	}

	out := &OffboardByOwnerOutput{}
	out.Body.IdentitiesDeactivated = result.IdentitiesDeactivated
	out.Body.CredentialsRevoked = result.CredentialsRevoked
	out.Body.ChainsRevokedActingFor = result.ChainsRevokedActingFor
	out.Body.PrincipalIssuers = result.PrincipalIssuers

	return out, nil
}

// revokeUserChainsOp revokes every chain ACTING FOR a person. This is the
// companion to offboard-by-owner, not a duplicate of it: that one revokes the
// agents a person OWNS, which is a different set and misses every chain rooted
// in the person's own session.
//
// With an issuer in the body the match is exact. Without one, the service
// enumerates the issuers the subject actually holds live chains under and
// revokes each, because one person can hold chains under their IdP's issuer
// and under ZeroID's own.
func (a *API) revokeUserChainsOp(ctx context.Context, input *RevokeUserChainsInput) (*RevokeUserChainsOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	out := &RevokeUserChainsOutput{}

	if iss := input.Body.Issuer; iss != "" {
		revoked, rerr := a.credSvc.RevokeAllActiveForPrincipal(ctx, tenant.AccountID, iss, input.ID, input.Body.Reason)
		out.Body.CredentialsRevoked = revoked
		out.Body.Issuers = []string{iss}

		if rerr != nil {
			log.Error().Err(rerr).
				Str("account_id", tenant.AccountID).
				Str("principal_iss", iss).
				Msg("per-principal revocation failed")

			return nil, mapErr(rerr)
		}

		return out, nil
	}

	revoked, issuers, rerr := a.credSvc.RevokeAllActiveForPrincipalSubject(ctx, tenant.AccountID, input.ID, input.Body.Reason)
	out.Body.CredentialsRevoked = revoked
	out.Body.Issuers = issuers

	if rerr != nil {
		log.Error().Err(rerr).
			Str("account_id", tenant.AccountID).
			Int("issuers_found", len(issuers)).
			Int64("credentials_revoked", revoked).
			Msg("per-principal revocation failed or partially applied")

		// Partially applied across issuers: the caller must retry, and the
		// whole operation is idempotent. Same retry-oriented mapping as
		// offboard-by-owner, and a fixed message, because the wrapped chain
		// can carry DB driver text.
		if revoked > 0 {
			return nil, huma.Error502BadGateway("revocation partially applied; retry (the operation is idempotent)")
		}

		return nil, mapErr(rerr)
	}

	return out, nil
}

func (a *API) expireIdentityOp(ctx context.Context, input *IdentityIDInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	identity, err := a.identitySvc.ExpireIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID)
	if err != nil {
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to expire identity")
		return nil, mapErr(err)
	}

	return &IdentityOutput{Body: identity}, nil
}

// ── Discovery: ingestion + lifecycle ──────────────────────────────────────────

type CreateDiscoveredIdentityInput struct {
	Body struct {
		ExternalID   string `json:"external_id" required:"true" minLength:"1" doc:"IdP object id — the reconciliation key (unique within this project)"`
		Origin       string `json:"origin" required:"true" minLength:"1" doc:"External ecosystem the identity was discovered in (e.g. okta, entra, google_workspace). Must not be 'native'."`
		SourceID     string `json:"source_id,omitempty" doc:"Discovery source instance (connector) that found this identity. Enables source-scoped stale pruning when a tenant runs several connectors of one origin."`
		Name         string `json:"name,omitempty" doc:"Human-readable identity name"`
		IdentityType string `json:"identity_type,omitempty" enum:"agent,application,mcp_server,service" doc:"Identity type (default agent)"`
		SubType      string `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy,evaluator,chatbot,assistant,api_service,custom,code_agent" doc:"Sub-type within identity type"`
		TrustLevel   string `json:"trust_level,omitempty" enum:"unverified,verified_third_party" doc:"Trust level (default unverified). first_party is not assertable on the discovery path — connector-sourced trust tops out at verified_third_party."`
		OwnerUserID  string `json:"owner_user_id,omitempty" doc:"Optional owner — discovered identities may be ownerless until adopted"`
		// OwnerResolved attests the connector definitively verified owner
		// attribution against the tenant directory this sync;
		// only then does a reconcile apply owner_user_id/trust_level to a
		// still-discovered row (declaratively, clearing included).
		OwnerResolved bool `json:"owner_resolved,omitempty" doc:"Attests owner_user_id/trust_level carry a definitive directory-verification result for this sync; applies them to still-discovered rows on reconcile"`
		// OwnerOverridesAdoption: see DiscoveredAgentItem.
		OwnerOverridesAdoption bool            `json:"owner_overrides_adoption,omitempty" doc:"With owner_resolved and a non-empty owner_user_id, also sets that owner on an adopted (pending or active) identity, never its trust level, and never clears an owner. Only on the deployer's trusted owner path; 403 otherwise."`
		Framework              string          `json:"framework,omitempty" doc:"Agent framework"`
		Version                string          `json:"version,omitempty" doc:"Agent version string"`
		Publisher              string          `json:"publisher,omitempty" doc:"Agent publisher or organization"`
		Description            string          `json:"description,omitempty" doc:"Human-readable description"`
		Capabilities           json.RawMessage `json:"capabilities,omitempty" doc:"JSON array of capabilities"`
		Labels                 json.RawMessage `json:"labels,omitempty" doc:"JSON object of key-value labels"`
		Metadata               json.RawMessage `json:"metadata,omitempty" doc:"Product-specific metadata"`
	}
}

// DiscoveredIdentityOutput carries the upserted identity plus whether this call
// created it (vs reconciled an existing row) so the discovery service can track
// per-sync create/update counts.
type DiscoveredIdentityOutput struct {
	Body struct {
		Identity *domain.Identity `json:"identity"`
		Created  bool             `json:"created"`
	}
}

func (a *API) ingestDiscoveredIdentityOp(ctx context.Context, input *CreateDiscoveredIdentityInput) (*DiscoveredIdentityOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	origin := domain.Origin(input.Body.Origin)
	if !origin.IsExternal() {
		return nil, huma.Error400BadRequest("origin must be an external ecosystem (not 'native') for a discovered identity")
	}
	// Validate origin shape up front so an invalid value is rejected consistently
	// whether this ingest creates a new row or reconciles an existing one (the
	// reconcile path never reaches RegisterIdentity's ValidOrigin check).
	if !domain.ValidOrigin(input.Body.Origin) {
		return nil, huma.Error400BadRequest("invalid origin: must be a lowercase ecosystem identifier (e.g. okta, entra, google_workspace)")
	}

	trustLevel := domain.TrustLevel(input.Body.TrustLevel)
	if trustLevel != "" && !trustLevel.Valid() {
		return nil, huma.Error400BadRequest("invalid trust_level")
	}
	identityType := domain.IdentityType(input.Body.IdentityType)
	if identityType != "" && !identityType.Valid() {
		return nil, huma.Error400BadRequest("invalid identity_type")
	}
	subType := domain.SubType(input.Body.SubType)
	if subType != "" && !subType.ValidForIdentityType(identityType) {
		return nil, huma.Error400BadRequest("invalid sub_type for the given identity_type")
	}

	identity, created, err := a.identitySvc.UpsertDiscoveredIdentity(ctx, service.DiscoveredIdentityRequest{
		AccountID:              tenant.AccountID,
		ProjectID:              tenant.ProjectID,
		ExternalID:             input.Body.ExternalID,
		Origin:                 origin,
		SourceID:               input.Body.SourceID,
		Name:                   input.Body.Name,
		IdentityType:           identityType,
		SubType:                subType,
		TrustLevel:             trustLevel,
		OwnerUserID:            input.Body.OwnerUserID,
		OwnerResolved:          input.Body.OwnerResolved,
		OwnerOverridesAdoption: input.Body.OwnerOverridesAdoption,
		Framework:              input.Body.Framework,
		Version:                input.Body.Version,
		Publisher:              input.Body.Publisher,
		Description:            input.Body.Description,
		Capabilities:           input.Body.Capabilities,
		Labels:                 input.Body.Labels,
		Metadata:               input.Body.Metadata,
		CreatedBy:              internalMiddleware.GetCallerName(ctx),
	})
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrExternalIDHeldByFirstContact) {
			return nil, huma.Error409Conflict(err.Error())
		}
		if errors.Is(err, service.ErrIdentityAlreadyExists) {
			return nil, huma.Error409Conflict("external_id already belongs to a native identity in this tenant")
		}
		if errors.Is(err, service.ErrIdentityChanged) {
			return nil, huma.Error409Conflict(err.Error())
		}
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if errors.Is(err, service.ErrOwnerWriteNotTrusted) {
			return nil, huma.Error403Forbidden(err.Error())
		}
		log.Error().Err(err).Str("external_id", input.Body.ExternalID).Str("origin", input.Body.Origin).Msg("failed to ingest discovered identity")
		return nil, huma.Error500InternalServerError("failed to ingest discovered identity")
	}

	out := &DiscoveredIdentityOutput{}
	out.Body.Identity = identity
	out.Body.Created = created
	return out, nil
}

type AdoptIdentityInput struct {
	ID   string `path:"id" doc:"Identity UUID"`
	Body struct {
		OwnerUserID        string `json:"owner_user_id" required:"true" minLength:"1" doc:"Human owner to make accountable for the adopted identity"`
		CredentialPolicyID string `json:"credential_policy_id,omitempty" doc:"Optional identity policy to assign at adoption; defaults to the tenant default"`
	}
}

func (a *API) adoptIdentityOp(ctx context.Context, input *AdoptIdentityInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	identity, err := a.identitySvc.AdoptIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID, input.Body.OwnerUserID, input.Body.CredentialPolicyID)
	if err != nil {
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if errors.Is(err, service.ErrPolicyNotFound) {
			return nil, huma.Error400BadRequest("credential policy not found in this tenant")
		}
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to adopt identity")
		return nil, mapErr(err)
	}

	return &IdentityOutput{Body: identity}, nil
}

// DismissIdentityInput is POST /identities/{id}/dismiss. The body is optional:
// without it a pending identity is reverted in place, as before.
type DismissIdentityInput struct {
	ID   string `path:"id" doc:"Identity UUID"`
	Body *struct {
		ReturnToProjectID string `json:"return_to_project_id,omitempty" maxLength:"255" doc:"On a pending identity: the project it returns to as discovered (the deployer's inbox), moved in the same transaction with its WIMSE URI rebuilt and that project's default policy. Ignored on a discovered identity. Omitted or equal to the current project: reverted in place."`
	}
}

func (a *API) dismissIdentityOp(ctx context.Context, input *DismissIdentityInput) (*IdentityOutput, error) {
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	returnTo := ""
	if input.Body != nil {
		returnTo = input.Body.ReturnToProjectID
	}

	identity, err := a.identitySvc.DismissIdentity(ctx, input.ID, tenant.AccountID, tenant.ProjectID, returnTo)
	if err != nil {
		if herr := moveProblemFrom(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Str("identity_id", input.ID).Msg("failed to dismiss identity")
		return nil, mapErr(err)
	}

	return &IdentityOutput{Body: identity}, nil
}

// ── Discovery connector-sync: bulk ingest + stale prune ───────────────────────

// DiscoveredAgentItem is one agent in a bulk discovery ingest — the same shape
// as the single-ingest body.
type DiscoveredAgentItem struct {
	ExternalID   string `json:"external_id" required:"true" minLength:"1" doc:"IdP object id (unique within this project)"`
	Origin       string `json:"origin" required:"true" minLength:"1" doc:"External ecosystem (e.g. okta). Must not be 'native'."`
	SourceID     string `json:"source_id,omitempty" doc:"Discovery source instance (connector)"`
	Name         string `json:"name,omitempty" doc:"Human-readable identity name"`
	IdentityType string `json:"identity_type,omitempty" enum:"agent,application,mcp_server,service" doc:"Identity type (default agent)"`
	SubType      string `json:"sub_type,omitempty" enum:"orchestrator,autonomous,tool_agent,human_proxy,evaluator,chatbot,assistant,api_service,custom,code_agent" doc:"Sub-type"`
	TrustLevel   string `json:"trust_level,omitempty" enum:"unverified,verified_third_party" doc:"Trust level (default unverified). first_party is not assertable on the discovery path."`
	OwnerUserID  string `json:"owner_user_id,omitempty" doc:"Optional owner"`
	// See CreateDiscoveredIdentityInput.OwnerResolved.
	OwnerResolved bool `json:"owner_resolved,omitempty" doc:"Attests owner_user_id/trust_level carry a definitive directory-verification result for this sync"`
	// OwnerOverridesAdoption is for a connector whose platform records who
	// created the agent: the verified creator stays its owner after adoption.
	OwnerOverridesAdoption bool            `json:"owner_overrides_adoption,omitempty" doc:"With owner_resolved and a non-empty owner_user_id, also sets that owner on an adopted (pending or active) identity, never its trust level, and never clears an owner. Only on the deployer's trusted owner path; refused per item otherwise."`
	Framework              string          `json:"framework,omitempty" doc:"Agent framework"`
	Version                string          `json:"version,omitempty" doc:"Agent version"`
	Publisher              string          `json:"publisher,omitempty" doc:"Agent publisher"`
	Description            string          `json:"description,omitempty" doc:"Description"`
	Capabilities           json.RawMessage `json:"capabilities,omitempty" doc:"Capabilities"`
	Labels                 json.RawMessage `json:"labels,omitempty" doc:"Key-value labels"`
	Metadata               json.RawMessage `json:"metadata,omitempty" doc:"Product-specific metadata"`
}

type BatchDiscoveredInput struct {
	Body struct {
		Agents []DiscoveredAgentItem `json:"agents" required:"true" minItems:"1" doc:"Discovered agents enumerated by one connector sync"`
	}
}

type BatchDiscoveredOutput struct {
	Body *service.BulkDiscoveredResult
}

func (a *API) ingestDiscoveredBatchOp(ctx context.Context, input *BatchDiscoveredInput) (*BatchDiscoveredOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}
	createdBy := internalMiddleware.GetCallerName(ctx)

	reqs := make([]service.DiscoveredIdentityRequest, 0, len(input.Body.Agents))
	for _, item := range input.Body.Agents {
		reqs = append(reqs, service.DiscoveredIdentityRequest{
			AccountID:              tenant.AccountID,
			ProjectID:              tenant.ProjectID,
			ExternalID:             item.ExternalID,
			Origin:                 domain.Origin(item.Origin),
			SourceID:               item.SourceID,
			Name:                   item.Name,
			IdentityType:           domain.IdentityType(item.IdentityType),
			SubType:                domain.SubType(item.SubType),
			TrustLevel:             domain.TrustLevel(item.TrustLevel),
			OwnerUserID:            item.OwnerUserID,
			OwnerResolved:          item.OwnerResolved,
			OwnerOverridesAdoption: item.OwnerOverridesAdoption,
			Framework:              item.Framework,
			Version:                item.Version,
			Publisher:              item.Publisher,
			Description:            item.Description,
			Capabilities:           item.Capabilities,
			Labels:                 item.Labels,
			Metadata:               item.Metadata,
			CreatedBy:              createdBy,
		})
	}

	result, err := a.identitySvc.BulkUpsertDiscoveredIdentities(ctx, reqs)
	if err != nil {
		if herr := approvalChannelWriteError(err); herr != nil {
			return nil, herr
		}
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Int("count", len(reqs)).Msg("failed bulk discovered ingest")
		return nil, huma.Error500InternalServerError("failed to ingest discovered identities")
	}
	return &BatchDiscoveredOutput{Body: result}, nil
}

type PruneDiscoveredInput struct {
	Body struct {
		Origin        string   `json:"origin" required:"true" minLength:"1" doc:"External ecosystem to prune within (e.g. okta)"`
		SourceID      string   `json:"source_id" required:"true" minLength:"1" doc:"Discovery source instance (connector) whose sweep this is — scopes the prune to one source"`
		NotSeenSince  string   `json:"not_seen_since" required:"true" doc:"RFC3339 timestamp (the sync start). Still-discovered rows of this source last updated before this are deactivated."`
		AgentSubtypes []string `json:"agent_subtypes,omitempty" required:"false" maxItems:"32" doc:"Optional. Prunes only rows whose metadata.agent_subtype is one of these values (e.g. oauth_app), for a sync that read some of the connector's surfaces and failed others. A row with no agent_subtype is left alone. Absent or empty prunes every subtype."`
	}
}

type PruneDiscoveredOutput struct {
	Body struct {
		Deactivated int `json:"deactivated"`
	}
}

func (a *API) pruneStaleDiscoveredOp(ctx context.Context, input *PruneDiscoveredInput) (*PruneDiscoveredOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	notSeenSince, perr := time.Parse(time.RFC3339, input.Body.NotSeenSince)
	if perr != nil {
		return nil, huma.Error400BadRequest("invalid not_seen_since: must be an RFC3339 timestamp")
	}

	n, err := a.identitySvc.PruneStaleDiscovered(ctx, tenant.AccountID, domain.Origin(input.Body.Origin), input.Body.SourceID, notSeenSince, input.Body.AgentSubtypes)
	if err != nil {
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Msg("failed to prune stale discovered identities")
		return nil, huma.Error500InternalServerError("failed to prune stale discovered identities")
	}

	out := &PruneDiscoveredOutput{}
	out.Body.Deactivated = n
	return out, nil
}

type ReleaseDiscoveredSourceInput struct {
	Body struct {
		Origin   string `json:"origin" required:"true" minLength:"1" doc:"External ecosystem the deleted connector enumerated (e.g. okta)"`
		SourceID string `json:"source_id" required:"true" minLength:"1" doc:"The deleted connector's id — scopes the release to one source"`
	}
}

type ReleaseDiscoveredSourceOutput struct {
	Body struct {
		Released int `json:"released"`
	}
}

func (a *API) releaseDiscoveredSourceOp(ctx context.Context, input *ReleaseDiscoveredSourceInput) (*ReleaseDiscoveredSourceOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	n, err := a.identitySvc.ReleaseDiscoveredSource(ctx, tenant.AccountID, domain.Origin(input.Body.Origin), input.Body.SourceID)
	if err != nil {
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Msg("failed to release discovered source")
		return nil, huma.Error500InternalServerError("failed to release discovered source")
	}

	out := &ReleaseDiscoveredSourceOutput{}
	out.Body.Released = n
	return out, nil
}

type PurgeDiscoveredSourceInput struct {
	Body struct {
		Origin   string `json:"origin" required:"true" minLength:"1" doc:"External ecosystem the deleted connector enumerated (e.g. okta)"`
		SourceID string `json:"source_id" required:"true" minLength:"1" doc:"The deleted connector's id — scopes the purge to one source"`
	}
}

type PurgeDiscoveredSourceOutput struct {
	Body struct {
		Removed int `json:"removed"`
	}
}

func (a *API) purgeDiscoveredSourceOp(ctx context.Context, input *PurgeDiscoveredSourceInput) (*PurgeDiscoveredSourceOutput, error) {
	if err := refuseCallerIdentity(ctx); err != nil {
		return nil, err
	}
	tenant, err := internalMiddleware.GetTenant(ctx)
	if err != nil {
		return nil, huma.Error401Unauthorized("missing tenant context")
	}

	n, err := a.identitySvc.PurgeDiscoveredSource(ctx, tenant.AccountID, domain.Origin(input.Body.Origin), input.Body.SourceID)
	if err != nil {
		if errors.Is(err, service.ErrInvalidIdentityField) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		log.Error().Err(err).Msg("failed to purge discovered source")
		return nil, huma.Error500InternalServerError("failed to purge discovered source")
	}

	out := &PurgeDiscoveredSourceOutput{}
	out.Body.Removed = n
	return out, nil
}
