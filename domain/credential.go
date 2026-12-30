package domain

import (
	"time"

	"github.com/uptrace/bun"
)

// Audit-retention window bounds for issued_credentials. One source of truth
// for the "evidence clock" default and ceiling, referenced by the koanf
// default, Config.Validate, and CredentialService's clamp so the three can't
// silently diverge.
const (
	// DefaultAuditRetentionDays is the retention applied when
	// token.audit_retention_days is absent or 0. ~400 days mirrors the
	// signing-credentials retention default. NOTE: migration 037's backfill
	// hardcodes 400 (a migration can't read config); a deployment running a
	// non-default window must re-stamp historical rows out-of-band.
	DefaultAuditRetentionDays = 400
	// MaxAuditRetentionDays caps the window. Past ~106751 days the
	// days→time.Duration conversion overflows int64 into a negative
	// duration, which would stamp retention BEFORE expiry and erase the
	// evidence window the knob exists to protect. 36500 (~100y) is a
	// generous practical ceiling well below the overflow point.
	MaxAuditRetentionDays = 36500
)

// GrantType represents the OAuth2 grant type used to issue a credential.
type GrantType string

const (
	// GrantTypeClientCredentials is the standard machine-to-machine OAuth2 grant (RFC 6749 §4.4).
	GrantTypeClientCredentials GrantType = "client_credentials"
	// GrantTypeJWTBearer is the JWT assertion grant for bootstrapping without a shared secret (RFC 7523).
	GrantTypeJWTBearer GrantType = "jwt_bearer"
	// GrantTypeTokenExchange is used for workload token delegation (RFC 8693).
	GrantTypeTokenExchange GrantType = "token_exchange"
	// GrantTypeAPIKey is used for SDK/CLI authentication via zid_sk_* API keys.
	// Requires RSA keys to be configured.
	GrantTypeAPIKey GrantType = "api_key"
	// GrantTypeAuthorizationCode is the standard PKCE authorization code grant (RFC 6749 §4.1).
	// Used by CLI and MCP clients. MCP clients also receive a refresh token.
	GrantTypeAuthorizationCode GrantType = "authorization_code"
	// GrantTypeRefreshToken is used to rotate refresh tokens for long-lived sessions (RFC 6749 §6).
	// Implements family-based rotation with reuse detection.
	GrantTypeRefreshToken GrantType = "refresh_token"
	// GrantTypeAssertedTenant is the stored form of the asserted-tenant grant
	// (GrantTypeAssertedTenantURN), in which a deployment's own service names
	// the tenant it acts in. It is recorded on the credential row and in the
	// grant_type claim. Credential policies cannot name it: server
	// configuration governs the grant, not a tenant's policy.
	GrantTypeAssertedTenant GrantType = "asserted_tenant"
	// GrantTypeAAuthAgent is the stored form of an AAuth agent token
	// (aa-agent+jwt) minted at the Agent Provider endpoint, POST /ap/token
	// (internal/aauth/agentprovider). It is issued only there, never by an
	// admin issue or a rotation. A tenant opts in by listing it in a
	// credential policy's allowed_grant_types; the default policy does not.
	GrantTypeAAuthAgent GrantType = "aauth_agent"
	// GrantTypeAAuthBridge is the stored form of an OAuth access token
	// exchanged for an AAuth agent token at the token endpoint
	// (GrantTypeAAuthBridgeURN). It is always the child of that agent token
	// (parent_jti), so revoking the agent token revokes it. A tenant opts in
	// separately, by listing it beside aauth_agent.
	GrantTypeAAuthBridge GrantType = "aauth_bridge"
	// GrantTypeAAuthSubagent is the stored form of an AAuth sub-agent token
	// (an aa-agent+jwt with parent_agent) minted at POST /ap/subagent for a
	// parent agent token. It is always the child of that agent token
	// (parent_jti), so revoking the parent revokes it. A tenant opts in
	// separately, by listing it beside aauth_agent.
	GrantTypeAAuthSubagent GrantType = "aauth_subagent"
	// GrantTypeAAuthPerson is the stored form of an AAuth person token
	// (aa-person+jwt) issued at the Person Server's POST /ps/person
	// (internal/aauth/personserver) once the agent's person has consented.
	// For an agent of this deployment's Agent Provider it is the child of the
	// agent token that asked for it (parent_jti), so revoking that agent
	// token revokes it; a remote agent's token has no row here. A tenant opts
	// in separately, by listing it beside aauth_agent.
	GrantTypeAAuthPerson GrantType = "aauth_person"
	// GrantTypeAAuthAuth is the stored form of an AAuth auth token
	// (aa-auth+jwt) issued at the Person Server's POST /ps/token for a
	// resource's resource token. It is always the child of the person token
	// behind it (parent_jti): the one the agent presented, or the one the
	// auth token it presented was issued on. Revoking that person token, or
	// the agent token above it, revokes it. A tenant
	// opts in separately, by listing it beside aauth_person.
	GrantTypeAAuthAuth GrantType = "aauth_auth"
	// GrantTypeAAuthRefresh is a credential policy opt-in, never a stored
	// grant: listed beside aauth_agent, it lets an enrolled agent key refresh
	// its agent token at POST /ap/refresh without a fresh platform token
	// (the bootstrap draft's two-key refresh). Refreshed tokens are stored as
	// aauth_agent, children of the enrollment's first token.
	GrantTypeAAuthRefresh GrantType = "aauth_refresh"
)

// GrantTypeAAuthBridgeURN is the grant_type a client sends to exchange an
// AAuth agent token for an OAuth access token.
const GrantTypeAAuthBridgeURN = "urn:highflame:params:oauth:grant-type:aauth-agent-token"

// IsAAuth reports whether g, in its short or URN form, is minted only by the
// AAuth endpoints.
func (g GrantType) IsAAuth() bool {
	n := NormalizeGrantType(string(g))
	return n == GrantTypeAAuthAgent || n == GrantTypeAAuthBridge || n == GrantTypeAAuthSubagent || n == GrantTypeAAuthPerson ||
		n == GrantTypeAAuthAuth || n == GrantTypeAAuthRefresh
}

// IsAAuthAgentToken reports whether g is stored for an aa-agent+jwt: an
// agent token or a sub-agent token.
func (g GrantType) IsAAuthAgentToken() bool {
	n := NormalizeGrantType(string(g))
	return n == GrantTypeAAuthAgent || n == GrantTypeAAuthSubagent
}

// RequiresParent reports whether g is always issued under a parent token
// (parent_jti): a bridge or sub-agent token under an agent token, an auth
// token under the person token behind the token its agent presented. A
// person token has one when
// its agent's token is this deployment's, none for a remote agent's.
func (g GrantType) RequiresParent() bool {
	n := NormalizeGrantType(string(g))
	return n == GrantTypeAAuthBridge || n == GrantTypeAAuthSubagent || n == GrantTypeAAuthAuth
}

// IsAAuthSigned reports whether g is stored for a token an AAuth role signs
// with its own key: an agent, sub-agent, person or auth token.
func (g GrantType) IsAAuthSigned() bool {
	n := NormalizeGrantType(string(g))
	return g.IsAAuthAgentToken() || n == GrantTypeAAuthPerson || n == GrantTypeAAuthAuth
}

// GrantTypeAssertedTenantURN is the grant_type a client sends for the
// asserted-tenant grant.
const GrantTypeAssertedTenantURN = "urn:highflame:params:oauth:grant-type:asserted-tenant"

// urnToShortGrantType maps OAuth2 URN grant type identifiers to their canonical short forms.
var urnToShortGrantType = map[string]GrantType{
	"urn:ietf:params:oauth:grant-type:jwt-bearer":     GrantTypeJWTBearer,
	"urn:ietf:params:oauth:grant-type:token-exchange": GrantTypeTokenExchange,
	GrantTypeAAuthBridgeURN:                           GrantTypeAAuthBridge,
}

// allValidGrantTypes is the set of all recognised canonical short forms.
var allValidGrantTypes = map[GrantType]bool{
	GrantTypeClientCredentials: true,
	GrantTypeJWTBearer:         true,
	GrantTypeTokenExchange:     true,
	GrantTypeAPIKey:            true,
	GrantTypeAuthorizationCode: true,
	GrantTypeRefreshToken:      true,
	GrantTypeCIBA:              true,
	GrantTypeAAuthAgent:        true,
	GrantTypeAAuthBridge:       true,
	GrantTypeAAuthSubagent:     true,
	GrantTypeAAuthPerson:       true,
	GrantTypeAAuthAuth:         true,
	GrantTypeAAuthRefresh:      true,
}

// NormalizeGrantType converts a grant type string to its canonical short form.
// Accepts both URN forms (e.g. "urn:ietf:params:oauth:grant-type:jwt-bearer")
// and short forms (e.g. "jwt_bearer"). Returns the input unchanged if not recognised.
func NormalizeGrantType(gt string) GrantType {
	if short, ok := urnToShortGrantType[gt]; ok {
		return short
	}
	return GrantType(gt)
}

// IsValidGrantType reports whether gt is a recognised grant type.
// Accepts both URN and short forms.
func IsValidGrantType(gt string) bool {
	return allValidGrantTypes[NormalizeGrantType(gt)]
}

// IssuedCredential represents a JWT credential issued to an identity.
// It is persisted for introspection, revocation, and audit purposes.
type IssuedCredential struct {
	bun.BaseModel `bun:"table:issued_credentials,alias:ic"`

	ID         string    `bun:"id,pk,type:uuid"              json:"id"`
	IdentityID *string   `bun:"identity_id,type:uuid"        json:"identity_id,omitempty"`
	AccountID  string    `bun:"account_id,type:varchar(255)" json:"account_id"`
	ProjectID  string    `bun:"project_id,type:varchar(255)" json:"project_id"`
	JTI        string    `bun:"jti,type:varchar(255),unique"  json:"jti"`
	Subject    string    `bun:"subject,type:text"             json:"subject"`
	IssuedAt   time.Time `bun:"issued_at,nullzero,notnull,default:current_timestamp" json:"issued_at"`
	// InsertedAt is when the row was written, by the database's clock
	// (migration 092's default); never written from here. Mapped so that
	// raw "ic.*" scans (the delegation graph) find the column.
	InsertedAt      time.Time  `bun:"inserted_at,scanonly" json:"-"`
	ExpiresAt       time.Time  `bun:"expires_at,nullzero,notnull"   json:"expires_at"`
	TTLSeconds      int        `bun:"ttl_seconds"                   json:"ttl_seconds"`
	Scopes          []string   `bun:"scopes,array"                  json:"scopes"`
	IsRevoked       bool       `bun:"is_revoked"                    json:"is_revoked"`
	RevokedAt       *time.Time `bun:"revoked_at"                    json:"revoked_at,omitempty"`
	RevokeReason    string     `bun:"revoke_reason,type:text"       json:"revoke_reason,omitempty"`
	GrantType       GrantType  `bun:"grant_type,type:varchar(50)"   json:"grant_type"`
	DelegationDepth int        `bun:"delegation_depth"              json:"delegation_depth"`
	// ParentJTI is NULL, not '', for a credential with no parent: the cascade
	// walk's partial index and planner stats assume undelegated rows are NULL.
	ParentJTI string `bun:"parent_jti,type:varchar(255),nullzero" json:"parent_jti,omitempty"`
	// DelegatedByWIMSEURI records the orchestrator that delegated authority (RFC 8693 token_exchange).
	// NULL, not '', when nothing delegated: its index is partial on IS NOT NULL.
	DelegatedByWIMSEURI string `bun:"delegated_by_wimse_uri,type:text,nullzero" json:"delegated_by_wimse_uri,omitempty"`
	// MissionID is a stable, opaque identifier for a delegation tree —
	// equal to the root credential's JTI today; consumers MUST treat it
	// as opaque so the population scheme can evolve. Denormalised onto
	// every credential in the tree so workflow-scoped audit queries are
	// O(1) instead of walking the parent_jti chain. Issue #81.
	MissionID string `bun:"mission_id,type:varchar(255),nullzero" json:"mission_id,omitempty"`
	// DPoPKeyThumbprint is the base64url JWK thumbprint (RFC 7638 SHA-256) of
	// the DPoP key bound to this credential (RFC 9449 §6.1). Empty for plain
	// Bearer tokens. When non-empty, the access token carries a cnf.jkt claim
	// and must be presented with a valid DPoP proof at the protected resource.
	DPoPKeyThumbprint string `bun:"dpop_key_thumbprint,type:text" json:"dpop_key_thumbprint,omitempty"`
	// Audience is the token's aud: the issuer when none was asked for. AAuth
	// 1.0 requires a Person Server to record it for each person token ("Person
	// Token", Retention), and rotation refuses a credential bound to one.
	// Empty on AAuth tokens without one and on rows from before it was
	// recorded.
	Audience []string `bun:"audience,array" json:"audience,omitempty"`
	// ClientID is the token's client_id claim, FederatedClientAuth says it has a
	// client_auth claim, and ResourceBound a resource claim. Rotation carries
	// the first two over and refuses the third. Unset on rows from before they
	// were recorded.
	ClientID            string `bun:"client_id,nullzero" json:"client_id,omitempty"`
	FederatedClientAuth bool   `bun:"federated_client_auth" json:"-"`
	ResourceBound       bool   `bun:"resource_bound" json:"-"`
	// AccessTokenAlg is the signing algorithm the token request asked for, so
	// rotation can keep it. Empty when it asked for none.
	AccessTokenAlg string `bun:"access_token_alg,nullzero" json:"-"`
	// APIKeyID is the API key an api_key grant issued the token from. Revoking
	// the key revokes the token. Empty for every other grant and on rows from
	// before it was recorded.
	APIKeyID string `bun:"api_key_id,type:uuid,nullzero" json:"-"`
	// AuditRetentionUntil is the evidence clock, decoupled from ExpiresAt
	// (the operational clock): how long the row remains queryable so the
	// delegation graph (parent_jti walks, mission_id aggregates) survives
	// token expiry. The cleanup worker prunes on this, not ExpiresAt. Nil on
	// rows written before migration 037; those fall back to the legacy
	// expires_at prune rule.
	AuditRetentionUntil *time.Time `bun:"audit_retention_until" json:"audit_retention_until,omitempty"`
	// PrincipalType, PrincipalSub and PrincipalIss record the principal whose
	// authority this credential's chain uses (RFC 8693 §4.1): the RFC 9493
	// issuer-plus-subject pair, and whether it is a person or a workload.
	// Written for every credential whatever the tenant's token profile, and
	// copied unchanged down a delegation chain, so revoking a person reaches
	// every chain acting for them in one indexed lookup. Empty on rows written
	// before migration 048. PrincipalSub differs from Subject, which is always
	// the identity's WIMSE URI.
	PrincipalType PrincipalType `bun:"principal_type,type:varchar(20),nullzero" json:"principal_type,omitempty"`
	PrincipalSub  string        `bun:"principal_sub,type:text,nullzero"         json:"principal_sub,omitempty"`
	PrincipalIss  string        `bun:"principal_iss,type:text,nullzero"         json:"principal_iss,omitempty"`
	// RefreshFamilyID is the refresh-token family this access token was issued
	// under: the authorization_code exchange that started the family, every
	// refresh_token rotation within it, and the external-principal exchange
	// when it mints a refresh token. Revoking the family (refresh-token reuse,
	// authorization-code replay) revokes these access tokens with it. Empty
	// for every other grant and for rows written before migration 055.
	RefreshFamilyID string `bun:"refresh_family_id,type:uuid,nullzero" json:"refresh_family_id,omitempty"`
	// StatusListIdx is this credential's bit position in the deployment's
	// OAuth Token Status List (draft-ietf-oauth-status-list). It is allocated
	// from a sequence at issuance and never reused, so the position the
	// token's status_list claim names stays valid for the token's whole life.
	// Nil on rows written while the deployment published no list: those tokens
	// carry no claim, and a verifier has nothing to read for them.
	StatusListIdx *int64 `bun:"status_list_idx,nullzero" json:"status_list_idx,omitempty"`
}
