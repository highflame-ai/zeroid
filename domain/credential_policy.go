package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/uptrace/bun"
)

const (
	// DefaultPolicyName is the well-known name for the auto-created tenant default policy.
	DefaultPolicyName = "default"

	// DefaultPolicyDescription describes the system-created default policy.
	DefaultPolicyDescription = "System default credential policy — applied to agents when no explicit policy is specified"

	// DefaultMaxTTLSeconds is the default token TTL (1 hour).
	DefaultMaxTTLSeconds = 3600

	// DefaultMaxDelegationDepth is the default maximum delegation chain depth.
	// Set generously so out-of-the-box multi-hop agent chains
	// (orchestrator → sub-agent → tool-agent → …) succeed without custom
	// policies. Tenants that require stricter delegation limits attach a
	// narrower policy explicitly. The revocation cascade caps traversal
	// at 50 independently (migration 007).
	DefaultMaxDelegationDepth = 5
)

// DefaultAllowedGrantTypes returns the grant types permitted by the default
// policy. It covers every NHI-facing grant so that out-of-the-box tenants can
// exercise the full OAuth surface without authoring a policy first. Tenants
// who want to restrict grants (e.g. block delegation, disallow API keys)
// must author a custom policy and attach it at identity registration.
//
// authorization_code and refresh_token are omitted because they flow through
// oauth_clients (not identities) and are gated by the client's grant_types.
func DefaultAllowedGrantTypes() []string {
	return []string{
		string(GrantTypeClientCredentials),
		string(GrantTypeAPIKey),
		string(GrantTypeJWTBearer),
		string(GrantTypeTokenExchange),
		// CIBA joined when bound-client redemption started enforcing the
		// identity's credential policy (the anchoring change): without it,
		// every bound client under a tenant-default policy would be refused.
		// NOTE for upgrades: default-policy rows are created once and do not
		// self-heal — tenants whose stored default predates this entry must
		// add the CIBA grant to that policy to use bound-client CIBA.
		string(GrantTypeCIBA),
	}
}

// CredentialPolicy defines governance constraints enforced at token issuance time.
// Policies are reusable templates assigned to API keys via credential_policy_id.
// When an API key is used for token exchange, ZeroID checks every constraint
// before signing the JWT.
type CredentialPolicy struct {
	bun.BaseModel `bun:"table:credential_policies,alias:cp"`

	ID                  string   `bun:"id,pk,type:uuid"                  json:"id"`
	AccountID           string   `bun:"account_id,type:varchar(255)"     json:"account_id"`
	ProjectID           string   `bun:"project_id,type:varchar(255)"     json:"project_id"`
	Name                string   `bun:"name,type:varchar(255)"           json:"name"`
	Description         string   `bun:"description,type:text"            json:"description,omitempty"`
	MaxTTLSeconds       int      `bun:"max_ttl_seconds"                  json:"max_ttl_seconds"`
	AllowedGrantTypes   []string `bun:"allowed_grant_types,array"        json:"allowed_grant_types"`
	AllowedScopes       []string `bun:"allowed_scopes,array"             json:"allowed_scopes,omitempty"`
	RequiredTrustLevel  string   `bun:"required_trust_level,type:varchar(50)"  json:"required_trust_level,omitempty"`
	RequiredAttestation string   `bun:"required_attestation,type:varchar(50)"  json:"required_attestation,omitempty"`
	MaxDelegationDepth  int      `bun:"max_delegation_depth"             json:"max_delegation_depth"`
	// Source names what created this policy — e.g. "discovery" for one auto-derived
	// at adoption. Empty/NULL for user-authored policies.
	// nullzero: an empty Source must persist as SQL NULL, not '' — the partial
	// indexes key on `source IS NULL` (user policies) vs `IS NOT NULL` (derived).
	Source string `bun:"source,type:varchar(50),nullzero"      json:"source,omitempty"`
	// SourceKey is a derived policy's stable dedup identity WITHIN its source (a
	// posture hash), so re-derivation reuses the same row while the display name
	// stays human-readable. Unique per (account, project, source) when set.
	SourceKey string `bun:"source_key,type:varchar(255),nullzero" json:"source_key,omitempty"`
	IsActive  bool   `bun:"is_active"                    json:"is_active"`
	// ExpiresAt time-bounds the policy. EnforcePolicy treats an expired
	// policy the same as an inactive one — identity policy, per-key policy,
	// or both. NULL means "no expiry".
	ExpiresAt *time.Time `bun:"expires_at"                       json:"expires_at,omitempty"`
	// JWTTyp chooses the access token's JOSE `typ` header, under either token
	// profile: JWTTypAccessToken (the default when empty, RFC 9068 §2.1) or
	// JWTTypJWT for agents whose tokens must stay valid JWT-SVIDs (JWT-SVID
	// §2.3 allows only JWT or JOSE). The two specs disagree and a token can
	// satisfy only one.
	JWTTyp string `bun:"jwt_typ,type:varchar(10),nullzero" json:"jwt_typ,omitempty"`
	// RequiredPrincipalType requires that the chain a token belongs to is
	// rooted in a person: "" (any, the default) or "user". Checked for every
	// grant the identity uses, so an agent that requires a user subject can
	// neither mint its own workload token nor accept one in an exchange — the
	// authority-laundering path (P3). Those two are the whole set: the
	// personal-agent "owner" requirement was cancelled before it shipped.
	RequiredPrincipalType string `bun:"required_principal_type,type:varchar(20),nullzero" json:"required_principal_type,omitempty"`
	// UserGrantScopes caps what this identity may hold for a person — tokens
	// whose principal is a user, held as client or current actor — while
	// AllowedScopes keeps capping its own authority (D10). Empty means no
	// extra cap: the person's own grant bounds the chain. Applied only where
	// that grant is itself bounded (a delegated user chain, ID-JAG,
	// authorization_code and refresh); see IssueRequest.UserGrantBounded.
	UserGrantScopes []string `bun:"user_grant_scopes,array" json:"user_grant_scopes,omitempty"`
	// AllowedResources lists the resource servers (RFC 8707 resource
	// indicators) a token governed by this policy may be bound to, compared
	// byte for byte. When set, every token must carry a resource binding drawn
	// from it: a request naming another resource, or none, is refused with
	// invalid_target, since an unbound token is accepted everywhere. Empty
	// means no restriction.
	AllowedResources []string `bun:"allowed_resources,array" json:"allowed_resources,omitempty"`
	// AAuthPersonServer is the AAuth person server of the agents this policy
	// governs: the ps claim of the agent tokens they are issued, and where
	// ZeroID revokes those tokens (protocol draft, "Token Revocation"). An
	// AAuth server identifier (https, host only), or empty for agents with
	// no person server.
	AAuthPersonServer string `bun:"aauth_person_server,type:text,nullzero" json:"aauth_person_server,omitempty"`
	// AAuthConsentTTLSeconds is how long the ZeroID Person Server remembers
	// a person's approval of an agent this policy governs, for a resource.
	// Zero means the Person Server's default (aauth.person_server).
	AAuthConsentTTLSeconds int `bun:"aauth_consent_ttl_seconds,nullzero" json:"aauth_consent_ttl_seconds,omitempty"`
	// AAuthPreapprovedScopes are the resource scopes the ZeroID Person
	// Server issues the agents this policy governs an auth token for with
	// no prompt, at a resource their person has approved them for (the
	// person token they present proves it). Empty means every scope asks.
	AAuthPreapprovedScopes []string `bun:"aauth_preapproved_scopes,array" json:"aauth_preapproved_scopes,omitempty"`
	// AAuthAllowedResources are the resources (AAuth server identifiers)
	// the ZeroID Person Server may ask a person about for the agents this
	// policy governs. A request for any other is refused before anyone is
	// asked. Empty means any resource.
	AAuthAllowedResources []string  `bun:"aauth_allowed_resources,array" json:"aauth_allowed_resources,omitempty"`
	CreatedAt             time.Time `bun:"created_at,nullzero,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt             time.Time `bun:"updated_at,nullzero,notnull,default:current_timestamp" json:"updated_at"`
}

// Access token `typ` header values a credential policy may choose.
const (
	// JWTTypAccessToken is the RFC 9068 §2.1 type of a JWT access token, and
	// the rfc8693 profile's default.
	JWTTypAccessToken = "at+jwt"
	// JWTTypJWT keeps the token a conformant JWT-SVID (JWT-SVID §2.3), and is
	// what the legacy profile always issues.
	JWTTypJWT = "JWT"
)

// ClaimExchangeOnly is the claim, always true, that marks a token as an
// assertion for a third party (service_tokens.exchange_only_resources). It is
// signed into the token so ZeroID keeps refusing it as an access token after
// the resource leaves the configuration.
const ClaimExchangeOnly = "exchange_only"

// ValidJWTTyp reports whether v is a typ a policy may choose; empty means the
// profile default.
func ValidJWTTyp(v string) bool {
	return v == "" || v == JWTTypAccessToken || v == JWTTypJWT
}

// IsExpired reports whether the policy has aged out. A nil ExpiresAt
// means "no expiry" and is never expired.
func (p *CredentialPolicy) IsExpired() bool {
	if p == nil || p.ExpiresAt == nil {
		return false
	}
	return !time.Now().Before(*p.ExpiresAt)
}

// ValidateEndpointURL checks raw against AAuth 1.0's rules for an endpoint
// URL ("Endpoint and Other URLs"): https, with a host, and no userinfo,
// query or fragment.
func ValidateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("must be an https URL without userinfo, query or fragment, got %q", raw)
	}
	return nil
}

// ValidateServerIdentifier checks s against the AAuth server identifier rules
// (https, scheme and host only: no port, path, query, fragment, userinfo or
// trailing slash, lower case) and returns its host.
func ValidateServerIdentifier(s string) (string, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "", err
	case u.Scheme != "https":
		return "", errors.New("not https")
	case u.Host == "" || u.Port() != "" || strings.Contains(u.Host, ":"):
		return "", errors.New("no host, or a port")
	case u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.HasSuffix(s, "/") || strings.ContainsAny(s, "?#%@"):
		return "", errors.New("more than scheme and host")
	case s != strings.ToLower(s):
		return "", errors.New("not lower case")
	}
	// An internationalized name in its ASCII form (A-labels, RFC 5890).
	for _, c := range u.Host {
		if c > 0x7f {
			return "", errors.New("not ASCII: use the A-label (xn--) form")
		}
	}
	return u.Host, nil
}

// GetID is the policy's id, or "" for no policy.
func (p *CredentialPolicy) GetID() string {
	if p == nil {
		return ""
	}
	return p.ID
}
