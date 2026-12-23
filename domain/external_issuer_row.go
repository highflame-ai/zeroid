package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"
)

// IssuerKind says what an external issuer's tokens name.
type IssuerKind string

const (
	// IssuerKindPerson is an IdP whose ID-JAGs and ID tokens name people.
	IssuerKindPerson IssuerKind = "person"
	// IssuerKindWorkload is a client-assertion issuer for workloads.
	IssuerKindWorkload IssuerKind = "workload"
	// IssuerKindAAuthAgentProvider is a remote AAuth Agent Provider whose
	// agents ZeroID's Person Server acts for: its agent tokens (aa-agent+jwt,
	// under AAuthAgentProviderAlgorithms) are verified against the keys its
	// /.well-known/aauth-agent.json names, and each agent maps to an identity
	// through a binding on its agent identifier.
	IssuerKindAAuthAgentProvider IssuerKind = "aauth_agent_provider"
)

// Valid reports whether k is a known kind.
func (k IssuerKind) Valid() bool {
	return k == IssuerKindPerson || k == IssuerKindWorkload || k == IssuerKindAAuthAgentProvider
}

// AAuthAgentProviderAlgorithms are the algorithms an AAuth Agent Provider
// row may accept, its default: AAuth's (internal/aauth.SupportedAlgs, which
// a test keeps equal). A row may narrow them.
var AAuthAgentProviderAlgorithms = []string{"Ed25519", "ES256", "ES384", "RS256"}

// IssuerSource says who created an external issuer.
type IssuerSource string

const (
	IssuerSourceAdmin     IssuerSource = "admin"
	IssuerSourceConnector IssuerSource = "connector"
	// IssuerSourceConfig marks a static external_issuers entry. Never stored.
	IssuerSourceConfig IssuerSource = "config"
)

// FirstContactMode says what a credential that verified under an enabled
// issuer row does when no enabled binding maps its subject key. See
// docs/external-issuers.md, "First contact".
type FirstContactMode string

const (
	// FirstContactOff refuses the credential, as with no binding. The default.
	FirstContactOff FirstContactMode = "off"
	// FirstContactDiscover registers a discovered identity with a disabled
	// binding, then refuses the credential as it refuses any unadopted agent.
	// A subject that already has a binding is left as it is.
	FirstContactDiscover FirstContactMode = "discover"
	// FirstContactAdopt registers an active identity under the row's mapping
	// (project, owner and, when the row names one, credential policy), with
	// an enabled binding, and serves the request.
	// An agent that already has a discovered identity in the mapped project,
	// bound under the row but not enabled, is adopted under the same mapping
	// instead (standing adoption). Setting it on a row is the adoption
	// decision for every agent the row's issuer vouches for.
	FirstContactAdopt FirstContactMode = "adopt"
)

// Valid reports whether m is a known mode.
func (m FirstContactMode) Valid() bool {
	return m == FirstContactOff || m == FirstContactDiscover || m == FirstContactAdopt
}

// On reports whether first contact registers anything.
func (m FirstContactMode) On() bool {
	return m == FirstContactDiscover || m == FirstContactAdopt
}

// Defaults for an external issuer row.
const (
	DefaultIssuerMaxTokenAgeSeconds  = 600
	DefaultIssuerJWKSCacheTTLSeconds = 300
)

// ExternalIssuer is a trusted issuer owned by one account.
// See docs/external-issuers.md.
type ExternalIssuer struct {
	bun.BaseModel `bun:"table:external_issuers,alias:ei"`

	ID                 string              `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	AccountID          string              `bun:"account_id,notnull"                        json:"account_id"`
	Issuer             string              `bun:"issuer,notnull"                            json:"issuer"`
	Kind               IssuerKind          `bun:"kind,notnull"                              json:"kind"`
	DisplayName        string              `bun:"display_name,notnull"                      json:"display_name"`
	JWKSURI            string              `bun:"jwks_uri,notnull"                          json:"jwks_uri"`
	Audiences          []string            `bun:"audiences,array"                           json:"audiences"`
	Algorithms         []string            `bun:"algorithms,array"                          json:"algorithms"`
	ClaimMapping       map[string]string   `bun:"claim_mapping,type:jsonb,notnull"          json:"claim_mapping"`
	PropagateClaims    []string            `bun:"propagate_claims,array"                    json:"propagate_claims"`
	ClaimConstraints   map[string][]string `bun:"claim_constraints,type:jsonb,notnull"      json:"claim_constraints"`
	ConstraintsKey     string              `bun:"constraints_key,notnull"                   json:"-"`
	MaxTokenAgeSeconds int                 `bun:"max_token_age_seconds,notnull"             json:"max_token_age_seconds"`
	// TrustEmail makes the issuer vouch for its own email claim: a person
	// token that carries an email but no email_verified claim counts as
	// verified. An explicit email_verified=false is never overridden.
	TrustEmail          bool         `bun:"trust_email,notnull"                       json:"trust_email"`
	JWKSCacheTTLSeconds int          `bun:"jwks_cache_ttl_seconds,notnull"            json:"jwks_cache_ttl_seconds"`
	Source              IssuerSource `bun:"source,notnull"                            json:"source"`
	SourceRef           string       `bun:"source_ref,notnull"                        json:"source_ref"`
	Enabled             bool         `bun:"enabled,notnull"                           json:"enabled"`
	// HeldSince is when the row was first enabled, which is when it took its
	// issuer (or a shared issuer's pinned values) from every other account.
	// It keeps them while disabled, so disabling a row never hands its issuer
	// to another account; a row never enabled holds nothing. Nil until then.
	HeldSince *time.Time `bun:"held_since"                                json:"-"`
	// FirstContact and its mapping: the project an agent first seen through
	// this row is registered into and, for adopt, its owner and the
	// credential policy it is assigned (empty: none, so the project's default
	// policy governs it). A disabled row registers nothing, whatever the
	// mode. FirstContactUpdatedBy and FirstContactUpdatedAt say who last
	// changed any of the four, and when: the person accountable for what the
	// row's standing adoption does (empty and nil until then).
	FirstContact                   FirstContactMode `bun:"first_contact,notnull"                      json:"first_contact"`
	FirstContactProjectID          string           `bun:"first_contact_project_id,notnull"           json:"first_contact_project_id"`
	FirstContactOwnerUserID        string           `bun:"first_contact_owner_user_id,notnull"        json:"first_contact_owner_user_id"`
	FirstContactCredentialPolicyID string           `bun:"first_contact_credential_policy_id,notnull" json:"first_contact_credential_policy_id"`
	FirstContactUpdatedBy          string           `bun:"first_contact_updated_by,notnull"           json:"first_contact_updated_by"`
	FirstContactUpdatedAt          *time.Time       `bun:"first_contact_updated_at"                   json:"first_contact_updated_at,omitempty"`
	CreatedBy                      string           `bun:"created_by,notnull"                        json:"created_by"`
	UpdatedBy                      string           `bun:"updated_by,notnull"                        json:"updated_by"`
	CreatedAt                      time.Time        `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt                      time.Time        `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
	DeletedAt                      *time.Time       `bun:"deleted_at"                                json:"-"`
	// AcceptedAudience is one further aud value a workload assertion verified
	// under this row may carry in place of ZeroID's issuer or token endpoint:
	// for a platform that cannot mint a token for a chosen audience. Empty
	// (the default) accepts none. Workload rows only. Only this row accepts
	// it. AcceptedAudienceUpdatedBy and AcceptedAudienceUpdatedAt say who last
	// changed it, and when (empty and nil until then).
	AcceptedAudience          string     `bun:"accepted_audience,notnull"            json:"accepted_audience"`
	AcceptedAudienceUpdatedBy string     `bun:"accepted_audience_updated_by,notnull" json:"accepted_audience_updated_by"`
	AcceptedAudienceUpdatedAt *time.Time `bun:"accepted_audience_updated_at"         json:"accepted_audience_updated_at,omitempty"`
}

// IssuerBinding maps a credential's runtime subject key, under one issuer
// row, to a ZeroID identity.
type IssuerBinding struct {
	bun.BaseModel `bun:"table:external_issuer_bindings,alias:eib"`

	ID         string `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	AccountID  string `bun:"account_id,notnull"                        json:"account_id"`
	IssuerID   string `bun:"issuer_id,type:uuid,notnull"               json:"issuer_id"`
	SubjectKey string `bun:"subject_key,notnull"                       json:"subject_key"`
	IdentityID string `bun:"identity_id,type:uuid,notnull"             json:"identity_id"`
	Enabled    bool   `bun:"enabled,notnull"                           json:"enabled"`
	// ExplicitlyDisabled records an admin's decision to disable, as opposed
	// to disabled only because the identity was not active yet.
	ExplicitlyDisabled bool       `bun:"explicitly_disabled,notnull" json:"explicitly_disabled"`
	DeletedAt          *time.Time `bun:"deleted_at"                  json:"-"`
	CreatedBy          string     `bun:"created_by,notnull"                        json:"created_by"`
	UpdatedBy          string     `bun:"updated_by,notnull"                        json:"updated_by"`
	CreatedAt          time.Time  `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt          time.Time  `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
}

// Length caps. URLs and subject keys sit in btree indexes (about 2.7 kB per
// entry); the rest bound what a row carries.
const (
	MaxIssuerURLBytes   = 2000
	MaxSubjectKeyBytes  = 2000
	maxClaimNameBytes   = 128
	maxClaimValueBytes  = 256
	maxClaimValues      = 50
	maxConstraintClaims = 20
	maxAudiences        = 50
	// MaxAcceptedAudienceBytes caps accepted_audience. A platform's own
	// audience is a short id or URL (a workspace id, a cluster's API server).
	MaxAcceptedAudienceBytes = 512
)

// IssuerValidationError is a refused issuer write. Code is the stable
// machine-readable reason documented in docs/external-issuers.md.
type IssuerValidationError struct {
	Code    string
	Message string
}

func (e *IssuerValidationError) Error() string { return e.Message }

func issuerInvalid(code, format string, args ...any) error {
	return &IssuerValidationError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// IssuerValidation is what row validation needs from the deployment.
type IssuerValidation struct {
	// AllowHTTP admits http URLs, for a deployment that allows private
	// endpoints (local development against a mock IdP).
	AllowHTTP bool
	// PinClaim is the shared-issuer list's pinning claim for this issuer, or
	// "" for a customer-unique issuer.
	PinClaim string
	// JWKSURIPending skips jwks_uri, which is discovered after validation.
	JWKSURIPending bool
	// SelfIssuers are the issuers that name this server (ZeroID's, and the
	// AAuth Agent Provider's when it has its own). accepted_audience may name
	// none of them or their token endpoints.
	SelfIssuers []string
}

// ValidateIssuerURL checks an issuer or JWKS URL the way Validate does.
func ValidateIssuerURL(raw string, allowHTTP bool) error {
	if err := checkIssuerURL(raw, allowHTTP); err != nil {
		return issuerInvalid("invalid_issuer", "issuer %v", err)
	}
	return nil
}

// unpinnableClaims cannot pin an issuer to a customer: every token carries
// them, and iss and aud are checked separately. A constraint on one would
// only let a shared-issuer row look distinct from another while matching
// the same tokens.
var unpinnableClaims = []string{"iss", "aud", "exp", "iat", "nbf", "jti"}

// knownMappingKeys are the claim_mapping targets a grant reads. groups names
// the ID token claim that lists the person's groups (RFC 9068 §2.2.3.1); it
// is never an identity key, so it stays editable after create.
var knownMappingKeys = []string{"user_id", "email", "email_verified", "name", "scope", "trust_level", "groups"}

// reservedMappingKeys are token claims an IdP claim must never set: a
// person's role and privilege scope come only from the deployer's own
// membership store, never from the customer's IdP. A
// claim_mapping naming one is refused with claim_mapping_reserved.
var reservedMappingKeys = []string{"role", "privilege_scope"}

// ReservedMappingKeysIn returns the reserved keys mapping names, in a fixed
// order, so callers report the same key whatever the map's iteration order.
func ReservedMappingKeysIn(mapping map[string]string) []string {
	var found []string
	for _, k := range reservedMappingKeys {
		if _, ok := mapping[k]; ok {
			found = append(found, k)
		}
	}
	return found
}

// Normalize trims the row and applies defaults to unset fields.
func (e *ExternalIssuer) Normalize() {
	e.Issuer = strings.TrimSpace(e.Issuer)
	e.JWKSURI = strings.TrimSpace(e.JWKSURI)
	e.DisplayName = strings.TrimSpace(e.DisplayName)
	switch {
	case len(e.Algorithms) > 0:
	case e.Kind == IssuerKindAAuthAgentProvider:
		e.Algorithms = slices.Clone(AAuthAgentProviderAlgorithms)
	default:
		// ES384 for AWS STS, which signs with RS256 or ES384 as the caller asks.
		e.Algorithms = []string{"RS256", "ES256", "ES384", "PS256"}
	}
	if e.MaxTokenAgeSeconds == 0 {
		e.MaxTokenAgeSeconds = DefaultIssuerMaxTokenAgeSeconds
	}
	if e.JWKSCacheTTLSeconds == 0 {
		e.JWKSCacheTTLSeconds = DefaultIssuerJWKSCacheTTLSeconds
	}
	if e.Source == "" {
		e.Source = IssuerSourceAdmin
	}
	if e.ClaimMapping == nil {
		e.ClaimMapping = map[string]string{}
	}
	// An empty groups mapping means "read no groups": it is stored as no
	// mapping. Normalize runs after the preset on create, so an explicit ""
	// also keeps a preset from filling the key; presets never run on update.
	if g, set := e.ClaimMapping["groups"]; set && strings.TrimSpace(g) == "" {
		delete(e.ClaimMapping, "groups")
	}
	if e.ClaimConstraints == nil {
		e.ClaimConstraints = map[string][]string{}
	}
	if e.PropagateClaims == nil {
		e.PropagateClaims = []string{}
	}
	e.Audiences = compactStrings(e.Audiences)
	if e.FirstContact == "" {
		e.FirstContact = FirstContactOff
	}
	e.FirstContactProjectID = strings.TrimSpace(e.FirstContactProjectID)
	e.FirstContactOwnerUserID = strings.TrimSpace(e.FirstContactOwnerUserID)
	e.FirstContactCredentialPolicyID = strings.TrimSpace(e.FirstContactCredentialPolicyID)
}

// ValidateFirstContact checks the first-contact mode and its mapping. Validate
// calls it; an update that changes nothing else calls it alone. The project
// is checked for shape only: ZeroID does not know which projects exist, so the
// caller checks that. So is the credential policy: whether it exists, and can
// be assigned, in the row's account and project is read from the database by
// the caller.
func (e *ExternalIssuer) ValidateFirstContact() error {
	if !e.FirstContact.Valid() {
		return issuerInvalid("invalid_first_contact", "first_contact must be off, discover or adopt")
	}
	if p := e.FirstContactProjectID; p != "" {
		// The project lands in the registered identity's WIMSE URI.
		if len(p) > 255 {
			return issuerInvalid("invalid_first_contact", "first_contact_project_id is at most 255 bytes")
		}
		if err := ValidateSPIFFEPathSegment("first_contact_project_id", p); err != nil {
			return issuerInvalid("invalid_first_contact", "%v", err)
		}
	}
	if len(e.FirstContactOwnerUserID) > 255 {
		return issuerInvalid("invalid_first_contact", "first_contact_owner_user_id is at most 255 bytes")
	}
	switch e.FirstContact {
	case FirstContactDiscover:
		if e.FirstContactProjectID == "" {
			return issuerInvalid("first_contact_mapping_required",
				"first_contact discover needs first_contact_project_id, the project agents are registered into")
		}
	case FirstContactAdopt:
		if e.FirstContactProjectID == "" || e.FirstContactOwnerUserID == "" {
			return issuerInvalid("first_contact_mapping_required",
				"first_contact adopt needs first_contact_project_id and first_contact_owner_user_id: the agents it registers are adopted into that project, owned by that user")
		}
	}
	if p := e.FirstContactCredentialPolicyID; p != "" {
		if e.FirstContact != FirstContactAdopt {
			return issuerInvalid("first_contact_policy_invalid",
				"first_contact_credential_policy_id applies to first_contact adopt only: it is the credential policy the agents the row adopts are assigned")
		}
		if len(p) > 255 {
			return issuerInvalid("first_contact_policy_invalid", "first_contact_credential_policy_id is at most 255 bytes")
		}
	}
	return nil
}

// Validate checks a row before it is written. Call Normalize first.
func (e *ExternalIssuer) Validate(v IssuerValidation) error {
	if !e.Kind.Valid() {
		return issuerInvalid("invalid_kind", "kind must be person, workload or aauth_agent_provider")
	}
	if e.Kind == IssuerKindAAuthAgentProvider {
		// An agent token carries nothing these would apply to: no aud, and
		// a provider names only its own agents, so it is one account's.
		switch {
		case len(e.Algorithms) == 0 || slices.ContainsFunc(e.Algorithms, func(a string) bool { return !slices.Contains(AAuthAgentProviderAlgorithms, a) }):
			return issuerInvalid("invalid_algorithms", "an AAuth Agent Provider's algorithms are some of %s", strings.Join(AAuthAgentProviderAlgorithms, ", "))
		case len(e.Audiences) > 0:
			return issuerInvalid("invalid_audiences", "an AAuth Agent Provider row takes no audiences")
		case len(e.ClaimMapping) > 0 || len(e.ClaimConstraints) > 0 || len(e.PropagateClaims) > 0:
			return issuerInvalid("invalid_claim_mapping", "an AAuth Agent Provider row takes no claim_mapping, claim_constraints or propagate_claims")
		}
	}
	if err := checkIssuerURL(e.Issuer, v.AllowHTTP); err != nil {
		return issuerInvalid("invalid_issuer", "issuer %v", err)
	}
	if templatedIssuer(e.Issuer) {
		return issuerInvalid("invalid_issuer", "issuer %q is a template; use the tenant's own issuer", e.Issuer)
	}
	if slices.Contains(unclaimableIssuers, CanonicalIssuer(e.Issuer)) {
		return issuerInvalid("invalid_issuer", "issuer %q (personal Microsoft accounts) belongs to no customer and cannot be trusted by an account", e.Issuer)
	}
	if e.Kind == IssuerKindPerson && slices.Contains(WorkloadOnlyIssuers, CanonicalIssuer(e.Issuer)) {
		return issuerInvalid("invalid_issuer", "issuer %q issues workload tokens only; it can be a workload issuer, not a person issuer", e.Issuer)
	}
	// No token carries these as iss, and their discovery documents publish
	// a templated issuer, so a row on one could never match: each tenant is
	// its own issuer.
	if EntraMultiTenantIssuer(e.Issuer) {
		return issuerInvalid("invalid_issuer",
			"issuer %q is an Entra multi-tenant endpoint; add each tenant's own issuer (https://login.microsoftonline.com/<tenant-id>/v2.0)", e.Issuer)
	}
	if !v.JWKSURIPending {
		if err := checkIssuerURL(e.JWKSURI, v.AllowHTTP); err != nil {
			return issuerInvalid("invalid_jwks_uri", "jwks_uri %v", err)
		}
	}
	// A person row may leave audiences empty: on the ID-token exchange an
	// enabled binding admits its client_id as the audience, and an ID-JAG's
	// audience is ZeroID's issuer. A workload row has no such rule.
	if e.Kind == IssuerKindWorkload && len(e.Audiences) == 0 {
		return issuerInvalid("invalid_audiences", "a workload issuer needs at least one audience")
	}
	// Only a person token has an email to vouch for.
	if e.TrustEmail && e.Kind != IssuerKindPerson {
		return issuerInvalid("invalid_trust_email", "trust_email applies to a person issuer only")
	}
	if len(e.Audiences) > maxAudiences || slices.ContainsFunc(e.Audiences, func(a string) bool { return len(a) > MaxIssuerURLBytes }) {
		return issuerInvalid("invalid_audiences", "at most %d audiences of at most %d bytes", maxAudiences, MaxIssuerURLBytes)
	}
	if err := e.validateAcceptedAudience(v); err != nil {
		return err
	}
	for _, alg := range e.Algorithms {
		if e.Kind != IssuerKindAAuthAgentProvider && !ExternalIssuerAlgorithmAllowed(alg) {
			return issuerInvalid("invalid_algorithms", "algorithm %q is not supported (allowed: RS256, ES256, ES384, PS256)", alg)
		}
	}
	for _, c := range e.PropagateClaims {
		if !ExternalIssuerPropagatableClaim(c) {
			return issuerInvalid("invalid_propagate_claims", "propagate_claims entry %q is not supported (allowed: auth_time, acr, amr)", c)
		}
	}
	// Before the per-key loop: map order must not decide between this code
	// and invalid_claim_mapping when a mapping has both kinds of fault.
	if reserved := ReservedMappingKeysIn(e.ClaimMapping); len(reserved) > 0 {
		return issuerInvalid("claim_mapping_reserved", "claim_mapping key %q is reserved: an IdP claim cannot set a token's %s", reserved[0], reserved[0])
	}
	for k, claim := range e.ClaimMapping {
		if len(claim) > maxClaimNameBytes {
			return issuerInvalid("invalid_claim_mapping", "claim_mapping.%s is longer than %d bytes", k, maxClaimNameBytes)
		}
		if !slices.Contains(knownMappingKeys, k) {
			return issuerInvalid("invalid_claim_mapping", "claim_mapping key %q is not recognised", k)
		}
		if strings.TrimSpace(claim) == "" {
			return issuerInvalid("invalid_claim_mapping", "claim_mapping.%s names no claim", k)
		}
	}
	if g, set := e.ClaimMapping["groups"]; set {
		// Only the person grants read groups; on a workload row the key
		// would look configured and do nothing.
		if e.Kind != IssuerKindPerson {
			return issuerInvalid("invalid_claim_mapping", "claim_mapping.groups applies to a person issuer only")
		}
		// Claim names are matched exactly, so a padded name would never match.
		if strings.TrimSpace(g) != g {
			return issuerInvalid("invalid_claim_mapping", "claim_mapping.groups must name the claim without surrounding whitespace")
		}
	}
	if e.Kind == IssuerKindPerson && e.ClaimMapping["user_id"] == "" {
		return issuerInvalid("invalid_claim_mapping", "a person issuer needs claim_mapping.user_id, the claim that carries the person's user key")
	}
	if len(e.ClaimConstraints) > maxConstraintClaims {
		return issuerInvalid("invalid_claim_constraints", "at most %d constrained claims", maxConstraintClaims)
	}
	for claim, values := range e.ClaimConstraints {
		if len(claim) > maxClaimNameBytes || len(values) > maxClaimValues ||
			slices.ContainsFunc(values, func(v string) bool { return len(v) > maxClaimValueBytes }) {
			return issuerInvalid("invalid_claim_constraints",
				"claim_constraints: names up to %d bytes, up to %d values of up to %d bytes each", maxClaimNameBytes, maxClaimValues, maxClaimValueBytes)
		}
		if slices.Contains(unpinnableClaims, claim) {
			return issuerInvalid("invalid_claim_constraints",
				"claim_constraints.%s pins nothing: every token carries it with no customer-specific value", claim)
		}
		if strings.TrimSpace(claim) == "" || len(values) == 0 || slices.Contains(values, "") {
			return issuerInvalid("invalid_claim_constraints", "claim_constraints.%s must list at least one non-empty value", claim)
		}
	}
	// Google ID tokens are people's as well as service accounts'. A workload
	// row on Google trusts service accounts only: a person's token is never
	// a workload's.
	if e.IsGoogleWorkload() {
		emails := e.ClaimConstraints["email"]
		if len(emails) == 0 || slices.ContainsFunc(emails, func(m string) bool { return !isGoogleServiceAccount(m) }) {
			return issuerInvalid("invalid_claim_constraints",
				"a Google workload issuer pins claim_constraints.email to the customer's service accounts (name@project.iam.gserviceaccount.com)")
		}
	}
	if v.PinClaim != "" && len(e.ClaimConstraints[v.PinClaim]) == 0 {
		return &IssuerValidationError{Code: "shared_issuer_requires_constraints",
			Message: fmt.Sprintf("issuer %q is shared by many customers; pin it to yours with claim_constraints.%s", e.Issuer, v.PinClaim)}
	}
	if e.MaxTokenAgeSeconds < 1 || e.MaxTokenAgeSeconds > 3600 {
		return issuerInvalid("invalid_max_token_age", "max_token_age_seconds must be between 1 and 3600")
	}
	if e.JWKSCacheTTLSeconds < 30 || e.JWKSCacheTTLSeconds > 86400 {
		return issuerInvalid("invalid_jwks_cache_ttl", "jwks_cache_ttl_seconds must be between 30 and 86400")
	}
	switch e.Source {
	case IssuerSourceAdmin:
		if e.SourceRef != "" {
			return issuerInvalid("invalid_source", "source_ref is only set for source connector")
		}
	case IssuerSourceConnector:
		if e.SourceRef == "" {
			return issuerInvalid("invalid_source", "source connector needs source_ref, the connector that created the row")
		}
	default:
		return issuerInvalid("invalid_source", "source must be admin or connector")
	}
	if len(e.DisplayName) > 255 || len(e.SourceRef) > 255 {
		return issuerInvalid("invalid_request", "display_name and source_ref are at most 255 characters")
	}
	return e.ValidateFirstContact()
}

// validateAcceptedAudience checks accepted_audience: on a workload row only,
// not on a shared issuer, not ZeroID's own audience, and one exact value. It
// is compared with a token's aud byte for byte, so a value with a wildcard,
// whitespace or a control character would only look like it matched more, or
// matched what an admin read.
func (e *ExternalIssuer) validateAcceptedAudience(v IssuerValidation) error {
	a := e.AcceptedAudience
	if a == "" {
		return nil
	}
	if e.Kind != IssuerKindWorkload {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience applies to a workload issuer only")
	}
	if len(a) > MaxAcceptedAudienceBytes {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience is at most %d bytes", MaxAcceptedAudienceBytes)
	}
	if !utf8.ValidString(a) || strings.ContainsFunc(a, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience must not contain whitespace, control or format characters")
	}
	if strings.ContainsAny(a, "*?") {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience is one exact value; it takes no wildcard (* or ?)")
	}
	// A shared issuer signs for many customers; its tokens are not bound to
	// one tenant, which is what accepting a platform audience relies on.
	if v.PinClaim != "" {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience is not allowed on a shared issuer")
	}
	if NamesServer(a, v.SelfIssuers...) {
		return issuerInvalid("invalid_accepted_audience", "accepted_audience cannot be this server's own issuer or token endpoint")
	}
	return nil
}

// ServerAudiences are the aud values that name a server whose issuer is
// issuer: the issuer and its token endpoint (RFC 7523 §3).
func ServerAudiences(issuer string) []string {
	return []string{issuer, strings.TrimRight(issuer, "/") + "/oauth2/token"}
}

// NamesServer reports whether aud is, compared without trailing slashes, one
// of selfIssuers or its token endpoint.
func NamesServer(aud string, selfIssuers ...string) bool {
	for _, iss := range selfIssuers {
		if iss != "" && slices.ContainsFunc(ServerAudiences(iss), func(s string) bool { return CanonicalIssuer(s) == CanonicalIssuer(aud) }) {
			return true
		}
	}
	return false
}

// UniquenessKey is the constraints_key column: empty for a customer-unique
// issuer, so the unique index allows one row per kind, and a hash of the
// pinning claim's values for a shared one (pin is that claim). An AAuth
// Agent Provider row's is its account, so several accounts may trust one
// provider; who may hold it is the service's to decide.
func (e *ExternalIssuer) UniquenessKey(pin string) string {
	if e.Kind == IssuerKindAAuthAgentProvider {
		sum := sha256.Sum256([]byte("aauth_agent_provider\x00" + e.AccountID))
		return hex.EncodeToString(sum[:])
	}
	if pin == "" {
		return ""
	}
	vals := slices.Clone(e.ClaimConstraints[pin])
	sort.Strings(vals)
	raw, _ := json.Marshal([2]any{pin, vals})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ConstraintsMatch reports whether claims satisfy every claim constraint: the
// claim is present and equals one of the listed values (or, for an array
// claim, contains one). The pinning claim pin, when set, must be a single
// string: an array naming several customers' values would match each of
// their rows. A row on a shared issuer that does not constrain its pinning
// claim matches nothing: it names no customer. Validate refuses such a row;
// this covers one written before its pin was what it is now (a Google
// workload row pinned on hd, written before workload rows pinned email).
func (e *ExternalIssuer) ConstraintsMatch(claims map[string]any, pin string) bool {
	if pin != "" && len(e.ClaimConstraints[pin]) == 0 {
		return false
	}
	for claim, allowed := range e.ClaimConstraints {
		if claim == pin {
			if s, ok := claims[claim].(string); !ok || !slices.Contains(allowed, s) {
				return false
			}
			continue
		}
		if !claimMatches(claims[claim], allowed) {
			return false
		}
	}
	return true
}

func claimMatches(v any, allowed []string) bool {
	switch tv := v.(type) {
	case string:
		return slices.Contains(allowed, tv)
	case []string:
		for _, s := range tv {
			if slices.Contains(allowed, s) {
				return true
			}
		}
	case []any:
		for _, e := range tv {
			if s, ok := e.(string); ok && slices.Contains(allowed, s) {
				return true
			}
		}
	}
	return false
}

// AsConfig projects the row onto the config shape the grants verify against.
// AllowedAccounts is the owning account.
func (e *ExternalIssuer) AsConfig() ExternalIssuerConfig {
	return ExternalIssuerConfig{
		Issuer:          e.Issuer,
		JWKSURI:         e.JWKSURI,
		Audiences:       slices.Clone(e.Audiences),
		Kind:            e.Kind,
		Algorithms:      slices.Clone(e.Algorithms),
		MaxTokenAge:     time.Duration(e.MaxTokenAgeSeconds) * time.Second,
		JWKSCacheTTL:    time.Duration(e.JWKSCacheTTLSeconds) * time.Second,
		ClaimMapping:    e.ClaimMapping,
		TrustEmail:      e.TrustEmail,
		AllowedAccounts: []string{e.AccountID},
		PropagateClaims: slices.Clone(e.PropagateClaims),
	}
}

func checkIssuerURL(raw string, allowHTTP bool) error {
	if raw == "" {
		return fmt.Errorf("is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return fmt.Errorf("must be an absolute URL with no userinfo, query or fragment, got %q", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !allowHTTP) {
		return fmt.Errorf("must be an https URL, got %q", raw)
	}
	if len(raw) > MaxIssuerURLBytes {
		return fmt.Errorf("is longer than %d bytes", MaxIssuerURLBytes)
	}
	return nil
}

// templatedIssuer catches a discovery document's placeholder (Entra's
// multi-tenant issuer is literally ".../{tenantid}/v2.0").
func templatedIssuer(iss string) bool {
	return strings.ContainsAny(iss, "{}")
}

const entraHost = "login.microsoftonline.com"

// EntraMultiTenantIssuer reports whether iss is an Entra endpoint that names
// no single tenant: common, organizations or consumers.
func EntraMultiTenantIssuer(iss string) bool {
	u, err := url.Parse(iss)
	if err != nil || !strings.EqualFold(u.Host, entraHost) {
		return false
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	switch strings.ToLower(seg) {
	case "common", "organizations", "consumers":
		return true
	}
	return false
}

// WorkloadOnlyIssuers name no people, so they are never person issuers.
var WorkloadOnlyIssuers = []string{"https://token.actions.githubusercontent.com"}

// CanonicalIssuer is iss without trailing slashes: the form issuer
// uniqueness, locking and the shared list compare on. Tokens are still
// matched against the row's issuer exactly.
func CanonicalIssuer(iss string) string {
	return strings.TrimRight(strings.TrimSpace(iss), "/")
}

// SharedIssuer is an issuer many customers share and the one
// claim whose value says which customer a token belongs to. Every row on it
// pins that claim, and rows are told apart on that claim alone.
type SharedIssuer struct {
	Issuer   string `koanf:"issuer"    json:"issuer"`
	PinClaim string `koanf:"pin_claim" json:"pin_claim"`
	// WorkloadPinClaim, when set, is the pinning claim for workload rows on
	// the issuer instead of PinClaim: Google's person tokens name the
	// customer in hd, which its service-account ID tokens do not carry.
	WorkloadPinClaim string `koanf:"workload_pin_claim" json:"workload_pin_claim,omitempty"`
}

// DefaultSharedIssuers is the platform's shared-issuer list when the
// deployment configures none.
var DefaultSharedIssuers = []SharedIssuer{
	// A service account's email (name@project.iam.gserviceaccount.com) is
	// Google-signed and globally unique, so a workload row pins the
	// customer's own service accounts.
	{Issuer: GoogleIssuer, PinClaim: "hd", WorkloadPinClaim: "email"},
	{Issuer: "https://token.actions.githubusercontent.com", PinClaim: "repository_owner_id"},
}

// SharedPin returns iss's pinning claim for a row of kind when iss is on
// list.
func SharedPin(list []SharedIssuer, iss string, kind IssuerKind) (string, bool) {
	canon := CanonicalIssuer(iss)
	for _, sh := range list {
		if CanonicalIssuer(sh.Issuer) == canon {
			if kind == IssuerKindWorkload && sh.WorkloadPinClaim != "" {
				return sh.WorkloadPinClaim, true
			}
			return sh.PinClaim, true
		}
	}
	return "", false
}

// GoogleIssuer is the issuer of Google ID tokens, people's and service
// accounts' alike.
const GoogleIssuer = "https://accounts.google.com"

// googleServiceAccountDomain ends the email of every Google service account:
// name@project.iam.gserviceaccount.com, and the default ones under
// developer. and appspot.gserviceaccount.com.
const googleServiceAccountDomain = ".gserviceaccount.com"

// isGoogleServiceAccount reports whether email names a Google service
// account, not a person, spelled as Google issues it: one @, lower case.
func isGoogleServiceAccount(email string) bool {
	at := strings.LastIndexByte(email, '@')
	return at > 0 && strings.Count(email, "@") == 1 && email == strings.ToLower(email) &&
		strings.HasSuffix(email[at:], googleServiceAccountDomain)
}

// IsGoogleWorkload reports whether e is a workload row on Google's issuer,
// where every token must be one of the service accounts e pins.
func (e *ExternalIssuer) IsGoogleWorkload() bool {
	return e.Kind == IssuerKindWorkload && CanonicalIssuer(e.Issuer) == CanonicalIssuer(GoogleIssuer)
}

// RefusesGoogleWorkloadToken reports whether claims, verified under the
// Google workload row e, are not a service account's that e pins. Checked
// when a token is verified as well as when the row is written: a row written
// before workload rows on Google pinned email (on hd, say) would otherwise
// take a person's Google ID token as a workload's.
func (e *ExternalIssuer) RefusesGoogleWorkloadToken(claims map[string]any) bool {
	if !e.IsGoogleWorkload() {
		return false
	}
	email, _ := claims["email"].(string)
	return !isGoogleServiceAccount(email) || !slices.Contains(e.ClaimConstraints["email"], email)
}

// ValidateSharedIssuers checks a configured shared-issuer list. allowHTTP
// admits http issuers, as federation.allow_private_endpoints does for rows
// (local development against a mock IdP).
func ValidateSharedIssuers(list []SharedIssuer, allowHTTP bool) error {
	for i, sh := range list {
		if err := checkIssuerURL(sh.Issuer, allowHTTP); err != nil {
			return fmt.Errorf("shared_issuers[%d].issuer %v", i, err)
		}
		if sh.PinClaim == "" || slices.Contains(unpinnableClaims, sh.PinClaim) {
			return fmt.Errorf("shared_issuers[%d].pin_claim must name a claim that identifies the customer (not iss, aud, exp, iat, nbf or jti)", i)
		}
		if strings.TrimSpace(sh.WorkloadPinClaim) != sh.WorkloadPinClaim || slices.Contains(unpinnableClaims, sh.WorkloadPinClaim) {
			return fmt.Errorf("shared_issuers[%d].workload_pin_claim must name a claim that identifies the customer (not iss, aud, exp, iat, nbf or jti)", i)
		}
	}
	return nil
}

// unclaimableIssuers name no customer and pin to none: Microsoft personal
// accounts all carry this tenant. No account may trust them.
var unclaimableIssuers = []string{"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"}

func compactStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Holds reports whether e holds its issuer against other accounts: it is
// enabled, or has been.
func (e *ExternalIssuer) Holds() bool { return e.Enabled || e.HeldSince != nil }

// MarkHeld records that e takes its issuer now, when it is enabled and has
// not held it before.
func (e *ExternalIssuer) MarkHeld(now time.Time) {
	if e.Enabled && e.HeldSince == nil {
		e.HeldSince = &now
	}
}

// WithWorkloadPins returns list with the workload pin filled in where a list
// leaves it out and the issuer needs one: email for Google, whose
// service-account tokens carry no hd. A list configured before
// workload_pin_claim existed keeps working.
func WithWorkloadPins(list []SharedIssuer) []SharedIssuer {
	out := slices.Clone(list)
	for i := range out {
		if out[i].WorkloadPinClaim == "" && CanonicalIssuer(out[i].Issuer) == CanonicalIssuer(GoogleIssuer) {
			out[i].WorkloadPinClaim = "email"
		}
	}
	return out
}
