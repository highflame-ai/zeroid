// Package zeroid provides the core server and configuration for ZeroID —
// the identity layer for autonomous agents and non-human workloads.
// Three-layer config loading: defaults -> YAML file -> environment variable overlays.
package zeroid

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// DefaultAdminPathPrefix is the default URL prefix for admin API routes.
// Admin routes are served at the router root, matching the SaaS deployment
// shape and what the highflame SDKs (Python and TypeScript, ≥0.3.23) expect.
// Deployers can override this via ServerConfig.AdminPathPrefix (pre-flip
// deployments that scripted against /api/v1 set it back explicitly).
const DefaultAdminPathPrefix = ""

// DefaultSigningJWKSName is the default suffix for the workload-attested
// signing-credential verification JWKS, served at
// /.well-known/<name>. It is intentionally generic: ZeroID is
// product-agnostic. Deployers brand it via
// SigningCredsConfig.WellKnownJWKSName (e.g. a product publishes its
// receipt-verification keys at /.well-known/<product>-receipt-keys).
const DefaultSigningJWKSName = "signing-keys"

// Config holds the complete ZeroID service configuration.
type Config struct {
	Server      ServerConfig      `koanf:"server"`
	Database    DatabaseConfig    `koanf:"database"`
	Keys        KeysConfig        `koanf:"keys"`
	Token       TokenConfig       `koanf:"token"`
	Telemetry   TelemetryConfig   `koanf:"telemetry"`
	Logging     LoggingConfig     `koanf:"logging"`
	Attestation AttestationConfig `koanf:"attestation"`
	Backchannel BackchannelConfig `koanf:"backchannel"`
	CIMD        CIMDConfig        `koanf:"cimd"`
	ClientAuth  ClientAuthConfig  `koanf:"client_auth"`

	// StatusList publishes a signed OAuth Token Status List
	// (draft-ietf-oauth-status-list) that a resource server can poll instead of
	// calling introspection on every request. Off by default. See
	// StatusListConfig.
	StatusList StatusListConfig `koanf:"status_list"`

	// ReservedClientIDs names OAuth client ids that only the operator may
	// register, through Server.EnsureClient. See ReservedClientIDsConfig.
	ReservedClientIDs ReservedClientIDsConfig `koanf:"reserved_client_ids"`

	// ServiceTokens enables the grants a deployment's own services use to
	// call each other on a tenant's behalf. See ServiceTokensConfig. Off by
	// default.
	ServiceTokens ServiceTokensConfig `koanf:"service_tokens"`

	SigningCreds SigningCredsConfig `koanf:"signing_credentials"`

	// IdentityTree bounds the trees identities build by registering other
	// identities. See IdentityTreeConfig and docs/identity-tree.md.
	IdentityTree IdentityTreeConfig `koanf:"identity_tree"`

	// WIMSEDomain is the domain prefix for SPIFFE/WIMSE URIs (e.g. "zeroid.dev").
	WIMSEDomain string `koanf:"wimse_domain"`

	// AudienceScopeProfiles lets a deployer ADD or OVERRIDE audience→scope
	// profiles for the trusted external-principal exchange WITHOUT a code release
	// (the built-in defaults are the fallback). Each granted scope must be in the
	// server's allowed profile-scope set (validated at startup, fail closed) —
	// server-defined, never caller-supplied. Example (config.yaml):
	//   audience_scope_profiles:
	//     my-audience: ["fs:read"]
	AudienceScopeProfiles map[string][]string `koanf:"audience_scope_profiles"`

	// ExternalIssuers configures direct OIDC IdP federation (issue #88).
	// When grant_type=token-exchange and subject_token_type=id_token, ZeroID
	// looks up the upstream iss in this list, fetches the issuer's JWKS, and
	// verifies the ID token before minting a ZeroID token. Empty list (default)
	// disables direct federation — only the broker path remains available.
	ExternalIssuers []domain.ExternalIssuerConfig `koanf:"external_issuers"`

	// Federation chooses where trusted issuers come from and how they are
	// fetched. See docs/external-issuers.md.
	Federation FederationConfig `koanf:"federation"`

	// AAuth turns on ZeroID's AAuth roles: the Agent Provider
	// (internal/aauth/agentprovider, /ap/* and /.well-known/aauth-agent.json)
	// and the Person Server (internal/aauth/personserver, /ps/* and
	// /.well-known/aauth-person.json). Each is off by default.
	AAuth AAuthConfig `koanf:"aauth"`
}

// AAuthConfig configures the AAuth roles ZeroID plays. Each role is its own
// section and is turned on by itself.
type AAuthConfig struct {
	// AgentProvider issues agent tokens to workloads (POST /ap/token and the
	// endpoints around it).
	AgentProvider AAuthAgentProviderConfig `koanf:"agent_provider"`
	// PersonServer acts for people toward agents (the /ps/* endpoints).
	PersonServer AAuthPersonServerConfig `koanf:"person_server"`
}

// AAuthPersonServerConfig configures the AAuth Person Server. It publishes
// /.well-known/aauth-person.json and /ps/jwks.json, and issues person tokens
// at /ps/person once the agent's person has consented. It trusts the
// co-hosted Agent Provider's agents and those of remote Agent Providers a
// tenant trusts (issuer rows of kind aauth_agent_provider), and issues
// auth tokens (three-party).
type AAuthPersonServerConfig struct {
	// Enabled turns the Person Server on (default off).
	Enabled bool `koanf:"enabled"`
	// Issuer is the Person Server's issuer and where it publishes
	// /.well-known/aauth-person.json: an AAuth server identifier (https,
	// host only, lower case). Empty means the Agent Provider's issuer, so
	// both roles share one host and are told apart by their metadata
	// documents.
	Issuer string `koanf:"issuer"`
	// SigningKeyPath is the Person Server's private key, a JWK or PKCS#8
	// PEM (Ed25519, ES256, ES384 or RS256): its own, or the Agent Provider's. Required
	// when enabled.
	SigningKeyPath string `koanf:"signing_key_path"`
	// SigningKeyID is the key's kid in /ps/jwks.json. Empty means its RFC 7638
	// thumbprint.
	SigningKeyID string `koanf:"signing_key_id"`
	// RetiredSigningKeyPaths rotate the key as the Agent Provider's do:
	// published at /ps/jwks.json, never used to sign.
	RetiredSigningKeyPaths []string `koanf:"retired_signing_key_paths"`
	// SubjectSecret keys the directed sub of the tokens the Person Server
	// issues: each resource sees its own stable identifier for a person.
	// At least 32 bytes; required when enabled. Changing it changes every
	// person's sub at every resource, so set it once and keep it.
	SubjectSecret string `koanf:"subject_secret"`
	// ConsentTTLSeconds is how long a person's approval of an agent for a
	// resource is remembered, so the agent's next request for it needs no
	// prompt. Zero means 7 days.
	ConsentTTLSeconds int `koanf:"consent_ttl_seconds"`
	// InteractionURL is the deployer's consent page (https). When set, an
	// agent that declares the interaction capability is told to send its
	// person there with a code; the page looks the request up by that code.
	// Empty means prompts go only through the consent notifier.
	InteractionURL string `koanf:"interaction_url"`
	// RequestsPerMinute bounds one agent's /ps/person and /ps/token
	// requests, and one pending request's polls at twice that. Zero means 60.
	RequestsPerMinute int `koanf:"requests_per_minute"`
	// Optional display members of /.well-known/aauth-person.json: what an
	// agent shows its person about this Person Server. URLs must be https.
	Name             string `koanf:"name"`
	Description      string `koanf:"description"` // Markdown
	LogoURI          string `koanf:"logo_uri"`
	LogoDarkURI      string `koanf:"logo_dark_uri"`
	DocumentationURI string `koanf:"documentation_uri"`
	TOSURI           string `koanf:"tos_uri"`
	PolicyURI        string `koanf:"policy_uri"`
}

// AAuthAgentProviderConfig configures the AAuth Agent Provider. A workload presents its
// platform token (federation.issuer_store=db workload rows and bindings) and
// gets an AAuth agent token bound to its own key. Each tenant still opts in
// through a credential policy's allowed_grant_types: aauth_agent to bootstrap,
// and aauth_bridge as well to exchange agent tokens for OAuth tokens.
type AAuthAgentProviderConfig struct {
	// Enabled turns the Agent Provider on (default off). Even on, it issues
	// nothing until a credential policy lists aauth_agent.
	Enabled bool `koanf:"enabled"`
	// Issuer is the Agent Provider's issuer: the iss of the agent tokens it
	// issues, the domain of their agent identifiers, and where it publishes
	// /.well-known/aauth-agent.json. An AAuth server identifier (https, host
	// only, lower case). Empty means token.issuer, which must then be one;
	// set it when ZeroID's OAuth issuer has a port or a path, and route that
	// host to ZeroID.
	Issuer string `koanf:"issuer"`
	// SigningKeyPath is a private key, a JWK or PKCS#8 PEM, that signs agent
	// tokens and the Agent Provider's own requests to person servers, and
	// nothing else. Required when enabled; there is no ephemeral fallback.
	SigningKeyPath string `koanf:"signing_key_path"`
	// SigningKeyID is the key's kid in /ap/jwks.json. Empty means its RFC 7638
	// thumbprint.
	SigningKeyID string `koanf:"signing_key_id"`
	// RetiredSigningKeyPaths are keys (private or public, JWK or PEM)
	// published at /ap/jwks.json and accepted, never used to sign. To rotate
	// with no token refused: list the new key here first, and once every
	// replica serves it and five minutes (the JWKS cache lifetime) have
	// passed, make it signing_key_path and move the old key here; drop the
	// old key once the longest agent token it signed has expired. Each
	// key's kid is its JWK's kid, else its RFC 7638 thumbprint.
	RetiredSigningKeyPaths []string `koanf:"retired_signing_key_paths"`
	// RetiredSigningKeyIDs is no longer read, and refused when set: a
	// retired key's kid is the one in its JWK. Kept only so a deployment that
	// set it fails at startup rather than publishing its keys under new kids.
	RetiredSigningKeyIDs []string `koanf:"retired_signing_key_ids"`
	// AgentTokenTTLSeconds is the agent token's lifetime, held to the
	// identity's credential policy. 0 means 900 (15 minutes). It must be over
	// 300: an agent refreshes when fewer than five minutes remain.
	AgentTokenTTLSeconds int `koanf:"agent_token_ttl_seconds"`
	// Name is the display name in /.well-known/aauth-agent.json. Optional.
	Name string `koanf:"name"`
	// MaxLiveSubagents bounds one agent token's live sub-agent tokens
	// (POST /ap/subagent). 0 means 16.
	MaxLiveSubagents int `koanf:"max_live_subagents"`
	// EnrollmentTTLSeconds is how long a key that enrolled with a platform
	// token may refresh at /ap/refresh (policies opt in with aauth_refresh)
	// before it must enroll again. 0 means 28800 (8 hours).
	EnrollmentTTLSeconds int `koanf:"enrollment_ttl_seconds"`
	// RequestsPerMinute bounds one workload subject's /ap/token requests,
	// one parent agent token's /ap/subagent requests and one enrolled key's
	// /ap/refresh requests, per ZeroID instance. 0 means 60. Every replica of
	// a workload presents the same subject and shares its /ap/token budget:
	// raise this for a large fleet that enrolls at once.
	RequestsPerMinute int `koanf:"requests_per_minute"`
	// Optional display members of /.well-known/aauth-agent.json. A person
	// server shows the name and logo when a person approves an agent. URLs
	// must be https.
	Description      string `koanf:"description"` // Markdown
	LogoURI          string `koanf:"logo_uri"`
	LogoDarkURI      string `koanf:"logo_dark_uri"`
	DocumentationURI string `koanf:"documentation_uri"`
	TOSURI           string `koanf:"tos_uri"`
	PolicyURI        string `koanf:"policy_uri"`
}

// IdentityTreeConfig bounds registration trees: the identities an identity
// registers while acting as itself, theirs, and so on. A registration that
// would exceed a limit is refused with 409. Zero takes the default.
type IdentityTreeConfig struct {
	// MaxDepth is the most identities that may sit above any identity (an
	// identity registered by an admin is at depth 0). Default 8, at most 64.
	MaxDepth int `koanf:"max_depth"`
	// MaxChildren is the most children, not deactivated, one identity may
	// have. Default 1000.
	MaxChildren int `koanf:"max_children"`
}

func (c IdentityTreeConfig) validate() error {
	if c.MaxDepth < 0 || c.MaxDepth > postgres.MaxTreeDepth {
		return fmt.Errorf("identity_tree.max_depth must be between 1 and %d (0 for the default), got %d", postgres.MaxTreeDepth, c.MaxDepth)
	}
	if c.MaxChildren < 0 {
		return fmt.Errorf("identity_tree.max_children must be positive (0 for the default), got %d", c.MaxChildren)
	}
	return nil
}

// FederationConfig governs per-account trusted issuers.
type FederationConfig struct {
	// IssuerStore is "config" (default: the static external_issuers list,
	// for standalone ZeroID) or "db" (account rows managed through the admin
	// API). The two are exclusive: db with external_issuers set is refused.
	IssuerStore string `koanf:"issuer_store"`

	// AllowPrivateEndpoints relaxes the SSRF guard, and the https
	// requirement, on issuer rows' JWKS URIs. Local development against a
	// mock IdP only; production MUST keep it false. Static entries keep
	// their own allow_private_endpoints.
	AllowPrivateEndpoints bool `koanf:"allow_private_endpoints"`

	// SharedIssuers may be trusted by several accounts. Each names the one
	// claim (pin_claim) whose value says which customer a token belongs to;
	// every row on it must pin that claim. Empty means the built-in list
	// (domain.DefaultSharedIssuers).
	SharedIssuers []domain.SharedIssuer `koanf:"shared_issuers"`

	// FirstContact bounds first-contact registration, which an issuer row
	// switches on with first_contact (docs/external-issuers.md, "First
	// contact"). Database rows only.
	FirstContact FirstContactConfig `koanf:"first_contact"`
}

// FirstContactConfig bounds first contact. Past either bound a credential
// that would register or adopt an agent is refused as without first contact
// instead, and the reason is logged.
type FirstContactConfig struct {
	// RatePerMinute caps the agents first contact registers or adopts under
	// one issuer row in any minute. 0 means the default, 10.
	RatePerMinute int `koanf:"rate_per_minute"`
	// MaxDiscoveredPerAccount caps an account's first-contact identities that
	// are still discovered (unadopted), so a discover row cannot fill an
	// account's adoption queue without end. 0 means the default, 500.
	MaxDiscoveredPerAccount int `koanf:"max_discovered_per_account"`
}

// ClientAuthConfig governs OAuth CLIENT authentication — specifically RFC 7523
// §2.2 private_key_jwt, where a client proves its identity with a JWT signed by
// a key it published rather than with a shared secret (zeroid#206).
//
// Deliberately its own section rather than fields on CIMDConfig: a deployer who
// relaxes the SSRF guard to serve CIMD documents from localhost in dev must not
// thereby also open the client-JWKS fetcher to internal addresses. The two
// fetchers trust different parties and are configured independently.
// StatusListConfig configures the deployment's OAuth Token Status List
// (draft-ietf-oauth-status-list): a signed bit array published at a stable URL,
// which a resource server polls and caches instead of calling introspection on
// every request. Each access token carries a status_list claim naming its bit.
//
// Off by default. Turning it on adds a public endpoint and a claim to every
// token minted afterwards; tokens minted while it was off carry no claim, and a
// verifier has nothing to read for them, so revocation for those still takes
// the token's TTL or introspection.
type StatusListConfig struct {
	// Enabled publishes the list and puts the status_list claim on new access
	// tokens.
	Enabled bool `koanf:"enabled"`

	// URI is the absolute URL the list is published at, and the value the
	// claim's uri carries. Empty means {issuer}/oauth2/status-list. Set it when
	// the address a verifier reaches is not the one this server sees, which
	// behind a proxy or load balancer is the common case.
	URI string `koanf:"uri"`

	// TTLSeconds is how long a published list stays valid. It is also the
	// worst case delay before a verifier that caches the list sees a
	// revocation, so it trades propagation against how often the list is
	// rebuilt. Empty selects DefaultStatusListTTL (300s).
	TTLSeconds int `koanf:"ttl_seconds"`

	// ReserveEntries is how many positions past the highest index handed out a
	// published list covers. A verifier caches a list for its whole life, so a
	// token minted after it fetched one needs a position inside the array that
	// verifier is holding; the headroom is what makes that true. Empty selects
	// service.DefaultStatusListReserve (10000). Raise it if the deployment can
	// issue more than that many tokens inside one list lifetime.
	ReserveEntries int `koanf:"reserve_entries"`
}

// ResolvedReserve is the headroom a published list carries past the highest
// index handed out.
func (c StatusListConfig) ResolvedReserve() int {
	if c.ReserveEntries > 0 {
		return c.ReserveEntries
	}

	return service.DefaultStatusListReserve
}

// ResolvedURI is the URL the list is published at: the configured override, or
// {issuer}/oauth2/status-list.
func (c StatusListConfig) ResolvedURI(issuer string) string {
	if c.URI != "" {
		return c.URI
	}

	return strings.TrimSuffix(issuer, "/") + "/oauth2/status-list"
}

func (c StatusListConfig) validate(issuer string) error {
	if !c.Enabled {
		return nil
	}

	if c.TTLSeconds != 0 && (c.TTLSeconds < 30 || c.TTLSeconds > 86400) {
		return fmt.Errorf("status_list.ttl_seconds must be between 30 and 86400, got %d", c.TTLSeconds)
	}

	if c.ReserveEntries < 0 || c.ReserveEntries > 1_000_000 {
		return fmt.Errorf("status_list.reserve_entries must be between 0 and 1000000, got %d", c.ReserveEntries)
	}

	uri := c.ResolvedURI(issuer)

	u, err := url.Parse(uri)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("status_list.uri must be an absolute http(s) URL a verifier can reach, got %q", uri)
	}

	return nil
}

type ClientAuthConfig struct {
	// AllowPrivateJWKSEndpoints relaxes the SSRF guard applied to a registered
	// client's `jwks_uri` fetch. Default false (production-safe): a jwks_uri
	// whose host resolves to a private, loopback, link-local, multicast, CGN or
	// unspecified address is refused by a DNS-rebinding-safe dialer.
	//
	// This matters more than the CIMD equivalent. A `jwks_uri` is stored at
	// registration and fetched by the server on every cold cache — so wherever
	// client registration is open (DCR), it is an attacker-supplied URL the
	// server will make repeated outbound requests to. Set true ONLY in
	// single-tenant dev/test deployments that host client key sets on
	// localhost. Production MUST keep this false.
	AllowPrivateJWKSEndpoints bool `koanf:"allow_private_jwks_endpoints"`

	// BcryptClientSecrets keeps storing new and rotated client secrets, and
	// new dynamic registration access tokens, with bcrypt, as builds before this one did. By default (false) they are
	// stored as SHA-256, and existing bcrypt hashes move to SHA-256 on their
	// next successful verify: client secrets are 32 random bytes the server
	// generates, so a slow KDF adds no protection, and bcrypt costs 60-250 ms
	// of CPU per verify. Verification accepts both formats regardless.
	//
	// Rolling back: builds older than this one cannot verify a SHA-256
	// secret, so rolling back past this release locks out every client that
	// has authenticated or been created since, and leaves dynamically
	// registered clients unable to manage their registration. Set this to true only if you
	// need that rollback path.
	BcryptClientSecrets bool `koanf:"bcrypt_client_secrets"`

	// JWKSCacheSize bounds how many distinct client jwks_uri endpoints are
	// cached concurrently. Each cached entry owns a background refresh
	// goroutine, so this caps goroutines and outbound fetch loops, not just
	// memory. 0 (default) ⇒ 256. Least-recently-used entries are evicted and
	// closed.
	JWKSCacheSize int `koanf:"jwks_cache_size"`
}

// ReservedClientIDsConfig reserves OAuth client ids for the operator.
//
// A client_id is a globally unique name chosen by whoever registers it first,
// and a resource server that attributes a call to a client reads that name.
// A deployment whose own services authenticate as OAuth clients, and whose
// resource servers recognise those services by client_id, must stop anyone
// else from taking those names first. A reserved id can be registered only
// through Server.EnsureClient (the operator's seeding path); the admin
// /oauth/clients route, dynamic registration and trusted-issuer bindings
// refuse it, whoever the caller.
//
// On a token exchange, where client_id comes from the actor identity's
// external_id rather than from an authenticated client, a reserved id is
// written only when the reserved client is linked to that very identity.
// client_id is still only a name: a resource server identifying one of the
// deployment's services pairs it with something the deployer controls, such
// as the account the token was issued in.
//
// Matching ignores case, surrounding space, invisible format characters and
// Unicode compatibility forms (NFKC), so "Billing" or a fullwidth "billing" is
// refused when "billing" is reserved. Letters of another script that only look
// alike (Cyrillic for Latin) are not: a resource server compares client_id
// byte for byte, so such an id never reads as the reserved one. Empty (the
// default) reserves nothing. Reserving an id does not remove a client already
// registered under it. A seed linked to an identity refuses such a row with
// ErrClientNotOwned; an unlinked seed adopts an unlinked, non-dynamic row
// alike in whether it authenticates, and logs that it did. Seed the deployment's own services
// with OAuthClientConfig.IdentityID.
type ReservedClientIDsConfig struct {
	// Names are reserved client ids, matched whole.
	Names []string `koanf:"names"`
	// Prefixes reserve every client id that starts with one of them.
	Prefixes []string `koanf:"prefixes"`
}

// ServiceTokensConfig configures internal service tokens: the tokens a
// deployment's own services present to each other, bound to one receiver by
// an RFC 8707 resource and living at most five minutes.
//
// A service is a service identity (Server.EnsureServiceIdentity) in the
// service tenant named here, with a client linked to it (EnsureClient with
// OAuthClientConfig.IdentityID) whose client id is reserved
// (ReservedClientIDsConfig) and which authenticates with private_key_jwt.
// Only such a client may use the grants below; ZeroID checks every condition
// on each request.
//
// With AccountID and ProjectID set:
//
//   - client_credentials into the service tenant needs such a client, and
//     its token lives at most five minutes.
//   - The on-behalf exchange is enabled: an RFC 8693 token exchange with no
//     actor_token, an access_token subject_token and a client authentication.
//     It returns a token for the subject's tenant with the calling service as
//     the outermost actor (act.sub and act.client_id). The client must list
//     urn:ietf:params:oauth:grant-type:token-exchange in its grant_types.
//
// Empty AccountID (the default) disables all of it, and every list below.
type ServiceTokensConfig struct {
	// AccountID and ProjectID name the service tenant: the tenant that holds
	// the deployment's service identities and nothing else. No tenant may be
	// given access to it.
	AccountID string `koanf:"account_id"`
	ProjectID string `koanf:"project_id"`
	// AssertedTenantClients are the client ids allowed the asserted-tenant
	// grant (urn:highflame:params:oauth:grant-type:asserted-tenant), in which
	// the service names the tenant itself. For background work with no caller
	// to act for. Its tokens carry tenant_source=asserted, which a receiver
	// refuses wherever the tenant must be proven. The client must also list
	// the grant in its grant_types. Settable only here, never through the
	// client registration routes. Empty (the default) disables the grant.
	AssertedTenantClients []string `koanf:"asserted_tenant_clients"`
	// SessionBrokerClients are the client ids that start a person's session:
	// they may call the external-principal exchange by authenticating as
	// themselves, with no trusted-service validator, and the token then
	// carries client_id and trusted_by naming the client. Only such a token
	// counts as a person's own session on the on-behalf exchange; an
	// external-principal token issued any other way is refused as its
	// subject. Empty (the default): none.
	SessionBrokerClients []string `koanf:"session_broker_clients"`
	// ServedResources maps a client id to the RFC 8707 resources its service
	// serves. A subject_token bound to a resource may be exchanged on behalf
	// only by a client that serves every resource the subject is bound to.
	// An entry ending in "/" matches every resource under it; any other entry
	// matches exactly. A resource-bound subject is refused when no entry
	// covers it, which is the default.
	ServedResources map[string][]string `koanf:"served_resources"`
	// ExchangeOnlyResources maps a service client id to resources only that
	// client may obtain, and only through the on-behalf exchange. Every other
	// path that would put one in a token's aud (any grant, the admin issue
	// route, refresh, proof tokens) is refused with invalid_target, wherever
	// it would sit in a multi-valued aud. For a third party that trusts ZeroID
	// tokens for that audience and must trust only tokens the service
	// obtained, such as a cloud platform's federation policy. An entry ending
	// in "/" covers every resource under it, so a gateway namespace can be
	// reserved once while each integration's audience under it stays in that
	// integration. No entry may overlap another client's.
	ExchangeOnlyResources map[string][]string `koanf:"exchange_only_resources"`
	// WorkloadIssuer is the platform that signs the deployment's own services'
	// workload tokens: the Kubernetes cluster the control plane runs in, as
	// its service-account token issuer. A client seeded with
	// token_endpoint_auth_method workload_token authenticates with such a
	// token as its client_assertion instead of a private key (CAP-IDN-038).
	// Unset: no client can.
	WorkloadIssuer ServiceWorkloadIssuerConfig `koanf:"workload_issuer"`
	// WorkloadClients maps a workload_token client's id to the only sub its
	// token may carry, e.g. "system:serviceaccount:<namespace>:<name>".
	// Requires WorkloadIssuer. Each id must be covered by reserved_client_ids
	// and must not contain "." (a koanf path separator).
	WorkloadClients map[string]string `koanf:"workload_clients"`
}

// ServiceWorkloadIssuerConfig names the deployment's own workload issuer.
// Unlike an account's workload issuer row, it is operator config only: no
// tenant can add, change or disable it.
type ServiceWorkloadIssuerConfig struct {
	// Issuer is the tokens' iss, matched exactly: for EKS the cluster's OIDC
	// issuer URL (https://oidc.eks.<region>.amazonaws.com/id/<id>).
	Issuer string `koanf:"issuer"`
	// JWKSURI serves the issuer's signing keys (for EKS, <issuer>/keys).
	// https only. It is fetched with the system CA roots and no credential,
	// so an in-cluster issuer also needs the cluster CA in the trust store
	// and unauthenticated issuer discovery, or a mirror.
	JWKSURI string `koanf:"jwks_uri"`
	// AllowPrivateEndpoints lets the JWKS fetch reach a private address (and
	// a plaintext http one), for an issuer only reachable inside the cluster
	// and for loopback test fixtures.
	AllowPrivateEndpoints bool `koanf:"allow_private_endpoints"`
	// MaxTokenAgeSeconds caps a token's whole lifetime (iat to exp) and its
	// age. Default 600, the shortest lifetime Kubernetes projects; at most
	// 3600. The token is not single use, so this is how long a captured one
	// stays usable.
	MaxTokenAgeSeconds int `koanf:"max_token_age_seconds"`
}

// maxServiceWorkloadTokenAgeSeconds bounds MaxTokenAgeSeconds.
const maxServiceWorkloadTokenAgeSeconds = 3600

// validate refuses a service_tokens block that would not mean what it says:
// half a tenant, a list with no tenant to give it effect, or an empty entry.
func (c ServiceTokensConfig) validate() error {
	if c.AccountID != strings.TrimSpace(c.AccountID) || c.ProjectID != strings.TrimSpace(c.ProjectID) {
		return fmt.Errorf("service_tokens: account_id and project_id must not have surrounding space")
	}
	if (c.AccountID == "") != (c.ProjectID == "") {
		return fmt.Errorf("service_tokens: account_id and project_id must be set together")
	}
	if c.AccountID == "" {
		if len(c.AssertedTenantClients) > 0 || len(c.SessionBrokerClients) > 0 || len(c.ServedResources) > 0 ||
			len(c.ExchangeOnlyResources) > 0 ||
			c.WorkloadIssuer != (ServiceWorkloadIssuerConfig{}) || len(c.WorkloadClients) > 0 {
			return fmt.Errorf("service_tokens: asserted_tenant_clients, session_broker_clients, served_resources, " +
				"exchange_only_resources, workload_issuer and workload_clients need account_id and project_id")
		}
		return nil
	}
	if err := c.validateWorkload(); err != nil {
		return err
	}
	for name, list := range map[string][]string{
		"asserted_tenant_clients": c.AssertedTenantClients,
		"session_broker_clients":  c.SessionBrokerClients,
	} {
		for _, id := range list {
			if strings.TrimSpace(id) == "" || id != strings.TrimSpace(id) {
				return fmt.Errorf("service_tokens.%s: %q is not a client id", name, id)
			}
		}
	}
	for clientID, resources := range c.ServedResources {
		if strings.TrimSpace(clientID) == "" || clientID != strings.TrimSpace(clientID) {
			return fmt.Errorf("service_tokens.served_resources: %q is not a client id", clientID)
		}
		for _, r := range resources {
			u, err := url.Parse(r)
			if err != nil || u.Scheme == "" || u.Fragment != "" || r != strings.TrimSpace(r) {
				return fmt.Errorf("service_tokens.served_resources[%s]: %q is not an absolute URI without a fragment", clientID, r)
			}
		}
	}
	listedUnder := map[string]string{}
	for clientID, resources := range c.ExchangeOnlyResources {
		if strings.TrimSpace(clientID) == "" || clientID != strings.TrimSpace(clientID) {
			return fmt.Errorf("service_tokens.exchange_only_resources: %q is not a client id", clientID)
		}
		for _, r := range resources {
			u, err := url.Parse(r)
			if err != nil || u.Scheme == "" || u.Fragment != "" || r != strings.TrimSpace(r) {
				return fmt.Errorf("service_tokens.exchange_only_resources[%s]: %q is not an absolute URI without a fragment", clientID, r)
			}
			for other, otherClient := range listedUnder {
				if otherClient != clientID && (service.ResourceCovers(other, r) || service.ResourceCovers(r, other)) {
					return fmt.Errorf("service_tokens.exchange_only_resources: %q under %s overlaps %q under %s", r, clientID, other, otherClient)
				}
			}
			listedUnder[r] = clientID
		}
	}
	return nil
}

// validateWorkloadClientsReserved refuses a workload_clients or
// exchange_only_resources id that reserved_client_ids does not cover. Only a
// reserved id is the deployment's own (no tenant could have registered it).
// For workload_clients, only a reserved id is also kept off the federated
// agent path, which an account could otherwise capture by adding the same
// cluster as its own workload issuer. For exchange_only_resources, a tenant
// client with the listed id could otherwise mint the resource itself.
func (c Config) validateWorkloadClientsReserved() error {
	names := make(map[string]bool, len(c.ReservedClientIDs.Names))
	for _, n := range c.ReservedClientIDs.Names {
		names[service.ReservedClientIDKey(n)] = true
	}
	reserved := func(id string) bool {
		key := service.ReservedClientIDKey(id)
		for _, p := range c.ReservedClientIDs.Prefixes {
			if strings.HasPrefix(key, service.ReservedClientIDKey(p)) {
				return true
			}
		}
		return names[key]
	}
	for id := range c.ServiceTokens.WorkloadClients {
		if !reserved(id) {
			return fmt.Errorf("service_tokens.workload_clients: %q is not covered by reserved_client_ids", id)
		}
	}
	for id := range c.ServiceTokens.ExchangeOnlyResources {
		if !reserved(id) {
			return fmt.Errorf("service_tokens.exchange_only_resources: %q is not covered by reserved_client_ids", id)
		}
	}
	return nil
}

// validateWorkload checks workload_issuer and workload_clients: both or
// neither, an https issuer and JWKS URI, an age cap in range, and one exact
// subject per client id.
func (c ServiceTokensConfig) validateWorkload() error {
	wi := c.WorkloadIssuer
	if wi == (ServiceWorkloadIssuerConfig{}) {
		if len(c.WorkloadClients) > 0 {
			return fmt.Errorf("service_tokens.workload_clients needs service_tokens.workload_issuer")
		}
		return nil
	}
	if len(c.WorkloadClients) == 0 {
		return fmt.Errorf("service_tokens.workload_issuer is set but workload_clients names no client")
	}
	for name, raw := range map[string]string{"issuer": wi.Issuer, "jwks_uri": wi.JWKSURI} {
		u, err := url.Parse(raw)
		// http only for a JWKS on a private address the operator allowed,
		// as for a registered client's jwks_uri: a loopback fixture.
		scheme := err == nil && (u.Scheme == "https" || (name == "jwks_uri" && wi.AllowPrivateEndpoints && u.Scheme == "http"))
		if err != nil || !scheme || u.Host == "" || u.Fragment != "" || u.User != nil || raw != strings.TrimSpace(raw) {
			return fmt.Errorf("service_tokens.workload_issuer.%s: %q is not an https URL without userinfo or a fragment", name, raw)
		}
	}
	if wi.MaxTokenAgeSeconds < 0 || wi.MaxTokenAgeSeconds > maxServiceWorkloadTokenAgeSeconds {
		return fmt.Errorf("service_tokens.workload_issuer.max_token_age_seconds: %d is not in 1..%d (0 means 600)",
			wi.MaxTokenAgeSeconds, maxServiceWorkloadTokenAgeSeconds)
	}
	// One subject per client: a workload that could present one token as two
	// services would hold both services' authority.
	bySubject := make(map[string]string, len(c.WorkloadClients))
	for clientID, sub := range c.WorkloadClients {
		if strings.TrimSpace(clientID) == "" || clientID != strings.TrimSpace(clientID) {
			return fmt.Errorf("service_tokens.workload_clients: %q is not a client id", clientID)
		}
		if strings.TrimSpace(sub) == "" || sub != strings.TrimSpace(sub) {
			return fmt.Errorf("service_tokens.workload_clients[%s]: %q is not a subject", clientID, sub)
		}
		if other, dup := bySubject[sub]; dup {
			return fmt.Errorf("service_tokens.workload_clients: %q and %q share the subject %q", other, clientID, sub)
		}
		bySubject[sub] = clientID
	}
	return nil
}

// BackchannelConfig governs CIBA (OpenID CIBA Core 1.0) behavior. All fields
// are optional; defaults are applied in service.DefaultBackchannelConfig().
type BackchannelConfig struct {
	// AllowPrivateNotificationEndpoints relaxes the SSRF guard on CIBA
	// outbound notification destinations. Default false (production-safe).
	//
	// When false, registered client_notification_endpoint hosts are resolved
	// and rejected if they (or any of their resolved IPs) fall in private,
	// loopback, link-local, multicast, CGN, or unspecified ranges. Re-checked
	// at request time as DNS-rebinding defense.
	//
	// When true, the guard is disabled — only HTTPS scheme + non-empty host
	// are enforced. Use ONLY in single-tenant test/dev deployments that
	// register endpoints like https://localhost:9000/. Production deployments
	// MUST keep this false (see GHSA-599q-j34m-33vc).
	AllowPrivateNotificationEndpoints bool `koanf:"allow_private_notification_endpoints"`

	// RequireApproverIdentity makes the CIBA approve/deny endpoints take the
	// approver ONLY from the request context, set by the deployer's
	// authentication layer via WithApproverIdentity. A call without one gets
	// 401 invalid_client ("approver identity required"); a body subject_id
	// that differs from it gets 400 invalid_request. Default false: the body
	// subject_id is accepted when no context identity is present, which keeps
	// standalone deployments that authenticate approvers at their edge working.
	RequireApproverIdentity bool `koanf:"require_approver_identity"`

	// EnforceHints binds the CIBA approver to the request on approve AND deny:
	// login_hint set → the approver must be that user; four_eyes set → the
	// approver must not be requester_owner; group_hint set → the
	// ApproverAuthorizer (Server.SetApproverAuthorizer) must allow, and with
	// none installed the check fails. shadow and on require
	// RequireApproverIdentity.
	//
	//   off    (default) no checks.
	//   shadow evaluate, always allow, record shadow_would_deny/shadow_reason on
	//          the row, log "ciba approver would deny" and count
	//          ciba_approver_would_deny_total{reason}.
	//   on     refuse ineligible approvers with 403 access_denied.
	EnforceHints string `koanf:"enforce_hints"`

	// ResolvedRetention is how long approved, issued and denied requests are
	// kept after they were resolved, so approval history stays readable
	// (Go duration, e.g. "720h"). Unresolved requests are still reaped as
	// soon as they expire, and a retained row is never redeemable again.
	// Default "720h" (30 days); values below the 10-minute post-approval
	// redemption grace act as that floor.
	ResolvedRetention string `koanf:"resolved_retention"`

	// AllowUnauthenticatedPublicClients lets a PUBLIC client start a CIBA
	// request on /oauth2/bc-authorize without authenticating, as releases
	// before this setting allowed. Default false: a public client's request
	// is accepted only when the deployer's TrustedServiceValidator accepts
	// the caller (Server.SetTrustedServiceValidator), and is otherwise
	// refused with invalid_client. Confidential clients authenticate with
	// their secret either way.
	//
	// A migration aid for deployments whose public CIBA clients are called
	// directly rather than through a service the validator recognises; turn
	// it off once those callers authenticate. The client's registered scopes
	// bound every request whatever this is set to.
	AllowUnauthenticatedPublicClients bool `koanf:"allow_unauthenticated_public_clients"`
}

// resolvedRetention parses ResolvedRetention; empty means the default.
func (b BackchannelConfig) resolvedRetention() (time.Duration, error) {
	if b.ResolvedRetention == "" {
		return postgres.DefaultResolvedRetention, nil
	}
	d, err := time.ParseDuration(b.ResolvedRetention)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("backchannel.resolved_retention must be a non-negative Go duration such as \"720h\" (got %q)", b.ResolvedRetention)
	}
	return d, nil
}

// CIMDConfig governs Client ID Metadata Documents
// (draft-ietf-oauth-client-id-metadata-document). CIMD lets an OAuth client
// onboard with zero pre-registration by using a stable https:// URL as its
// client_id; ZeroID fetches + validates the JSON metadata document published
// at that URL and treats it as an ephemeral public PKCE client on the
// authorization_code flow. See docs/cimd.md.
type CIMDConfig struct {
	// Enabled turns CIMD resolution on. Default TRUE (on out of the box) — set
	// ZEROID_CIMD_ENABLED=false / cimd.enabled=false to disable, in which case
	// https:// client_id URLs fall back to the client registry (and miss).
	Enabled bool `koanf:"enabled"`

	// AllowedDomains is the primary PRODUCTION HARDENING LEVER for CIMD. It
	// restricts CIMD to client_id URLs whose host is in this exact,
	// case-insensitive list; a host not in the list is rejected BEFORE any
	// outbound fetch. Empty (default) accepts any public HTTPS host — the SSRF
	// guard (see AllowPrivateMetadataEndpoints) still blocks private/loopback/
	// metadata ranges, but ZeroID will otherwise fetch arbitrary
	// request-supplied URLs. Set an allowlist to run CIMD as a closed ecosystem
	// (recommended for enterprise/closed deployments). YAML only (a list), e.g.:
	//   cimd:
	//     allowed_domains: ["client.example.com", "apps.acme.dev"]
	//
	// This list is the deployment's limit. Each account can narrow it further
	// with its own CIMD admission policy (PUT /cimd-admission), which the
	// authorize endpoint checks once the user is known and the refresh_token
	// grant checks again. Before an account admits the client, an RFC 6749
	// §4.1.2.1 error for a CIMD client whose redirect_uri is a remote https
	// URL is answered by ZeroID and not redirected, so an unauthenticated
	// caller cannot use a published document to make /oauth2/authorize
	// redirect to a host of their choosing. Loopback and private-use
	// redirect_uris still get the error redirect.
	//
	// Listing a host asserts that you vet who publishes there, and ZeroID holds
	// the destination to the same bar: an https redirect_uri must be on the
	// client_id's own host or on this list. Do not list a host where anyone can
	// publish a path (user content, a raw-file CDN, a broadly writable bucket) —
	// there, "allow-listed publisher" stops meaning "vetted party".
	AllowedDomains []string `koanf:"allowed_domains"`

	// AllowPrivateMetadataEndpoints relaxes the SSRF guard on the metadata
	// document fetch. Default false (production-safe): a client_id URL whose
	// host resolves to a private, loopback, link-local, multicast, CGN, or
	// unspecified address is refused (DNS-rebinding-safe dialer). Set true ONLY
	// in single-tenant test/dev deployments that publish documents on
	// localhost / a private network. Production MUST keep this false.
	AllowPrivateMetadataEndpoints bool `koanf:"allow_private_metadata_endpoints"`

	// MaxDocumentBytes caps the fetched document size. 0 (default) ⇒ 5 KiB.
	MaxDocumentBytes int64 `koanf:"max_document_bytes"`

	// CacheTTLSeconds is how long a resolved client is cached in memory. 0
	// (default) ⇒ 3600 (1 h); values above 86400 (24 h) are clamped to 24 h.
	CacheTTLSeconds int `koanf:"cache_ttl_seconds"`
}

// AttestationConfig governs the attestation verification subsystem. The
// real verifier path (OIDC) is always wired and fail-closed without a
// tenant-configured AttestationPolicy. AllowUnsafeDevStub controls
// whether a permissive stub covers the proof types whose real verifier
// hasn't shipped yet (image_hash, tpm).
type AttestationConfig struct {
	// AllowUnsafeDevStub, when true, registers a stub verifier that
	// accepts any submitted proof for image_hash and tpm. Prints a
	// loud startup warning whenever it's installed.
	//
	// Default is true today: until image_hash / tpm real verifiers
	// land, the stub is the only way demo flows that submit those
	// proof types keep working — flipping the default to false would
	// hard-reject them. Deployments that don't use image_hash or tpm
	// should set ZEROID_ALLOW_UNSAFE_DEV_STUB=false. The OIDC verifier
	// (the only real verifier shipped) is unaffected by this flag.
	AllowUnsafeDevStub bool `koanf:"allow_unsafe_dev_stub"`

	// AllowPrivateIssuerEndpoints relaxes the SSRF guard the OIDC
	// attestation verifier applies to a proof's issuer endpoint (the URL
	// it fetches OIDC discovery + JWKS from). Default false
	// (production-safe).
	//
	// When false, the verifier rejects issuer endpoints that resolve to
	// private, loopback, link-local, multicast, CGN, or unspecified IP
	// ranges so an attacker-controlled proof can't make the server fetch
	// internal URLs (SSRF).
	//
	// When true, that guard is disabled. Use ONLY in single-tenant
	// test/dev deployments whose attestation issuer is itself on
	// localhost / a private network. Production MUST keep this false.
	//
	// Wired at startup into both the OIDC verifier (fetch-time guard) and
	// the attestation policy service (write-time URL validation).
	AllowPrivateIssuerEndpoints bool `koanf:"allow_private_issuer_endpoints"`
}

// SigningCredsConfig governs workload-attested ephemeral signing
// credentials. The two clocks are deliberately decoupled: MaxTTLSeconds
// bounds how long an attested key may SIGN; AuditRetentionDays bounds how
// long its public key stays resolvable for VERIFYING historical
// attestations (>> MaxTTLSeconds). See domain/signing_credential.go.
type SigningCredsConfig struct {
	// MaxTTLSeconds caps the operational signing window an attestation
	// may request (default 1h — keys are ephemeral, rotated often).
	MaxTTLSeconds int `koanf:"max_ttl_seconds"`
	// AuditRetentionDays is how long a non-revoked public key remains
	// verifiable after attestation (default 400 — covers a >1y audit
	// window so historical receipts verify long after key rotation).
	AuditRetentionDays int `koanf:"audit_retention_days"`
	// AllowedPurposes is the deployer-supplied allowlist of purpose
	// strings a workload may attest a key for. ZeroID is
	// product-agnostic: it ships EMPTY (no purpose accepted) so a
	// deployment must explicitly opt in and name its own purposes
	// (e.g. a product allows "receipt", "authz_audit"). An attest
	// request whose purpose is not in this list is rejected.
	AllowedPurposes []string `koanf:"allowed_purposes"`
	// JWKSPurpose selects which purpose's keys the well-known
	// verification JWKS publishes. The well-known path is inherently
	// purpose-specific (it is the verification endpoint for one class
	// of receipts), so a deployer that publishes more than one purpose
	// runs more than one ZeroID-fronting alias. Empty ⇒ the JWKS route
	// is not registered (feature dormant).
	JWKSPurpose string `koanf:"jwks_purpose"`
	// WellKnownJWKSName is the /.well-known/<name> suffix the
	// verification JWKS is served at. Defaults to DefaultSigningJWKSName
	// ("signing-keys"); deployers brand it (e.g. "<product>-receipt-keys").
	WellKnownJWKSName string `koanf:"well_known_jwks_name"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Port                   string `koanf:"port"`
	Env                    string `koanf:"env"`
	ReadTimeout            string `koanf:"read_timeout"`
	WriteTimeout           string `koanf:"write_timeout"`
	IdleTimeout            string `koanf:"idle_timeout"`
	ShutdownTimeoutSeconds int    `koanf:"shutdown_timeout_seconds"`

	// AdminPathPrefix is the URL prefix for admin API routes (identities, agents,
	// credentials, etc.). Defaults to "" — admin routes at the router root.
	//
	// Deployers that mount ZeroID under their own path structure can override this.
	// For example, an embedder that mounts the router at "/v1/auth" so admin routes
	// become /v1/auth/identities/schema; a standalone deployment wanting the
	// pre-flip shape sets "/api/v1".
	AdminPathPrefix *string `koanf:"admin_path_prefix"`

	// ForwardedHeaders selects which X-Forwarded-* headers are trusted when
	// reconstructing the effective request URL for DPoP htu validation
	// (RFC 9449 §4.3). It exists because a TLS-terminating edge makes the
	// service see itself as http://…, so without SOME trust every correct proof
	// — signed for the public https://… URL — fails htu.
	//
	//	"none" (default)  trust nothing: scheme from the connection, host
	//	                  from the Host header. Right when TLS terminates here.
	//	"proto"           trust X-Forwarded-Proto only; host still from Host.
	//	                  Right behind AWS ALB and any edge that sets the
	//	                  scheme but does not overwrite X-Forwarded-Host.
	//	"proto_host"      trust both. Right ONLY behind an edge that sets and
	//	                  overwrites both (a configured nginx, GCP LB, most CDNs).
	//
	// The split is the point. AWS ALB sets X-Forwarded-Proto but never sets
	// X-Forwarded-Host, so a client-supplied one reaches the service untouched;
	// trusting it there lets a client choose the host its proof is checked
	// against, and a proof signed for another server validates here. Host is
	// safer because an edge routes on it. When unsure, "proto" is the safe
	// choice behind a TLS-terminating proxy.
	//
	// Empty means "not set" and defers to the deprecated TrustForwardedHeaders.
	// Resolve through ForwardedHeadersMode, never by reading the field.
	// Env var: ZEROID_FORWARDED_HEADERS.
	ForwardedHeaders string `koanf:"forwarded_headers"`

	// TrustForwardedHeaders is the original all-or-nothing switch.
	//
	// Deprecated: equivalent to ForwardedHeaders "proto_host", and kept only so
	// existing deployments keep working. New configuration should set
	// ForwardedHeaders — most deployments behind a proxy want "proto", which
	// this flag cannot express. Setting it alongside a ForwardedHeaders value
	// other than "proto_host" is rejected by Validate as ambiguous.
	TrustForwardedHeaders bool `koanf:"trust_forwarded_headers"`
}

// Forwarded-header trust modes for ServerConfig.ForwardedHeaders.
const (
	ForwardedHeadersNone      = "none"
	ForwardedHeadersProto     = "proto"
	ForwardedHeadersProtoHost = "proto_host"
)

// ForwardedHeadersMode resolves the effective forwarded-header trust mode,
// honouring the deprecated TrustForwardedHeaders when ForwardedHeaders is
// unset. Returns an error for an unknown mode or a conflict between the two
// settings; Validate surfaces the same error at startup.
func (s *ServerConfig) ForwardedHeadersMode() (string, error) {
	mode := strings.TrimSpace(s.ForwardedHeaders)
	switch mode {
	case "":
		if s.TrustForwardedHeaders {
			return ForwardedHeadersProtoHost, nil
		}
		return ForwardedHeadersNone, nil
	case ForwardedHeadersNone, ForwardedHeadersProto, ForwardedHeadersProtoHost:
	default:
		return "", fmt.Errorf("server.forwarded_headers %q is not a known mode (expected %q, %q or %q)",
			mode, ForwardedHeadersNone, ForwardedHeadersProto, ForwardedHeadersProtoHost)
	}
	// Refused rather than resolved: someone set both, and silently letting
	// either win would decide whether X-Forwarded-Host is trusted on their
	// behalf — which is the entire question this setting exists to answer.
	if s.TrustForwardedHeaders && mode != ForwardedHeadersProtoHost {
		return "", fmt.Errorf("server.trust_forwarded_headers=true (deprecated; means %q) conflicts with "+
			"server.forwarded_headers=%q — unset trust_forwarded_headers and keep forwarded_headers",
			ForwardedHeadersProtoHost, mode)
	}
	return mode, nil
}

// GetAdminPathPrefix returns the admin route prefix. Defaults to "" (router
// root) when not explicitly set.
func (s *ServerConfig) GetAdminPathPrefix() string {
	if s.AdminPathPrefix != nil {
		return *s.AdminPathPrefix
	}
	return DefaultAdminPathPrefix
}

// RefreshReuseGrace returns the configured refresh-token reuse grace window
// (token.refresh_reuse_grace_seconds): domain.DefaultRefreshTokenReuseGraceSeconds
// when unset, 0 when the grace is disabled. Validate rejects out-of-range
// values; this clamps them anyway so a Config that skipped Validate can never
// produce a negative window.
func (t *TokenConfig) RefreshReuseGrace() time.Duration {
	secs := domain.DefaultRefreshTokenReuseGraceSeconds
	if t.RefreshReuseGraceSeconds != nil {
		secs = *t.RefreshReuseGraceSeconds
	}
	secs = max(0, min(secs, domain.MaxRefreshTokenReuseGraceSeconds))
	return time.Duration(secs) * time.Second
}

// DatabaseConfig holds PostgreSQL connection settings.
type DatabaseConfig struct {
	URL          string `koanf:"url"`
	Host         string `koanf:"host"`
	Port         string `koanf:"port"`
	User         string `koanf:"user"`
	Password     string `koanf:"password"`
	Name         string `koanf:"name"`
	SSLMode      string `koanf:"ssl_mode"`
	MaxOpenConns int    `koanf:"max_open_conns"`
	MaxIdleConns int    `koanf:"max_idle_conns"`
	// AutoMigrate controls whether NewServer runs embedded migrations on startup.
	// Default: true (convenient for standalone/dev). Set to false when the deployer
	// manages schema migrations via their own pipeline (production recommended).
	AutoMigrate *bool `koanf:"auto_migrate"`
}

// KeysConfig holds key paths for JWT signing. When the RSA key is set it signs
// every new token (RS256) and the ECDSA P-256 key only verifies ES256 tokens
// issued earlier. Without it the EC key signs (ES256). AAuth tokens have their
// own keys and are not affected.
type KeysConfig struct {
	// Every key file is a PEM or a JWK. A public key file must hold the
	// public half of its private key; a private JWK can serve as both. A JWK's
	// own kid takes the place of the key ID configured here.
	PrivateKeyPath string `koanf:"private_key_path"`
	PublicKeyPath  string `koanf:"public_key_path"`
	KeyID          string `koanf:"key_id"`
	// RSA key paths for RS256 signing. Use a key of 3072 bits or more.
	RSAPrivateKeyPath string `koanf:"rsa_private_key_path"`
	RSAPublicKeyPath  string `koanf:"rsa_public_key_path"`
	RSAKeyID          string `koanf:"rsa_key_id"`
	// RetireECKey stops loading, publishing and trusting the EC key: every
	// ES256 token this issuer signed is refused from then on. Set it only
	// once those tokens have expired. Requires the RSA key. Default false.
	RetireECKey bool `koanf:"retire_ec_key"`
	// MLDSAPrivateKeyPath is an ML-DSA key (FIPS 204), a JWK or a PKCS#8
	// PEM holding the seed only. With it set, a token request may ask for a
	// post-quantum access token (access_token_signed_response_alg, naming the
	// key's algorithm). Every other token is signed as before. Empty turns the option off.
	MLDSAPrivateKeyPath string `koanf:"mldsa_private_key_path"`
	// CryptoProfile selects the signature algorithms the server uses:
	//   classical (default): signs with the RSA or EC key, and accepts every
	//     supported algorithm, ML-DSA included.
	//   post-quantum: signs every token with the ML-DSA key and accepts only
	//     ML-DSA-65 and ML-DSA-87 from agents, clients and DPoP proofs. The EC
	//     and RSA keys are not loaded, so earlier tokens are refused.
	//   post-quantum-compact: the same, and ML-DSA-44 too.
	//   cnsa-2.0: the same with ML-DSA-87 only, the key included.
	// Tokens of external issuers keep their own algorithms under every profile.
	// All but classical require MLDSAPrivateKeyPath, and AAuth off.
	CryptoProfile string `koanf:"crypto_profile"`
}

// hasRSA reports whether an RSA key pair is configured.
func (k KeysConfig) hasRSA() bool {
	return k.RSAPrivateKeyPath != "" && k.RSAPublicKeyPath != ""
}

// validate checks that the configured signing keys exist and agree with the
// signing options.
func (k KeysConfig) validate() error {
	profile, err := jwtalg.ParseProfile(k.CryptoProfile)
	if err != nil {
		return fmt.Errorf("keys.crypto_profile: %w", err)
	}
	if profile.PostQuantumOnly() {
		if k.MLDSAPrivateKeyPath == "" {
			return fmt.Errorf("keys.crypto_profile %q requires keys.mldsa_private_key_path", profile)
		}
		return nil // the EC and RSA key files are not read
	}
	if k.RetireECKey {
		if !k.hasRSA() {
			return fmt.Errorf("keys.retire_ec_key requires keys.rsa_private_key_path and keys.rsa_public_key_path")
		}
		return nil // the EC key files are not read
	}
	if k.PrivateKeyPath == "" {
		return fmt.Errorf("keys.private_key_path is required")
	}
	if _, err := os.Stat(k.PrivateKeyPath); err != nil {
		return fmt.Errorf("private key not found at %s (run 'make setup-keys'): %w", k.PrivateKeyPath, err)
	}
	if k.PublicKeyPath == "" {
		return fmt.Errorf("keys.public_key_path is required")
	}
	if _, err := os.Stat(k.PublicKeyPath); err != nil {
		return fmt.Errorf("public key not found at %s (run 'make setup-keys'): %w", k.PublicKeyPath, err)
	}
	return nil
}

// TokenConfig holds JWT issuance settings.
type TokenConfig struct {
	// Issuer is the canonical URL of this ZeroID instance. It serves three
	// roles, all REQUIRED to be the same URL by RFC 8414 §3:
	//
	//  1. The JWT `iss` claim on every issued token.
	//  2. The discovery anchor — RFC 8414 §3 says clients construct
	//     `{Issuer}/.well-known/oauth-authorization-server` (with the
	//     well-known segment inserted between host and path) to find AS
	//     metadata. Issuer MUST be reachable at that URL.
	//  3. The URL prefix for every endpoint advertised in the AS metadata,
	//     PRM document, and RFC 7592 `registration_client_uri` — i.e. the
	//     URL clients actually hit.
	//
	// MUST be the publicly-routable URL of this AS, scheme://host[:port][/path],
	// no fragment. Reverse-proxied deployments: use the public form, not the
	// backend's listener URL. Path-mounted deployments (rare; antipattern for
	// new deployments): include the path in Issuer so RFC 8414's insertion
	// rule lands on a route the AS actually serves.
	//
	// DPoP `htu` validation does NOT depend on Issuer — it compares against
	// the request's effective URL (via RequestURLMiddleware), so reverse-proxy
	// header trust governs DPoP independently.
	Issuer     string `koanf:"issuer"`
	DefaultTTL int    `koanf:"default_ttl"`
	MaxTTL     int    `koanf:"max_ttl"`

	// RegistrationEndpoint, when set, is advertised as `registration_endpoint`
	// in the AS metadata documents (/.well-known/oauth-authorization-server and
	// /.well-known/openid-configuration) in place of ZeroID's own
	// {Issuer}/oauth2/register. RFC 8414 §2 lets that member be any URL, so a
	// deployer that runs client registration somewhere else — typically an
	// interactive registration front end, since ZeroID's own endpoint requires
	// an initial access token and registers machine clients only — can point
	// clients at it.
	//
	// Empty (the default) keeps {Issuer}/oauth2/register. When set it MUST be an
	// absolute https URL in canonical form (lowercase scheme and host) with no
	// user-info, fragment, whitespace or control characters, an ASCII host
	// (internationalized names in xn-- form) and a port, if any, in 1-65535.
	// Plain http is accepted for a loopback host (localhost, 127.0.0.0/8, ::1),
	// or for any host when Issuer is itself http. Setting it changes only what
	// is advertised: ZeroID's own /oauth2/register stays mounted and keeps its
	// initial-access-token gate.
	RegistrationEndpoint string `koanf:"registration_endpoint"`

	// RequireDPoP makes a valid DPoP proof (RFC 9449) mandatory on every
	// /oauth2/token issuance: absent proof is refused with invalid_dpop_proof
	// instead of falling back to a Bearer token, and the AS metadata
	// advertises dpop_bound_access_tokens_required: true (RFC 9449 §5.1).
	// Off by default — opt-in is the deliberate posture because flipping it
	// strands clients that cannot construct proofs; a conformance-minded
	// deployment (ODIS-L1-09 secret-zero/holder-of-key posture) turns it on.
	// Existing unbound refresh tokens keep working: the client starts sending
	// a proof and the rotation binds the new token to that key.
	// A token for a service_tokens.exchange_only_resources audience still
	// needs a proof on the request but is not bound to its key: it is an
	// assertion the caller hands to a third party.
	RequireDPoP bool `koanf:"require_dpop"`

	// ExternalPrincipalRefreshTokenTTL is the lifetime (seconds) of a refresh
	// token minted by the external-principal exchange when the trusted caller
	// requests one (GrantRequest.IssueRefreshToken). It bounds how long an
	// external-principal session (e.g. an embedded codeoid workspace) can keep
	// itself alive by self-rotating before the user must re-authenticate through
	// the broker. 0 ⇒ the built-in default (12h).
	ExternalPrincipalRefreshTokenTTL int `koanf:"external_principal_refresh_token_ttl"`

	// AllowUnverifiedExternalPrincipalSubject restores the external-principal
	// exchange's old handling of a subject_token: accepted without being
	// verified. By default (false) a presented subject_token must be an active
	// token this server issued, for the tenant (account_id, project_id) and
	// the person (user_id) the request names; otherwise the exchange fails
	// with invalid_grant. A request with no subject_token is unaffected.
	//
	// Set it only for a deployment whose trusted services present tokens from
	// another issuer on that exchange, and only until they move to the
	// ID-token exchange (subject_token_type id_token) or stop sending one.
	AllowUnverifiedExternalPrincipalSubject bool `koanf:"allow_unverified_external_principal_subject"`

	// RefreshReuseGraceSeconds is how long after a refresh token is rotated
	// out a second presentation of it is refused as a concurrent retry rather
	// than treated as reuse. Within the window the rotated-out token is
	// refused (invalid_grant) and nothing is revoked, so clients that share
	// one refresh token across tabs or processes, and race to rotate it, keep
	// their session. After the window, presenting it revokes the whole family
	// and the access tokens issued from it (RFC 9700 §4.14.2). Only rotation
	// earns the grace: a token whose family was revoked (reuse detection, RFC
	// 7009 revocation, authorization-code replay) is refused outright.
	//
	// The cost: a stolen rotated-out token used within the window does not
	// revoke the family. 0 disables the grace (strict RFC 9700). nil (unset)
	// ⇒ domain.DefaultRefreshTokenReuseGraceSeconds, so a Config built in
	// code without the field keeps the default rather than going strict.
	// Validate rejects values below 0 or above
	// domain.MaxRefreshTokenReuseGraceSeconds.
	RefreshReuseGraceSeconds *int `koanf:"refresh_reuse_grace_seconds"`

	// AuditRetentionDays is how long an issued_credentials row remains
	// queryable AFTER the token expires. The two clocks are deliberately
	// decoupled (same model as signing_credentials): expires_at bounds how
	// long the token authenticates; expires_at + AuditRetentionDays bounds
	// how long the delegation graph can still answer historical questions
	// about it. The cleanup worker prunes on the audit clock, never on
	// expiry alone. See domain.IssuedCredential.AuditRetentionUntil.
	//
	// Floor: the cleanup worker ANDs this evidence clock with the
	// cascade-walk clock (Token.MaxTTL). A value below MaxTTL (~90d) has no
	// effect on deletion timing — MaxTTL is the effective floor. 0 selects
	// domain.DefaultAuditRetentionDays; see Validate for the accepted range.
	AuditRetentionDays int `koanf:"audit_retention_days"`

	// authorization_code grant configuration.
	// HMACSecret is the shared secret used to sign and verify auth code JWTs
	// (HS256): a plain string, or a JWK or JWK Set of symmetric keys. In a set the
	// first key signs and every key verifies.
	HMACSecret string `koanf:"hmac_secret"`
	// AuthCodeIssuer is the expected issuer claim in auth code JWTs.
	// Defaults to Token.Issuer when empty.
	AuthCodeIssuer string `koanf:"auth_code_issuer"`

	// AllowUnauthenticatedTokenInspection controls whether the introspection
	// (RFC 7662) and revocation (RFC 7009) endpoints accept anonymous callers.
	//
	// RFC 7662 §2.1 says the introspection endpoint MUST require some form of
	// authorization (token-scanning defense); RFC 7009 §2.1 requires client
	// authentication on revocation. When this is false, ZeroID enforces that:
	// a caller MUST present client credentials, and an anonymous call is
	// rejected with invalid_client.
	//
	// Default true preserves the accept-and-verify posture (anonymous allowed,
	// presented credentials still verified) for the standalone, network-
	// isolated deployment model and local development. Validate() REJECTS true
	// when server.env is production, so production deployments are strict
	// (spec-compliant) by default and must consciously keep this false — the
	// same production-gate pattern as AllowUnsafeDevStub and the default
	// issuer. A production deployment that genuinely relies on network
	// isolation should authenticate these endpoints at its own edge
	// (Server.Use) rather than serving them unauthenticated from ZeroID.
	AllowUnauthenticatedTokenInspection bool `koanf:"allow_unauthenticated_token_inspection"`

	// LegacyPublicClientInspection restores the earlier handling of a public
	// client (one that presents its client_id alone) on introspection and
	// revocation, for one release while a dependent moves off it. Default
	// false: introspection refuses a public client with invalid_client, and a
	// public client revokes only tokens issued to it (RFC 7009 §2.1) or that
	// record no client. True also lets a public or anonymous caller revoke a
	// DPoP-bound token without a proof for its key (RFC 9449).
	LegacyPublicClientInspection bool `koanf:"legacy_public_client_inspection"`

	// InspectionTrustedServices names the internal services that may call
	// introspection without client credentials once the deployer's
	// TrustedServiceValidator vouches for them (Server.SetTrustedServiceValidator).
	// Empty (the default) admits none. Revocation is not opened to them.
	InspectionTrustedServices []string `koanf:"inspection_trusted_services"`

	// ScopeRules is what the stricter scope issuance rules do (see
	// docs/scope-ceilings.md, "Stricter scope rules"):
	//
	//   off     (default) no rule is evaluated, and nothing is logged or
	//           counted.
	//   shadow  every grant is evaluated against the stricter rules, and each
	//           request whose outcome they would change is logged as
	//           scope_rule_would_change and counted in
	//           zeroid_scope_rule_would_change_total. Nothing is enforced:
	//           tokens and responses are exactly as with off.
	//   enforce the same evaluation decides the outcome. A request that names
	//           no scope is issued only an API key's own scopes or an
	//           audience profile's, and otherwise none; a scope no
	//           deployer-controlled ceiling lists, or a request that would be
	//           narrowed, is refused whole; a delegation that names no scope
	//           is issued none; and every scope refusal at the token endpoint
	//           answers invalid_scope. Any other request refused with off
	//           stays refused. Each request changed is logged and counted as
	//           in shadow, with mode=enforce.
	//
	// Roll out off, then shadow, then enforce once shadow records nothing
	// that should keep working.
	// Empty means off. Any other value is refused at startup. Can also be
	// changed at runtime with Server.SetScopeRulesMode. Env var:
	// ZEROID_SCOPE_RULES.
	ScopeRules string `koanf:"scope_rules"`
}

// TelemetryConfig holds OpenTelemetry settings.
// Endpoint and TLS are delegated to the OTel SDK via standard env vars
type TelemetryConfig struct {
	Enabled      bool    `koanf:"enabled"`
	ServiceName  string  `koanf:"service_name"`
	SamplingRate float64 `koanf:"sampling_rate"`
}

// LoggingConfig holds structured logging settings.
type LoggingConfig struct {
	Level string `koanf:"level"`
}

// LoadConfig reads configuration using Koanf: defaults -> YAML file -> environment overlays.
func LoadConfig(configPath string) (Config, error) {
	k := koanf.New(".")

	if err := loadDefaults(k); err != nil {
		return Config{}, fmt.Errorf("loading defaults: %w", err)
	}

	if configPath != "" {
		if err := k.Load(file.Provider(configPath), yaml.Parser()); err != nil {
			return Config{}, fmt.Errorf("loading config file %s: %w", configPath, err)
		}
	}

	if err := loadEnvVars(k); err != nil {
		return Config{}, fmt.Errorf("loading env vars: %w", err)
	}

	// Detect removed/renamed config keys so deployers see a loud failure on
	// upgrade instead of silently losing settings. Koanf's Unmarshal would
	// otherwise drop keys that no longer map to struct fields.
	if err := rejectRemovedKeys(k); err != nil {
		return Config{}, err
	}

	var cfg Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return Config{}, fmt.Errorf("unmarshaling config: %w", err)
	}

	// Build database URL from individual vars if not provided directly.
	if cfg.Database.URL == "" && cfg.Database.Host != "" {
		cfg.Database.URL = buildDatabaseURL(&cfg.Database)
	}

	return cfg, nil
}

// Validate checks required fields and value ranges.
func (c *Config) Validate() error {
	if c.Server.Port == "" {
		return fmt.Errorf("server.port is required")
	}
	// Not production-gated: an unknown mode or a conflict with the deprecated
	// flag is never right, and resolving either silently would decide whether
	// X-Forwarded-Host is trusted on the deployer's behalf.
	if _, err := c.Server.ForwardedHeadersMode(); err != nil {
		return err
	}
	if c.Database.URL == "" {
		return fmt.Errorf("database URL is required: provide ZEROID_DATABASE_URL or individual DB_ vars")
	}
	for _, n := range c.ReservedClientIDs.Names {
		if service.ReservedClientIDKey(n) == "" || strings.Contains(n, "#") {
			return fmt.Errorf("reserved_client_ids.names: %q is not a client id (empty, or contains '#')", n)
		}
	}
	for _, p := range c.ReservedClientIDs.Prefixes {
		if service.ReservedClientIDKey(p) == "" {
			return fmt.Errorf("reserved_client_ids.prefixes: an empty prefix would reserve every client id")
		}
	}
	if err := c.IdentityTree.validate(); err != nil {
		return err
	}
	if err := c.ServiceTokens.validate(); err != nil {
		return err
	}
	if err := c.validateWorkloadClientsReserved(); err != nil {
		return err
	}

	if err := c.Keys.validate(); err != nil {
		return err
	}
	postQuantumOnly := jwtalg.Profile(c.Keys.CryptoProfile).PostQuantumOnly()
	if postQuantumOnly && (c.AAuth.AgentProvider.Enabled || c.AAuth.PersonServer.Enabled) {
		return fmt.Errorf("a post-quantum keys.crypto_profile cannot be used with AAuth, whose tokens have no post-quantum signature")
	}
	if postQuantumOnly && len(c.ServiceTokens.ExchangeOnlyResources) > 0 {
		return fmt.Errorf("a post-quantum keys.crypto_profile cannot be used with service_tokens.exchange_only_resources, whose tokens go to third parties that do not verify ML-DSA")
	}
	if c.Database.MaxOpenConns <= 0 {
		return fmt.Errorf("database.max_open_conns must be > 0, got %d", c.Database.MaxOpenConns)
	}
	if c.Database.MaxIdleConns < 0 || c.Database.MaxIdleConns > c.Database.MaxOpenConns {
		return fmt.Errorf("database.max_idle_conns must be between 0 and max_open_conns, got %d", c.Database.MaxIdleConns)
	}
	if err := validateWIMSEDomain(c.WIMSEDomain); err != nil {
		return fmt.Errorf("wimse_domain: %w", err)
	}
	if err := validateIssuer(c.Token.Issuer); err != nil {
		return err
	}
	if err := validateRegistrationEndpoint(c.Token.RegistrationEndpoint, c.Token.Issuer); err != nil {
		return err
	}
	if err := c.StatusList.validate(c.Token.Issuer); err != nil {
		return err
	}

	// Production-gated hardening. server.env had ZERO readers before this —
	// it now governs the footgun defaults that are safe in dev but dangerous
	// in production. The dev defaults stay intact so local/test workflows are
	// unaffected; these checks only fire when the deployer declares production.
	if isProductionEnv(c.Server.Env) {
		// The dev stub accepts ANY submitted proof for image_hash/tpm. Its
		// default is true (so dev demos work); leaving it on in production
		// means accept-any attestation. Force an explicit opt-out.
		if c.Attestation.AllowUnsafeDevStub {
			return fmt.Errorf("attestation.allow_unsafe_dev_stub must be false in production (server.env=%q): the stub accepts ANY submitted proof for image_hash/tpm — set ZEROID_ALLOW_UNSAFE_DEV_STUB=false", c.Server.Env)
		}
		// token.issuer and wimse_domain are validated by validateIssuer()
		// and validateWIMSEDomain() above (empty/malformed → reject).
		// No default-value comparison here — the built-in default may
		// legitimately be the deployer's intended production value.
		// Introspection (RFC 7662 §2.1) and revocation (RFC 7009 §2.1) MUST
		// require caller authorization. The default leaves them accept-and-
		// verify (anonymous allowed) for the standalone/dev model; production
		// must not serve an unauthenticated token-scanning / force-revoke
		// surface. Force the explicit opt-out.
		if c.Token.AllowUnauthenticatedTokenInspection {
			return fmt.Errorf("token.allow_unauthenticated_token_inspection must be false in production (server.env=%q): RFC 7662 §2.1 / RFC 7009 §2.1 require caller authentication on introspection/revocation — set ZEROID_ALLOW_UNAUTHENTICATED_TOKEN_INSPECTION=false (authenticate these endpoints at your edge if you rely on network isolation)", c.Server.Env)
		}
	}

	if _, err := service.ParseScopeRulesMode(c.Token.ScopeRules); err != nil {
		return fmt.Errorf("token.scope_rules: %w", err)
	}

	if !service.ValidEnforceHints(c.Backchannel.EnforceHints) {
		return fmt.Errorf("backchannel.enforce_hints must be one of off, shadow, on (got %q)", c.Backchannel.EnforceHints)
	}
	// The binding checks compare against the authenticated approver; with
	// require_approver_identity off the approver can come from the request
	// body, so the checks would record a result they did not establish.
	if service.EnforceHintsActive(c.Backchannel.EnforceHints) && !c.Backchannel.RequireApproverIdentity {
		return fmt.Errorf("backchannel.enforce_hints=%s requires backchannel.require_approver_identity=true", c.Backchannel.EnforceHints)
	}
	if _, err := c.Backchannel.resolvedRetention(); err != nil {
		return err
	}

	// token.hmac_secret signs/verifies stateless authorization_code JWTs
	// (HS256). The authorization_code grant is optional, so the secret is not
	// globally required — but a weak secret is forgeable, so when one IS set
	// we enforce a floor. 32 bytes matches the HS256 output size.
	if secret := c.Token.HMACSecret; secret != "" {
		if len(secret) < 32 {
			return fmt.Errorf("token.hmac_secret must be at least 32 bytes when set, got %d: it signs stateless auth-code JWTs (HS256) and a short secret is forgeable", len(secret))
		}
		if _, err := service.AuthCodeKeys(secret); err != nil {
			return fmt.Errorf("token.hmac_secret: %w", err)
		}
	}

	// token.audit_retention_days is a day count converted to time.Duration
	// (days × 24h in nanoseconds); past ~106751 days the multiplication
	// overflows int64 into a NEGATIVE duration, which would stamp
	// AuditRetentionUntil before expiry and silently erase the evidence
	// window the knob exists to guarantee. Bounds shared with the service
	// clamp via domain. 0 means "use domain.DefaultAuditRetentionDays".
	if c.Token.AuditRetentionDays < 0 || c.Token.AuditRetentionDays > domain.MaxAuditRetentionDays {
		return fmt.Errorf("token.audit_retention_days must be between 0 and %d, got %d: it is the delegation-graph evidence-retention window in days (0 = default %d)", domain.MaxAuditRetentionDays, c.Token.AuditRetentionDays, domain.DefaultAuditRetentionDays)
	}

	// token.refresh_reuse_grace_seconds: 0 is meaningful (grace disabled,
	// strict RFC 9700), so only negative and over-long windows are refused. A
	// long window is a long stretch in which a replayed refresh token does not
	// revoke its family.
	if g := c.Token.RefreshReuseGraceSeconds; g != nil && (*g < 0 || *g > domain.MaxRefreshTokenReuseGraceSeconds) {
		return fmt.Errorf("token.refresh_reuse_grace_seconds must be between 0 and %d, got %d: it is how long after a refresh token is rotated a second presentation of it is refused as a concurrent retry instead of revoking the family (0 = no grace, strict RFC 9700)", domain.MaxRefreshTokenReuseGraceSeconds, *g)
	}

	c.Federation.SharedIssuers = domain.WithWorkloadPins(c.Federation.SharedIssuers)
	if err := domain.ValidateSharedIssuers(c.Federation.SharedIssuers, c.Federation.AllowPrivateEndpoints); err != nil {
		return fmt.Errorf("federation.%w", err)
	}
	if c.Federation.FirstContact.RatePerMinute < 0 || c.Federation.FirstContact.MaxDiscoveredPerAccount < 0 {
		return fmt.Errorf("federation.first_contact.rate_per_minute and max_discovered_per_account must not be negative (0 = default)")
	}
	switch c.Federation.IssuerStore {
	case "", "config":
	case "db":
		// One source of trusted issuers, never both.
		if len(c.ExternalIssuers) > 0 {
			return fmt.Errorf("federation.issuer_store=db and static external_issuers are both set; " +
				"trusted issuers come from one source only (move the static entries to account rows, or use issuer_store=config)")
		}
	default:
		return fmt.Errorf("federation.issuer_store must be config or db, got %q", c.Federation.IssuerStore)
	}

	if c.AAuth.AgentProvider.Enabled {
		if c.AAuth.AgentProvider.Issuer != "" {
			if _, err := domain.ValidateServerIdentifier(c.AAuth.AgentProvider.Issuer); err != nil {
				return fmt.Errorf("aauth.agent_provider.issuer must be an AAuth server identifier (https, host only, lower case), got %q: %w", c.AAuth.AgentProvider.Issuer, err)
			}
		} else if _, err := domain.ValidateServerIdentifier(c.Token.Issuer); err != nil {
			return fmt.Errorf("aauth.agent_provider.enabled needs an AAuth server identifier (https, host only, lower case) as its issuer: token.issuer %q is not one (%v); set aauth.agent_provider.issuer", c.Token.Issuer, err)
		}
		ap := c.AAuth.AgentProvider
		if err := validateAAuthKeys("aauth.agent_provider", ap.SigningKeyPath, ap.RetiredSigningKeyPaths); err != nil {
			return err
		}
		if len(ap.RetiredSigningKeyIDs) > 0 {
			return fmt.Errorf("aauth.agent_provider.retired_signing_key_ids is no longer supported: a retired key's kid is its JWK's kid (else its thumbprint); give a key that signed under another kid as a JWK carrying that kid")
		}
		if c.Federation.IssuerStore != "db" {
			return fmt.Errorf("aauth.agent_provider.enabled needs federation.issuer_store=db: agents bootstrap from workload issuer rows and bindings")
		}
		if t := c.AAuth.AgentProvider.AgentTokenTTLSeconds; t != 0 && (t <= 300 || t > 3600) {
			return fmt.Errorf("aauth.agent_provider.agent_token_ttl_seconds must be over 300 and at most 3600, got %d", t)
		}
		if t := c.AAuth.AgentProvider.EnrollmentTTLSeconds; t != 0 && (t < 600 || t > 7*24*3600) {
			return fmt.Errorf("aauth.agent_provider.enrollment_ttl_seconds must be 600 to 604800 (7 days), got %d", t)
		}
		// A refresh reads the enrollment's first agent token, whose row the
		// cleanup worker keeps only until token.max_ttl and the audit
		// retention have both passed after it expires.
		enrollment := c.AAuth.AgentProvider.EnrollmentTTLSeconds
		if enrollment == 0 {
			enrollment = 8 * 3600
		}
		auditDays := c.Token.AuditRetentionDays
		if auditDays == 0 {
			auditDays = domain.DefaultAuditRetentionDays
		}
		if kept := max(c.Token.MaxTTL, auditDays*24*3600); enrollment > kept {
			return fmt.Errorf("aauth.agent_provider.enrollment_ttl_seconds (%d) must not exceed how long credential rows are kept (token.max_ttl or token.audit_retention_days, the longer: %ds)", enrollment, kept)
		}
		if c.AAuth.AgentProvider.RequestsPerMinute < 0 {
			return fmt.Errorf("aauth.agent_provider.requests_per_minute must be 0 (the default, 60) or more, got %d", c.AAuth.AgentProvider.RequestsPerMinute)
		}
		if c.AAuth.AgentProvider.MaxLiveSubagents < 0 || c.AAuth.AgentProvider.MaxLiveSubagents > 1000 {
			return fmt.Errorf("aauth.agent_provider.max_live_subagents must be 0 (the default, 16) to 1000, got %d", c.AAuth.AgentProvider.MaxLiveSubagents)
		}
		if err := validateDisplayURIs("aauth.agent_provider", ap.display()); err != nil {
			return err
		}
	}

	if ps := c.AAuth.PersonServer; ps.Enabled {
		if _, err := domain.ValidateServerIdentifier(c.AAuthPersonServerIssuer()); err != nil {
			return fmt.Errorf("the Person Server's issuer %q (aauth.person_server.issuer, else the Agent Provider's) must be an AAuth server identifier (https, host only, lower case): %v; set aauth.person_server.issuer", c.AAuthPersonServerIssuer(), err)
		}
		if err := validateAAuthKeys("aauth.person_server", ps.SigningKeyPath, ps.RetiredSigningKeyPaths); err != nil {
			return err
		}
		if len(ps.SubjectSecret) < 32 {
			return fmt.Errorf("aauth.person_server.subject_secret must be at least 32 bytes, got %d", len(ps.SubjectSecret))
		}
		if t := ps.ConsentTTLSeconds; t < 0 || t > 90*24*3600 {
			return fmt.Errorf("aauth.person_server.consent_ttl_seconds must be 0 (the default, 7 days) to 7776000 (90 days), got %d", t)
		}
		if ps.RequestsPerMinute < 0 {
			return fmt.Errorf("aauth.person_server.requests_per_minute must be 0 (the default, 60) or more, got %d", ps.RequestsPerMinute)
		}
		if err := validateInteractionURL(ps.InteractionURL); err != nil {
			return fmt.Errorf("aauth.person_server.interaction_url %w", err)
		}
		if err := validateDisplayURIs("aauth.person_server", ps.display()); err != nil {
			return err
		}
	}

	seen := make(map[string]struct{}, len(c.ExternalIssuers))
	for i := range c.ExternalIssuers {
		c.ExternalIssuers[i].Defaults()
		if err := c.ExternalIssuers[i].Validate(); err != nil {
			return fmt.Errorf("external_issuers[%d]: %w", i, err)
		}
		iss := c.ExternalIssuers[i].Issuer
		// A static issuer is not refused for a reserved key, so an existing
		// config still boots; the grant ignores the key, and
		// this says so rather than dropping it silently.
		for _, k := range domain.ReservedMappingKeysIn(c.ExternalIssuers[i].ClaimMapping) {
			log.Warn().Str("issuer", iss).Str("key", k).
				Msg("external_issuers: claim_mapping key is reserved and ignored; an IdP claim never sets a token's role or privilege_scope. Remove it from the config")
		}
		if c.Token.Issuer != "" && domain.CanonicalIssuer(iss) == domain.CanonicalIssuer(c.Token.Issuer) {
			return fmt.Errorf("external_issuers[%d]: %q is ZeroID's own issuer (token.issuer) and cannot be trusted as an external issuer", i, iss)
		}
		if _, dup := seen[iss]; dup {
			return fmt.Errorf("external_issuers[%d]: duplicate issuer %q", i, iss)
		}
		seen[iss] = struct{}{}
	}
	return nil
}

// isProductionEnv reports whether server.env names a production deployment.
// Accepts the common spellings ("production", "prod") case-insensitively so a
// deployer can't accidentally dodge the production gate with "Production".
func isProductionEnv(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "production", "prod":
		return true
	default:
		return false
	}
}

// validateIssuer enforces RFC 8414 §2's shape constraints on Token.Issuer.
// The issuer URL is load-bearing — it is the JWT iss claim, the RFC 8414 §3
// discovery anchor, and the URL prefix for every endpoint advertised in AS
// metadata, PRM, and RFC 7592 registration_client_uri. A malformed issuer
// causes silent client failures everywhere, so we reject anything that won't
// parse as a clean absolute URL up front.
func validateIssuer(s string) error {
	if s == "" {
		return fmt.Errorf("token.issuer is required: it is the JWT iss claim, the RFC 8414 §3 discovery anchor, and the URL prefix for every endpoint the server advertises; see TokenConfig.Issuer")
	}
	if strings.HasSuffix(s, "/") {
		return fmt.Errorf("token.issuer must not have a trailing slash (got %q): per RFC 8414 §3 a trailing slash MUST be removed before constructing the metadata URL", redactUserinfo(s))
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("token.issuer must be a valid URL (got %q): %w", redactUserinfo(s), unwrapURLError(err))
	}
	// From here on the value parsed, so quote it with any user-info redacted:
	// a credential pasted into the issuer must not be echoed into logs.
	shown := redactUserinfo(s)
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("token.issuer must use http or https scheme (got %q in %q)", u.Scheme, shown)
	}
	if u.Host == "" {
		return fmt.Errorf("token.issuer must have a host (got %q)", shown)
	}
	if u.User != nil {
		// Issuer URLs with embedded user-info (https://user:pass@host) are
		// not a real OAuth deployment shape — they would leak credentials
		// into JWT `iss` claims, metadata documents, and every URI the
		// server publishes. RFC 8414 §2's "URL using the https scheme"
		// language excludes user-info by reference to RFC 3986's URI
		// composition rules for OAuth identifiers. Error message kept
		// short so it fits one terminal line; rationale lives in this
		// comment for code readers.
		return fmt.Errorf("token.issuer must not contain user-info (got %q)", shown)
	}
	if u.RawQuery != "" {
		return fmt.Errorf("token.issuer must not contain query parameters (got %q): RFC 8414 §2 requires the issuer URL to have no query component", shown)
	}
	if u.Fragment != "" {
		return fmt.Errorf("token.issuer must not contain a fragment (got %q): RFC 8414 §2 requires the issuer URL to have no fragment component", shown)
	}
	return nil
}

// validateRegistrationEndpoint checks token.registration_endpoint against the
// configured issuer. Empty means "advertise ZeroID's own endpoint" and is always
// valid. Otherwise the value is published verbatim in AS metadata as the place
// clients register, so it must already be a clean, canonical absolute URL:
//
//   - https, or http when the host is a literal loopback (localhost, 127.0.0.0/8,
//     ::1) or the issuer itself is http — a deployment whose issuer is plain
//     http (an in-cluster test stack, say) gains nothing by being refused an
//     http registration endpoint beside it. With an https issuer a non-loopback
//     http endpoint is still refused.
//   - no user-info, no fragment.
//   - no whitespace or control characters anywhere.
//   - an ASCII host (an internationalized name must be given in its xn-- form).
//   - a port, when present, numeric and in 1-65535.
//   - canonical: the value must equal its normalized form (lowercase scheme and
//     host, RFC 3986 escaping). A non-canonical value is rejected with the
//     canonical form in the error rather than silently rewritten, so what is
//     configured is exactly what clients see.
//
// Error messages never echo user-info: a mistyped credential in the URL must not
// end up in logs.
func validateRegistrationEndpoint(s, issuer string) error {
	if s == "" {
		return nil
	}
	shown := redactUserinfo(s)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("token.registration_endpoint must not contain whitespace or control characters (got %q)", shown)
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("token.registration_endpoint must be a valid URL (got %q): %w", shown, unwrapURLError(err))
	}
	if u.User != nil {
		return fmt.Errorf("token.registration_endpoint must not contain user-info (got %q)", shown)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("token.registration_endpoint must be an absolute URL with a host (got %q)", shown)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) && !issuerIsHTTP(issuer) {
			return fmt.Errorf("token.registration_endpoint must use https (got %q): http is accepted only for a loopback host or when token.issuer is itself http", shown)
		}
	default:
		return fmt.Errorf("token.registration_endpoint must use https (got scheme %q in %q)", u.Scheme, shown)
	}
	if u.Fragment != "" || strings.HasSuffix(s, "#") {
		return fmt.Errorf("token.registration_endpoint must not contain a fragment (got %q)", shown)
	}
	for i := 0; i < len(u.Hostname()); i++ {
		if u.Hostname()[i] >= utf8.RuneSelf {
			return fmt.Errorf("token.registration_endpoint host must be ASCII (got %q): give an internationalized domain name in its xn-- form", shown)
		}
	}
	if strings.HasSuffix(u.Host, ":") || u.Port() != "" {
		port, perr := strconv.Atoi(u.Port())
		if perr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("token.registration_endpoint port must be a number from 1 to 65535 (got %q)", shown)
		}
	}
	canonical := *u
	canonical.Host = strings.ToLower(u.Host)
	if c := canonical.String(); c != s {
		return fmt.Errorf("token.registration_endpoint must be in canonical form (got %q, want %q): the value is advertised verbatim", shown, c)
	}
	return nil
}

// issuerIsHTTP reports whether the configured issuer uses the http scheme.
func issuerIsHTTP(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "http"
}

// redactUserinfo returns s with any user-info in its authority replaced by
// "redacted", so a URL carrying credentials can be quoted in an error message.
// It works on the raw string rather than a parsed URL because it also has to
// cover values that fail to parse.
func redactUserinfo(s string) string {
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	start := i + len("://")
	end := len(s)
	if j := strings.IndexAny(s[start:], "/?#"); j >= 0 {
		end = start + j
	}
	at := strings.LastIndex(s[start:end], "@")
	if at < 0 {
		return s
	}
	return s[:start] + "redacted" + s[start+at:]
}

// unwrapURLError strips the *url.Error wrapper, whose message repeats the full
// input URL (user-info included), leaving only the underlying cause.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// isLoopbackHost reports whether host (as returned by url.URL.Hostname, so
// without brackets or port) names the local machine: "localhost" or a loopback
// IP literal. No DNS lookup — a name that merely resolves to 127.0.0.1 is not
// accepted, because what it resolves to is not under the deployer's control at
// the client.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// rejectRemovedKeys fails fast if a deployer's config (YAML or env) still sets
// keys that this version of ZeroID has removed. Silent drop on upgrade is
// indistinguishable from "the setting works but does nothing"; loud rejection
// forces migration.
//
// Add an entry here whenever a config key is removed. Keep entries until you
// believe no live deployment carries the old key.
func rejectRemovedKeys(k *koanf.Koanf) error {
	// Removed in the Token.BaseURL elimination (see CHANGELOG). Issuer now
	// serves the role BaseURL used to. Migration: set token.issuer (or
	// ZEROID_ISSUER) to whatever you previously had in token.base_url
	// (or ZEROID_BASE_URL).
	if k.Exists("token.base_url") {
		return fmt.Errorf("token.base_url has been removed: set token.issuer to the full URL ZeroID is reached at (RFC 8414 §3 anchors discovery on the issuer URL). See CHANGELOG for migration notes")
	}
	if os.Getenv("ZEROID_BASE_URL") != "" {
		return fmt.Errorf("ZEROID_BASE_URL has been removed: set ZEROID_ISSUER to the full URL ZeroID is reached at (RFC 8414 §3 anchors discovery on the issuer URL). See CHANGELOG for migration notes")
	}
	// telemetry.endpoint / telemetry.insecure were removed when exporter
	// configuration moved to the standard OTel SDK env vars
	// (OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_INSECURE). They are no
	// longer fields on TelemetryConfig, so koanf would silently drop them —
	// reject loudly so a stale YAML doesn't quietly point telemetry at the
	// wrong collector.
	if k.Exists("telemetry.endpoint") {
		return fmt.Errorf("telemetry.endpoint has been removed: exporter config moved to the OTel SDK env var OTEL_EXPORTER_OTLP_ENDPOINT. Remove it from config and set the env var instead")
	}
	if k.Exists("telemetry.insecure") {
		return fmt.Errorf("telemetry.insecure has been removed: exporter config moved to the OTel SDK env var OTEL_EXPORTER_OTLP_INSECURE. Remove it from config and set the env var instead")
	}
	return nil
}

// validateWIMSEDomain enforces the SPIFFE §2.2 trust-domain shape — lowercase
// RFC 1123 hostname, no scheme. Catching it at startup is the difference
// between a clean error and minting unparseable SPIFFE IDs forever.
func validateWIMSEDomain(s string) error {
	if s == "" {
		return fmt.Errorf("trust domain is required")
	}
	// Common misconfig: someone copies a full SPIFFE ID into the env var.
	if strings.HasPrefix(s, "spiffe://") {
		return fmt.Errorf("must be a bare DNS name, not a SPIFFE URI (drop the spiffe:// prefix)")
	}
	if len(s) > 253 {
		return fmt.Errorf("must be at most 253 characters, got %d", len(s))
	}
	// Manual walk over a regex — error messages can name the offending label.
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return fmt.Errorf("must not contain empty label (consecutive dots or leading/trailing dot in %q)", s)
		}
		if len(label) > 63 {
			return fmt.Errorf("label %q exceeds 63 characters", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("label %q must not start or end with a hyphen", label)
		}
		// Range over runes so a multi-byte UTF-8 char gets reported as itself
		// rather than as the leading byte.
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z':
			case r >= '0' && r <= '9':
			case r == '-':
			default:
				return fmt.Errorf("label %q contains character %q (allowed: a-z 0-9 -, lowercase only)", label, r)
			}
		}
	}
	return nil
}

func loadDefaults(k *koanf.Koanf) error {
	defaults := map[string]any{
		// Server
		"server.port":                     "8899",
		"server.env":                      "development",
		"server.read_timeout":             "15s",
		"server.write_timeout":            "15s",
		"server.idle_timeout":             "60s",
		"server.shutdown_timeout_seconds": 30,
		// Empty, not "none": empty means "unset" and defers to the deprecated
		// trust_forwarded_headers, so existing deployments keep their behaviour.
		"server.forwarded_headers": "",

		// Database
		"database.port":           "5432",
		"database.ssl_mode":       "disable",
		"database.max_open_conns": 25,
		"database.max_idle_conns": 5,

		// Keys
		"keys.private_key_path":     "./keys/private.pem",
		"keys.public_key_path":      "./keys/public.pem",
		"keys.key_id":               "zeroid-key-1",
		"keys.rsa_private_key_path": "",
		"keys.rsa_public_key_path":  "",
		"keys.rsa_key_id":           "v1",
		"keys.retire_ec_key":        false,
		"keys.crypto_profile":       "classical",

		// Token — no default for token.issuer or wimse_domain; every
		// deployment must set them explicitly via ZEROID_ISSUER /
		// ZEROID_WIMSE_DOMAIN or YAML. validateIssuer() and
		// validateWIMSEDomain() reject empty values at startup.
		"token.default_ttl": 3600,
		"token.max_ttl":     7776000, // 90 days
		// Delegation-graph evidence clock: issued_credentials rows stay
		// queryable this long past token expiry. Single source of truth in
		// domain so the default can't drift from the service clamp / Validate.
		"token.audit_retention_days": domain.DefaultAuditRetentionDays,
		// Accept-and-verify on introspect/revoke by default (dev/standalone).
		// Validate() forces this false in production (RFC 7662/7009).
		"token.allow_unauthenticated_token_inspection": true,
		// Refresh-token reuse grace (seconds) after a rotation; 0 = strict.
		"token.refresh_reuse_grace_seconds": domain.DefaultRefreshTokenReuseGraceSeconds,
		// The stricter scope rules evaluate nothing until a deployment opts
		// into counting what they would change.
		"token.scope_rules": string(service.ScopeRulesModeOff),

		// Telemetry
		"telemetry.enabled":       false,
		"telemetry.service_name":  "zeroid",
		"telemetry.sampling_rate": 1.0,

		// Admin path prefix
		"server.admin_path_prefix": DefaultAdminPathPrefix,

		// Attestation — dev stub on by default until image_hash / tpm
		// real verifiers ship. Override with
		// ZEROID_ALLOW_UNSAFE_DEV_STUB=false for deployments that don't
		// submit those proof types (or once real verifiers land).
		"attestation.allow_unsafe_dev_stub": true,
		// SSRF guard on the OIDC verifier's issuer-endpoint fetch. Default
		// false (production-safe); dev/test deployments whose attestation
		// issuer is on localhost/a private network opt in.
		"attestation.allow_private_issuer_endpoints": false,

		// CIMD (Client ID Metadata Documents) — on by default so agents can
		// onboard against this AS with zero pre-registration. Disable with
		// ZEROID_CIMD_ENABLED=false / cimd.enabled=false. The SSRF-guard
		// relaxation defaults false (production-safe).
		// private_key_jwt client auth. Both production-safe at their zero
		// value; stated explicitly so the resolved config reports them.
		"client_auth.allow_private_jwks_endpoints": false,
		"client_auth.jwks_cache_size":              0,
		"client_auth.bcrypt_client_secrets":        false,

		// CIBA approver binding — both off so standalone deployments keep
		// today's approve/deny behaviour until they opt in.
		"backchannel.require_approver_identity": false,
		"backchannel.enforce_hints":             "off",
		"backchannel.resolved_retention":        "720h",
		// Public CIBA clients must come through a trusted service.
		"backchannel.allow_unauthenticated_public_clients": false,

		"cimd.enabled":                          true,
		"cimd.allow_private_metadata_endpoints": false,

		// Trusted issuers from static config unless the deployment opts
		// into account rows.
		"federation.issuer_store":            "config",
		"aauth.agent_provider.enabled":       false,
		"federation.allow_private_endpoints": false,
		// First-contact bounds, per issuer row and per account.
		"federation.first_contact.rate_per_minute":            10,
		"federation.first_contact.max_discovered_per_account": 500,

		// Workload-attested signing credentials. Operational signing
		// window is short (1h, keys are ephemeral + rotated); the public
		// key stays verifiable for a long audit window (400d) so
		// historical attestations verify long after rotation.
		"signing_credentials.max_ttl_seconds":      3600,
		"signing_credentials.audit_retention_days": 400,
		// Product-agnostic by default: no purpose accepted and the
		// generic well-known name. A deployment opts in by configuring
		// allowed_purposes + jwks_purpose (+ optionally branding the name).
		"signing_credentials.well_known_jwks_name": DefaultSigningJWKSName,

		// Logging
		"logging.level": "info",
	}

	for key, val := range defaults {
		if err := k.Set(key, val); err != nil {
			return fmt.Errorf("setting default %s: %w", key, err)
		}
	}
	return nil
}

// envMapping is the explicit ENV-var -> config-path table. There is no generic
// ZEROID_ prefix loader, so a variable absent from here is simply not read,
// however it is documented. Package-level so the sample-config ratchet in
// config_test.go can assert that every `# Env:` line in zeroid.yaml names a key
// that actually appears here.
var envMapping = map[string]string{
	// Server
	"ZEROID_PORT":                    "server.port",
	"ZEROID_ENV":                     "server.env",
	"ZEROID_ADMIN_PATH_PREFIX":       "server.admin_path_prefix",
	"ZEROID_FORWARDED_HEADERS":       "server.forwarded_headers",
	"ZEROID_TRUST_FORWARDED_HEADERS": "server.trust_forwarded_headers",

	// Database
	"ZEROID_DATABASE_URL": "database.url",
	"DB_HOST":             "database.host",
	"DB_PORT":             "database.port",
	"DB_USERNAME":         "database.user",
	"DB_PASSWORD":         "database.password",
	"ZEROID_DB_NAME":      "database.name",
	"DB_SSL_MODE":         "database.ssl_mode",
	"ZEROID_AUTO_MIGRATE": "database.auto_migrate",

	// Keys
	"ZEROID_PRIVATE_KEY_PATH":       "keys.private_key_path",
	"ZEROID_PUBLIC_KEY_PATH":        "keys.public_key_path",
	"ZEROID_KEY_ID":                 "keys.key_id",
	"ZEROID_RSA_PRIVATE_KEY_PATH":   "keys.rsa_private_key_path",
	"ZEROID_RSA_PUBLIC_KEY_PATH":    "keys.rsa_public_key_path",
	"ZEROID_RSA_KEY_ID":             "keys.rsa_key_id",
	"ZEROID_RETIRE_EC_KEY":          "keys.retire_ec_key",
	"ZEROID_MLDSA_PRIVATE_KEY_PATH": "keys.mldsa_private_key_path",
	"ZEROID_CRYPTO_PROFILE":         "keys.crypto_profile",

	"ZEROID_SIGNING_CREDS_MAX_TTL_SECONDS":      "signing_credentials.max_ttl_seconds",
	"ZEROID_SIGNING_CREDS_AUDIT_RETENTION_DAYS": "signing_credentials.audit_retention_days",
	"ZEROID_SIGNING_CREDS_JWKS_PURPOSE":         "signing_credentials.jwks_purpose",
	"ZEROID_SIGNING_CREDS_WELL_KNOWN_JWKS_NAME": "signing_credentials.well_known_jwks_name",

	// Token
	"ZEROID_ISSUER":                "token.issuer",
	"ZEROID_REGISTRATION_ENDPOINT": "token.registration_endpoint",

	// OAuth Token Status List (draft-ietf-oauth-status-list)
	"ZEROID_STATUS_LIST_ENABLED":         "status_list.enabled",
	"ZEROID_STATUS_LIST_URI":             "status_list.uri",
	"ZEROID_STATUS_LIST_TTL_SECONDS":     "status_list.ttl_seconds",
	"ZEROID_STATUS_LIST_RESERVE_ENTRIES": "status_list.reserve_entries",
	"ZEROID_TOKEN_TTL_SECONDS":           "token.default_ttl",
	"ZEROID_MAX_TOKEN_TTL_SECONDS":       "token.max_ttl",
	// Evidence clock for issued_credentials (delegation-graph retention).
	"ZEROID_TOKEN_AUDIT_RETENTION_DAYS": "token.audit_retention_days",
	// HMAC secret signs/verifies stateless authorization_code JWTs (HS256).
	// A leak forges auth codes; Validate() enforces >= 32 bytes when set.
	"ZEROID_HMAC_SECRET": "token.hmac_secret",
	// Strict client auth on introspection/revocation (RFC 7662/7009).
	// Default true (accept-and-verify); Validate() forces false in production.
	"ZEROID_ALLOW_UNAUTHENTICATED_TOKEN_INSPECTION": "token.allow_unauthenticated_token_inspection",
	// Earlier public-client handling on introspection/revocation; default false.
	"ZEROID_LEGACY_PUBLIC_CLIENT_INSPECTION": "token.legacy_public_client_inspection",
	// Seconds after a rotation in which re-presenting the rotated-out refresh
	// token is a benign retry, not reuse. 0 = strict RFC 9700; max 300.
	"ZEROID_REFRESH_REUSE_GRACE_SECONDS": "token.refresh_reuse_grace_seconds",
	// The stricter scope rules: off (default), shadow (count what they would
	// change, enforce nothing) or enforce.
	"ZEROID_SCOPE_RULES": "token.scope_rules",
	// Accept an external-principal subject_token without verifying it, as
	// before subject verification. Default false.
	"ZEROID_ALLOW_UNVERIFIED_EXTERNAL_PRINCIPAL_SUBJECT": "token.allow_unverified_external_principal_subject",

	// WIMSE
	"ZEROID_WIMSE_DOMAIN": "wimse_domain",

	// Attestation
	"ZEROID_ALLOW_UNSAFE_DEV_STUB":                      "attestation.allow_unsafe_dev_stub",
	"ZEROID_ATTESTATION_ALLOW_PRIVATE_ISSUER_ENDPOINTS": "attestation.allow_private_issuer_endpoints",

	// Backchannel (CIBA) — SSRF guard relaxation for single-tenant
	// test/dev deployments only. Production MUST leave this false.
	"ZEROID_BACKCHANNEL_ALLOW_PRIVATE_ENDPOINTS":              "backchannel.allow_private_notification_endpoints",
	"ZEROID_BACKCHANNEL_REQUIRE_APPROVER_IDENTITY":            "backchannel.require_approver_identity",
	"ZEROID_BACKCHANNEL_ENFORCE_HINTS":                        "backchannel.enforce_hints",
	"ZEROID_BACKCHANNEL_RESOLVED_RETENTION":                   "backchannel.resolved_retention",
	"ZEROID_BACKCHANNEL_ALLOW_UNAUTHENTICATED_PUBLIC_CLIENTS": "backchannel.allow_unauthenticated_public_clients",

	// CIMD (Client ID Metadata Documents). Enabled by default; disable with
	// ZEROID_CIMD_ENABLED=false. The private-endpoint relaxation is for
	// test/dev only — production MUST leave it false.
	// RFC 7523 §2.2 private_key_jwt client authentication. The
	// private-JWKS relaxation is the dev-only lever: it drops the https
	// requirement on a registered jwks_uri AND relaxes the SSRF guard on
	// fetching it. Deliberately NOT tied to the CIMD flag below — the two
	// fetchers trust different parties.
	"ZEROID_CLIENT_AUTH_ALLOW_PRIVATE_JWKS_ENDPOINTS": "client_auth.allow_private_jwks_endpoints",
	"ZEROID_CLIENT_AUTH_BCRYPT_CLIENT_SECRETS":        "client_auth.bcrypt_client_secrets",
	"ZEROID_CLIENT_AUTH_JWKS_CACHE_SIZE":              "client_auth.jwks_cache_size",

	// Trusted issuers: config (static external_issuers) or db (account
	// rows). The private-endpoint relaxation is for local development only.
	"ZEROID_FEDERATION_ISSUER_STORE": "federation.issuer_store",

	// AAuth Agent Provider (internal/aauth/agentprovider). Off by default.
	"ZEROID_AAUTH_AGENT_PROVIDER_ENABLED":                   "aauth.agent_provider.enabled",
	"ZEROID_AAUTH_AGENT_PROVIDER_SIGNING_KEY_PATH":          "aauth.agent_provider.signing_key_path",
	"ZEROID_AAUTH_AGENT_PROVIDER_SIGNING_KEY_ID":            "aauth.agent_provider.signing_key_id",
	"ZEROID_AAUTH_AGENT_PROVIDER_AGENT_TOKEN_TTL_SECONDS":   "aauth.agent_provider.agent_token_ttl_seconds",
	"ZEROID_AAUTH_AGENT_PROVIDER_NAME":                      "aauth.agent_provider.name",
	"ZEROID_AAUTH_AGENT_PROVIDER_ISSUER":                    "aauth.agent_provider.issuer",
	"ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS": "aauth.agent_provider.retired_signing_key_paths",
	"ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_IDS":   "aauth.agent_provider.retired_signing_key_ids",
	"ZEROID_AAUTH_AGENT_PROVIDER_ENROLLMENT_TTL_SECONDS":    "aauth.agent_provider.enrollment_ttl_seconds",
	"ZEROID_AAUTH_AGENT_PROVIDER_REQUESTS_PER_MINUTE":       "aauth.agent_provider.requests_per_minute",
	"ZEROID_AAUTH_AGENT_PROVIDER_MAX_LIVE_SUBAGENTS":        "aauth.agent_provider.max_live_subagents",
	"ZEROID_AAUTH_AGENT_PROVIDER_DESCRIPTION":               "aauth.agent_provider.description",
	"ZEROID_AAUTH_AGENT_PROVIDER_LOGO_URI":                  "aauth.agent_provider.logo_uri",
	"ZEROID_AAUTH_AGENT_PROVIDER_LOGO_DARK_URI":             "aauth.agent_provider.logo_dark_uri",
	"ZEROID_AAUTH_AGENT_PROVIDER_DOCUMENTATION_URI":         "aauth.agent_provider.documentation_uri",
	"ZEROID_AAUTH_AGENT_PROVIDER_TOS_URI":                   "aauth.agent_provider.tos_uri",
	"ZEROID_AAUTH_AGENT_PROVIDER_POLICY_URI":                "aauth.agent_provider.policy_uri",
	// AAuth Person Server (internal/aauth/personserver). Off by default.
	"ZEROID_AAUTH_PERSON_SERVER_ENABLED":                   "aauth.person_server.enabled",
	"ZEROID_AAUTH_PERSON_SERVER_ISSUER":                    "aauth.person_server.issuer",
	"ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_PATH":          "aauth.person_server.signing_key_path",
	"ZEROID_AAUTH_PERSON_SERVER_SIGNING_KEY_ID":            "aauth.person_server.signing_key_id",
	"ZEROID_AAUTH_PERSON_SERVER_RETIRED_SIGNING_KEY_PATHS": "aauth.person_server.retired_signing_key_paths",
	"ZEROID_AAUTH_PERSON_SERVER_SUBJECT_SECRET":            "aauth.person_server.subject_secret",
	"ZEROID_AAUTH_PERSON_SERVER_CONSENT_TTL_SECONDS":       "aauth.person_server.consent_ttl_seconds",
	"ZEROID_AAUTH_PERSON_SERVER_INTERACTION_URL":           "aauth.person_server.interaction_url",
	"ZEROID_AAUTH_PERSON_SERVER_REQUESTS_PER_MINUTE":       "aauth.person_server.requests_per_minute",
	"ZEROID_AAUTH_PERSON_SERVER_NAME":                      "aauth.person_server.name",
	"ZEROID_AAUTH_PERSON_SERVER_DESCRIPTION":               "aauth.person_server.description",
	"ZEROID_AAUTH_PERSON_SERVER_LOGO_URI":                  "aauth.person_server.logo_uri",
	"ZEROID_AAUTH_PERSON_SERVER_LOGO_DARK_URI":             "aauth.person_server.logo_dark_uri",
	"ZEROID_AAUTH_PERSON_SERVER_DOCUMENTATION_URI":         "aauth.person_server.documentation_uri",
	"ZEROID_AAUTH_PERSON_SERVER_TOS_URI":                   "aauth.person_server.tos_uri",
	"ZEROID_AAUTH_PERSON_SERVER_POLICY_URI":                "aauth.person_server.policy_uri",
	"ZEROID_FEDERATION_ALLOW_PRIVATE_ENDPOINTS":            "federation.allow_private_endpoints",
	// First-contact bounds.
	"ZEROID_FEDERATION_FIRST_CONTACT_RATE_PER_MINUTE":            "federation.first_contact.rate_per_minute",
	"ZEROID_FEDERATION_FIRST_CONTACT_MAX_DISCOVERED_PER_ACCOUNT": "federation.first_contact.max_discovered_per_account",

	"ZEROID_CIMD_ENABLED":                 "cimd.enabled",
	"ZEROID_CIMD_ALLOW_PRIVATE_ENDPOINTS": "cimd.allow_private_metadata_endpoints",
	"ZEROID_CIMD_MAX_DOCUMENT_BYTES":      "cimd.max_document_bytes",
	"ZEROID_CIMD_CACHE_TTL_SECONDS":       "cimd.cache_ttl_seconds",

	// Telemetry — OTEL_EXPORTER_OTLP_ENDPOINT and TLS settings are read
	// directly by the OTel SDK (spec-compliant).
	"OTEL_ENABLED":            "telemetry.enabled",
	"OTEL_TRACES_SAMPLER_ARG": "telemetry.sampling_rate",

	// Logging
	"ZEROID_LOG_LEVEL": "logging.level",
}

func loadEnvVars(k *koanf.Koanf) error {
	for envVar, configPath := range envMapping {
		value, ok := os.LookupEnv(envVar)
		if !ok {
			continue
		}

		// Parse errors are returned, not swallowed: a typo'd typed env var
		// (e.g. ZEROID_ALLOW_UNSAFE_DEV_STUB=flase) must NOT silently retain
		// the default — for a security flag that means the accept-any
		// attestation stub stays on. Fail loud at startup instead.
		switch {
		case strings.HasSuffix(configPath, ".enabled") ||
			strings.HasSuffix(configPath, ".allow_unsafe_dev_stub") ||
			strings.HasSuffix(configPath, ".trust_forwarded_headers") ||
			strings.HasSuffix(configPath, ".allow_private_notification_endpoints") ||
			strings.HasSuffix(configPath, ".require_approver_identity") ||
			strings.HasSuffix(configPath, ".allow_private_issuer_endpoints") ||
			strings.HasSuffix(configPath, ".allow_private_jwks_endpoints") ||
			strings.HasSuffix(configPath, ".bcrypt_client_secrets") ||
			strings.HasSuffix(configPath, ".allow_private_endpoints") ||
			strings.HasSuffix(configPath, ".allow_unauthenticated_token_inspection") ||
			strings.HasSuffix(configPath, ".legacy_public_client_inspection") ||
			strings.HasSuffix(configPath, ".allow_unverified_external_principal_subject"):
			boolVal, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("%s=%q: not a valid bool (use true/false)", envVar, value)
			}
			if err := k.Set(configPath, boolVal); err != nil {
				return fmt.Errorf("setting %s from %s: %w", configPath, envVar, err)
			}
		case strings.HasSuffix(configPath, ".max_open_conns") ||
			strings.HasSuffix(configPath, ".max_idle_conns") ||
			strings.HasSuffix(configPath, ".default_ttl") ||
			strings.HasSuffix(configPath, ".max_ttl") ||
			strings.HasSuffix(configPath, ".audit_retention_days") ||
			strings.HasSuffix(configPath, ".jwks_cache_size") ||
			strings.HasSuffix(configPath, ".refresh_reuse_grace_seconds") ||
			strings.HasSuffix(configPath, ".ttl_seconds") ||
			strings.HasSuffix(configPath, ".reserve_entries") ||
			strings.HasSuffix(configPath, ".shutdown_timeout_seconds"):
			intVal, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("%s=%q: not a valid integer", envVar, value)
			}
			if err := k.Set(configPath, intVal); err != nil {
				return fmt.Errorf("setting %s from %s: %w", configPath, envVar, err)
			}
		case strings.HasSuffix(configPath, ".retired_signing_key_paths") ||
			strings.HasSuffix(configPath, ".retired_signing_key_ids"):
			// Comma-separated. Empty entries are kept so Validate refuses a
			// stray comma in the paths. An empty value is no list. (The
			// Agent Provider's retired_signing_key_ids is read only to be
			// refused.)
			var parts []string
			if strings.TrimSpace(value) != "" {
				for _, part := range strings.Split(value, ",") {
					parts = append(parts, strings.TrimSpace(part))
				}
			}
			if err := k.Set(configPath, parts); err != nil {
				return fmt.Errorf("setting %s from %s: %w", configPath, envVar, err)
			}
		case strings.HasSuffix(configPath, ".sampling_rate"):
			floatVal, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return fmt.Errorf("%s=%q: not a valid float", envVar, value)
			}
			if err := k.Set(configPath, floatVal); err != nil {
				return fmt.Errorf("setting %s from %s: %w", configPath, envVar, err)
			}
		default:
			if err := k.Set(configPath, value); err != nil {
				return fmt.Errorf("setting %s from %s: %w", configPath, envVar, err)
			}
		}
	}

	return nil
}

func buildDatabaseURL(db *DatabaseConfig) string {
	userInfo := db.User
	if db.Password != "" {
		userInfo += ":" + db.Password
	}
	url := fmt.Sprintf("postgres://%s@%s:%s/%s", userInfo, db.Host, db.Port, db.Name)
	if db.SSLMode != "" {
		url += "?sslmode=" + db.SSLMode
	}
	return url
}

// validateAAuthKeys checks an AAuth role's signing key settings; section
// names the role in errors.
func validateAAuthKeys(section, path string, retiredPaths []string) error {
	if path == "" {
		return fmt.Errorf("%s.signing_key_path is required when %s.enabled is true", section, section)
	}
	if slices.Contains(retiredPaths, "") {
		return fmt.Errorf("%s.retired_signing_key_paths has an empty entry", section)
	}
	return nil
}

// validateDisplayURIs requires each display URL a role sets to be https:
// logo_uri, logo_dark_uri, documentation_uri, tos_uri, policy_uri, in that
// order.
func validateDisplayURIs(section string, d aauth.DisplayMetadata) error {
	for _, f := range []struct{ name, v string }{
		{"logo_uri", d.LogoURI}, {"logo_dark_uri", d.LogoDarkURI}, {"documentation_uri", d.DocumentationURI},
		{"tos_uri", d.TOSURI}, {"policy_uri", d.PolicyURI},
	} {
		if u, err := url.Parse(f.v); f.v != "" && (err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil) {
			return fmt.Errorf("%s.%s must be an https URL, got %q", section, f.name, f.v)
		}
	}
	return nil
}

// display is the Person Server's metadata display members.
func (c AAuthPersonServerConfig) display() aauth.DisplayMetadata {
	return aauth.DisplayMetadata{Name: c.Name, Description: c.Description, LogoURI: c.LogoURI, LogoDarkURI: c.LogoDarkURI,
		DocumentationURI: c.DocumentationURI, TOSURI: c.TOSURI, PolicyURI: c.PolicyURI}
}

// display is the Agent Provider's metadata display members.
func (c AAuthAgentProviderConfig) display() aauth.DisplayMetadata {
	return aauth.DisplayMetadata{Name: c.Name, Description: c.Description, LogoURI: c.LogoURI, LogoDarkURI: c.LogoDarkURI,
		DocumentationURI: c.DocumentationURI, TOSURI: c.TOSURI, PolicyURI: c.PolicyURI}
}

// validateInteractionURL accepts an empty URL or one
// domain.ValidateEndpointURL accepts. It is the deployer's own consent page, which may sit
// on an internal network; draft -12's refusal of private interaction URLs
// is for the ones a resource supplies (auth tokens).
func validateInteractionURL(v string) error {
	if v == "" {
		return nil
	}
	return domain.ValidateEndpointURL(v)
}

// AAuthPersonServerIssuer is the Person Server's issuer: its own, else the
// Agent Provider's.
func (c *Config) AAuthPersonServerIssuer() string {
	if c.AAuth.PersonServer.Issuer != "" {
		return c.AAuth.PersonServer.Issuer
	}
	return c.AAuthAgentProviderIssuer()
}

// AAuthAgentProviderIssuer is the Agent Provider's issuer: aauth.agent_provider.issuer, else
// token.issuer.
func (c *Config) AAuthAgentProviderIssuer() string {
	if c.AAuth.AgentProvider.Issuer != "" {
		return c.AAuth.AgentProvider.Issuer
	}
	return c.Token.Issuer
}
