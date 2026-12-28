package service

// Client ID Metadata Documents (CIMD) —
// draft-ietf-oauth-client-id-metadata-document.
//
// CIMD lets an OAuth client onboard with ZERO pre-registration by using an
// HTTPS URL as its `client_id`. Instead of storing client metadata in the
// authorization server's database (pre-registration or RFC 7591 dynamic
// registration), the client self-publishes a JSON metadata document at a
// stable URL it controls. When ZeroID sees a `client_id` shaped like an
// https:// URL on the authorization_code flow, it fetches that document,
// validates it came from — and describes — the claimed URL, and treats it as
// an ephemeral PUBLIC PKCE client.
//
// The trust model shifts from "central authority database" to "domain
// ownership verified through TLS + DNS": the redirect_uris array in the
// document is the primary defence against client_id theft (an attacker who
// steals a client_id cannot redirect the authorization code to their own
// domain, because their domain won't appear in the legitimate document's
// redirect_uris). This is the MCP Authorization 2025-11-25 preferred default
// for open agent ecosystems.
//
// Scope of this implementation:
//   - token_endpoint_auth_method is "none" (public PKCE, the default) or
//     private_key_jwt against a key set the document publishes in `jwks` or
//     `jwks_uri` (zeroid#264). The secret-based methods are structurally
//     impossible here — there is no registration response to deliver a secret
//     in — so cimdAllowedAuthMethods is a closed set of exactly those two.
//
//     This file previously refused private_key_jwt on the grounds that
//     honouring it "would let any party on the internet assert a confidential
//     client identity with no registration step". That was wrong, and the
//     self-reference check in synthesizeCIMDClient is why: a CIMD client_id IS
//     the URL its document was fetched from, so the only identity anyone can
//     assert is one for a URL they already control — which a public CIMD client
//     already asserts today. The assertion is an ADDED proof obligation, not a
//     new identity. See synthesizeCIMDClient for the full argument and for what
//     genuinely does bound a CIMD client's authority.
//   - authorization_code (+ optional refresh_token) grants only. This is the
//     bound that actually matters, and key-based auth does not widen it:
//     client_credentials for a CIMD client removes the user from the loop and
//     is tracked separately as zeroid#266.
//   - Synthesized clients are NEVER persisted — they live only for the request
//     that resolves them, plus a short in-memory cache.
//
// Security posture mirrors the rest of ZeroID's outbound-fetch surface (CIBA
// notification dispatch, OIDC attestation): the fetch runs through an
// SSRF-guarded HTTP client (private/loopback/link-local/metadata ranges are
// blocked with a DNS-rebinding-safe dialer), the response is size-capped, and
// the request is timeout-bounded.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
)

// CIMD defaults. Values are drawn from the draft / MCP guidance:
//   - 5 KiB document cap — a CIMD document is a handful of small string fields;
//     anything larger is either hostile or misconfigured.
//   - 1 hour default cache TTL, hard-capped at 24 h. The draft lets an AS cap
//     the cache lifetime at 24 h regardless of the document's Cache-Control.
//   - 5 second fetch timeout — server-to-server fetch of a tiny JSON doc.
const (
	defaultCIMDMaxDocumentBytes int64 = 5 * 1024
	defaultCIMDCacheTTL               = time.Hour
	maxCIMDCacheTTL                   = 24 * time.Hour
	cimdFetchTimeout                  = 5 * time.Second

	// cimdNegativeCacheTTL is how long a FAILED validation (invalid document,
	// self-reference mismatch) is remembered. Short — a client fixing its
	// document shouldn't wait long — but enough that a hostile caller replaying
	// the same dead URL cannot force revalidation work per request. Validation
	// failures are deterministic, so a longer TTL costs a healthy client nothing.
	cimdNegativeCacheTTL = time.Minute

	// cimdTransientNegativeCacheTTL is the negative-cache TTL for FETCH
	// failures (network error, timeout, non-200). These are transient: a
	// single origin blip during a refresh_token call must not lock a healthy
	// client out for a full minute after the origin recovers. 10s still caps
	// hostile replays of a dead URL at one 5s-timeout outbound fetch per 10s.
	cimdTransientNegativeCacheTTL = 10 * time.Second

	// cimdPositiveCacheFloor is the minimum positive-cache TTL even when the
	// document's Cache-Control asks for less (max-age=0, no-store): honoring
	// zero would let a document force a fresh outbound fetch on every request.
	cimdPositiveCacheFloor = time.Minute

	// maxCIMDCacheEntries bounds the resolution cache. Entries are evicted
	// lazily on same-key access and swept at insert time when the cap is hit,
	// so a caller cycling through many distinct URLs cannot grow the map
	// without bound.
	maxCIMDCacheEntries = 1000

	// maxCIMDClientIDLength caps the client_id URL length. The auth-code and
	// CIBA schemas store client_id in VARCHAR(255) columns; a longer CIMD URL
	// would surface as a DB error (500) deep in the exchange path instead of a
	// clean 400 here. 255 is far above any reasonable metadata-document URL.
	maxCIMDClientIDLength = 255

	// cimdRegistrationSource marks synthesized CIMD clients so logs and any
	// downstream code can distinguish them from "internal" (admin) and
	// "dynamic" (RFC 7591) clients. Kept out of the DB — CIMD clients are
	// never persisted.
	cimdRegistrationSource = domain.RegistrationSourceCIMD
)

// CIMD error sentinels. Callers wrap these into RFC 6749 §5.2 OAuth errors via
// cimdOAuthError so the /oauth2/authorize and /oauth2/token responses carry the
// right code + HTTP status without leaking fetch internals to the client.
var (
	// ErrCIMDDisabled — CIMD resolution was attempted but the feature is off.
	ErrCIMDDisabled = errors.New("client id metadata documents are not enabled")
	// ErrCIMDInvalidClientID — the client_id is not a well-formed CIMD URL
	// (not https, no host/path, or carries a query string or fragment).
	ErrCIMDInvalidClientID = errors.New("client_id is not a valid metadata document URL")
	// ErrCIMDDomainNotAllowed — the client_id host is not in the configured
	// allowed_domains allowlist (only meaningful when the allowlist is set).
	ErrCIMDDomainNotAllowed = errors.New("client_id host is not in the CIMD allowed_domains list")
	// ErrCIMDFetch — the document could not be retrieved (network error,
	// non-200 status, SSRF-guard rejection, timeout).
	ErrCIMDFetch = errors.New("failed to fetch client id metadata document")
	// ErrCIMDInvalidDocument — the document was retrieved but failed validation
	// (bad JSON, self-reference mismatch, missing/forbidden fields, oversize).
	ErrCIMDInvalidDocument = errors.New("client id metadata document is invalid")
)

// cimdMetadataDocument is the subset of the CIMD / RFC 7591 client metadata we
// consume. Unknown fields are ignored (forward-compatible). logo_uri / client_uri
// are accepted for spec-completeness but not acted on in v1.
type cimdMetadataDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 string   `json:"logo_uri"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	// Key material for token_endpoint_auth_method=private_key_jwt (zeroid#264).
	// RFC 7591 §2 permits exactly one of the two.
	JWKS    json.RawMessage `json:"jwks"`
	JWKSURI string          `json:"jwks_uri"`
	// draft-ietf-oauth-identity-assertion-authz-grant-04 §8: the authorization
	// grant profiles the client implements. Read only to apply that section's
	// grant_types rule; see synthesizeCIMDClient.
	AuthorizationGrantProfiles []string `json:"authorization_grant_profiles_supported"`
}

// cimdAllowedAuthMethods are the token_endpoint_auth_method values a CIMD
// document may declare.
//
// The secret-based methods are absent and always will be: a shared secret has
// no meaning for a client that never registered, because there is no
// registration response in which one could be delivered. `none` and
// `private_key_jwt` are the only two a self-published client can actually
// satisfy, which is why this is a closed set rather than a subset of the
// registered-client allow-list.
var cimdAllowedAuthMethods = map[string]bool{
	"none":                        true,
	clientAuthMethodPrivateKeyJWT: true,
}

// cimdAllowedGrantTypes is the grant-type allow-list for CIMD clients. CIMD is
// the interactive-onboarding path, so authorization_code (and its refresh
// companion) are the sensible grants — client_credentials / token-exchange
// clients register through the admin or RFC 7591 path instead.
//
// jwt-bearer is the one addition, and only for ID-JAG redemption (MCP
// Enterprise-Managed Authorization §5: an unregistered client "can use its
// Client ID Metadata Document as its client ID"). It does not let a CIMD client
// mint on its own say-so. idJAGBearer is the only place a CIMD client can
// spend it, and there it also needs an assertion the enterprise IdP signed
// naming this exact client_id, private_key_jwt client authentication against
// the document's own key, and a tenant derived from an (issuer, client_id) →
// identity binding. That binding does not exist yet, so today the
// tenant derivation refuses every CIMD client outright (cimdClientTenant). The
// NHI self-signed jwt-bearer path never reads a client at all.
//
// It is applied as an INTERSECTION over the document's list, not as a gate on
// it. The distinction is the whole of zeroid#344: the invariant worth keeping is
// that a zero-registration client cannot OBTAIN an M2M or delegation grant.
// Refusing to PARSE a document that merely mentions such a grant enforced
// nothing extra, and broke every client whose published document listed a grant
// we simply do not implement.
//
// Two things carry that invariant, and it is worth being exact about which,
// because only the first is unconditional:
//
//  1. effectiveCIMDGrantTypes filters through this map by exact string match, so
//     a synthesized client's GrantTypes is PROVABLY a subset of these three
//     values. No document can put a fourth string there. This holds regardless
//     of what any consumer does with it.
//  2. Reachability. resolveClientRegistryOrCIMD is called from IssueAuthCode,
//     the authorization_code exchange, the refresh_token rotation, and
//     authenticateRegisteredClient, and nowhere else. The last resolves a CIMD
//     client only when its caller opts in, and the only caller that does is
//     ID-JAG redemption, which needs an IdP-signed ID-JAG naming this client_id
//     and a server-derived tenant, so the document's own say-so buys nothing
//     there. The other
//     token-endpoint dispatch arms (NHI jwt-bearer, token-exchange, api_key,
//     client_credentials, CIBA, custom grants via RegisterGrant) either resolve
//     registry-only or never read a client at all, so a CIMD client_id buys
//     nothing on them.
//
// (2) is the contingent half: a future grant that BOTH resolves through
// resolveClientRegistryOrCIMD AND derives authority from the client would not be
// covered by any grant-type check, because most arms have none. A ratchet test
// (TestCIMDClientReachabilityIsBounded) fails if a new call site appears, so
// that assumption cannot rot silently. The fourth call site,
// authenticateRegisteredClient, resolves a CIMD client only for a caller that
// opts in, and TestCIMDDirectAuthOptInIsBounded pins which callers do: today,
// only idJAGBearer, whose authority comes from the IdP-signed ID-JAG rather than
// from the document.
var cimdAllowedGrantTypes = map[string]bool{
	string(domain.GrantTypeAuthorizationCode): true,
	string(domain.GrantTypeRefreshToken):      true,
	grantTypeJWTBearerURN:                     true,
}

// grantTypeJWTBearerURN and grantTypeTokenExchangeURN are the RFC 7523 / RFC
// 8693 grant type URNs as they appear in client metadata grant_types.
const (
	grantTypeJWTBearerURN     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	grantTypeTokenExchangeURN = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// cimdCacheEntry memoizes one resolution outcome — a synthesized client on
// success, the resolution error on failure (negative caching, short TTL).
// Exactly one of client / err is set.
type cimdCacheEntry struct {
	client    *domain.OAuthClient
	err       error
	expiresAt time.Time
}

// CIMDService resolves CIMD client_id URLs into ephemeral public OAuth clients.
//
// A nil *CIMDService is a valid "disabled" instance: Enabled() reports false
// and the auth-code flow falls back to the registry. This lets tests construct
// an OAuthService without wiring CIMD.
type CIMDService struct {
	httpClient       *http.Client
	enabled          bool
	allowedDomains   map[string]struct{} // lower-cased host set; empty ⇒ any host
	maxDocumentBytes int64
	cacheTTL         time.Duration
	profile          jwtalg.Profile

	mu    sync.Mutex
	cache map[string]cimdCacheEntry

	// flights collapses concurrent resolutions of the SAME client_id into one
	// outbound fetch. The cache only helps once a fetch has COMPLETED; until
	// then every arriving request was a miss and started its own fetch, so N
	// simultaneous first-time requests for one client_id meant N DNS
	// resolutions, N TLS handshakes, and N × up-to-5s of request occupancy for
	// a document that is identical every time.
	//
	// That is the amplification an unauthenticated endpoint should not offer:
	// client resolution runs BEFORE the principal chain, so no credential is
	// needed to trigger it, and concurrency was free to the caller.
	//
	// This bounds duplicate work per client_id. It does NOT bound distinct-URL
	// abuse — a caller cycling unique paths gets a fresh flight each time, and
	// walks past negative caching too. Only an edge rate limit closes that;
	// see the "Fetch abuse" note in docs/cimd.md.
	flights singleflight.Group
	// maxCacheEntries is maxCIMDCacheEntries in production; overridable in
	// tests to exercise eviction without inserting a thousand entries.
	maxCacheEntries int

	// now is injectable so tests can drive cache expiry deterministically.
	now func() time.Time
}

// CIMDConfig configures a CIMDService.
type CIMDConfig struct {
	// Enabled turns CIMD resolution on. When false, ResolveClient returns
	// ErrCIMDDisabled and the auth-code flow uses only the client registry.
	Enabled bool
	// AllowedDomains, when non-empty, restricts CIMD to client_id URLs whose
	// host is in this set (exact, case-insensitive). Empty ⇒ any public HTTPS
	// host (still SSRF-guarded).
	AllowedDomains []string
	// MaxDocumentBytes caps the fetched document size. <= 0 ⇒ default (5 KiB).
	MaxDocumentBytes int64
	// CacheTTL is how long a resolved client is cached. <= 0 ⇒ default (1 h);
	// values above 24 h are clamped to 24 h.
	CacheTTL time.Duration
	// HTTPClient is the (SSRF-guarded) client used to fetch documents. Required
	// in production; nil falls back to a plain timeout-only client (tests).
	HTTPClient *http.Client
	// Profile is the server's crypto profile: a document whose inline keys it
	// does not accept is refused.
	Profile jwtalg.Profile
}

// NewCIMDService builds a CIMDService from cfg, applying defaults + clamps.
func NewCIMDService(cfg CIMDConfig) *CIMDService {
	maxBytes := cfg.MaxDocumentBytes
	if maxBytes <= 0 {
		maxBytes = defaultCIMDMaxDocumentBytes
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultCIMDCacheTTL
	}
	if ttl > maxCIMDCacheTTL {
		ttl = maxCIMDCacheTTL
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			allowed[d] = struct{}{}
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: cimdFetchTimeout}
	}
	// Never follow redirects: the client_id is a canonical document location,
	// and a 3xx would let the effective fetch target drift from the URL every
	// validation (domain allowlist, self-reference) anchors to. A shallow copy
	// keeps the caller's client (shared SSRF-guarded transport) unmutated.
	// ErrUseLastResponse makes Do return the 3xx itself, which the fetch path
	// rejects as a non-200.
	hcCopy := *hc
	hcCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &CIMDService{
		httpClient:       &hcCopy,
		enabled:          cfg.Enabled,
		allowedDomains:   allowed,
		maxDocumentBytes: maxBytes,
		cacheTTL:         ttl,
		profile:          cfg.Profile,
		cache:            make(map[string]cimdCacheEntry),
		maxCacheEntries:  maxCIMDCacheEntries,
		now:              time.Now,
	}
}

// Enabled reports whether CIMD resolution is active. Safe on a nil receiver.
func (s *CIMDService) Enabled() bool {
	return s != nil && s.enabled
}

// AllowedDomainCount reports how many domains are in the EFFECTIVE allow-list,
// after the constructor has lower-cased and dropped blank/whitespace-only
// entries. Zero means open mode: domainAllowed admits any host.
//
// Callers reporting or gating on allow-list policy must use this rather than
// len(cfg.CIMD.AllowedDomains). The two disagree exactly where it matters:
// allowed_domains: [""] has length 1 and an effective count of 0, so a caller
// reading the raw slice concludes the deployment is locked down at the one
// moment it is wide open.
func (s *CIMDService) AllowedDomainCount() int {
	if s == nil {
		return 0
	}

	return len(s.allowedDomains)
}

// IsCIMDClientID reports whether clientID is shaped like a CIMD identifier: an
// absolute https:// URL with a host and a non-root path component. The path
// requirement is what distinguishes a CIMD identifier from a bare issuer URL,
// and matches the draft's "the client identifier is a URL [...] the path
// component MUST be present" guidance.
//
// This is a cheap syntactic gate used at the two auth-code call sites to decide
// whether to route to CIMD resolution or the client registry. Full validation
// (query/fragment rejection, self-reference, field checks) happens in
// ResolveClient. A query string or fragment still counts as CIMD-shaped here so
// ResolveClient can reject it with an actionable error instead of the request
// silently falling through to a "no such client" registry miss.
func IsCIMDClientID(clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && len(u.Path) > 1
}

// ResolveClient fetches, validates, and synthesizes an ephemeral public OAuth
// client from the CIMD document published at clientID. Returns a CIMD error
// sentinel (see the Err* vars) on any failure; callers map these via
// cimdOAuthError.
func (s *CIMDService) ResolveClient(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	if !s.Enabled() {
		return nil, ErrCIMDDisabled
	}

	// Length cap before anything else — client_id is persisted into
	// VARCHAR(255) columns (auth_codes, backchannel) downstream; catching an
	// oversize URL here turns a would-be 500 at code consumption into a clean
	// 400 at the door.
	if len(clientID) > maxCIMDClientIDLength {
		return nil, fmt.Errorf("%w: exceeds %d characters", ErrCIMDInvalidClientID, maxCIMDClientIDLength)
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(u.Path) <= 1 {
		return nil, fmt.Errorf("%w: must be an absolute https:// URL with a path", ErrCIMDInvalidClientID)
	}
	// draft-02 §3: a fragment is MUST NOT, a query is SHOULD NOT. We reject
	// both. Being stricter than the draft on the query is deliberate — the
	// client_id must be a stable, canonical document location, and rejecting
	// rather than stripping keeps the identifier the client presents everywhere
	// byte-identical to the URL the document was fetched from, which is what
	// the §4 self-reference check compares. A bare trailing '#' parses to an
	// empty fragment, so the raw string is checked too: '#' is reserved for
	// federated client ids (<iss>#<sub>), and no other client may carry one.
	if u.RawQuery != "" || u.Fragment != "" || strings.Contains(clientID, "#") {
		return nil, fmt.Errorf("%w: must not contain a query string or fragment", ErrCIMDInvalidClientID)
	}
	// draft-02 §3: userinfo is MUST NOT. Beyond conformance this is the
	// phishing shape — https://legit.example.com@evil.example/client.json
	// resolves to evil.example (domainAllowed sees the right host, so this is
	// not an allow-list bypass) while READING as legit.example.com everywhere
	// the client_id is displayed: consent screens and audit logs, which are
	// exactly where a human is asked to trust the string.
	if u.User != nil {
		return nil, fmt.Errorf("%w: must not contain userinfo", ErrCIMDInvalidClientID)
	}
	// draft-02 §3: no single- or double-dot path segments. Without this one
	// document has many spellings — /a/../client.json and /client.json name the
	// same resource — which splits the resolution cache and lets one client
	// hold several identities that the self-reference check cannot tell apart.
	// u.Path is decoded, so %2e%2e is caught here too.
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("%w: must not contain %q path segments", ErrCIMDInvalidClientID, seg)
		}
	}
	if !s.domainAllowed(u.Hostname()) {
		return nil, ErrCIMDDomainNotAllowed
	}

	if client, cachedErr, hit := s.cachedResult(clientID); hit {
		return client, cachedErr
	}

	// Cache miss. Collapse concurrent misses for this client_id into one
	// fetch; every other caller waits on that result rather than issuing its
	// own. See CIMDService.flights.
	//
	// The returned client is cloned PER CALLER below: singleflight hands the
	// same value to every waiter, and callers get a mutable *domain.OAuthClient
	// — the same reason cachedResult returns a copy. Sharing one instance
	// across waiters would let any of them mutate what the others hold.
	res, err, _ := s.flights.Do(clientID, func() (any, error) {
		// Re-check under the flight. A fetch may have completed and populated
		// the cache between the miss above and this call, in which case
		// starting a fetch would be duplicate work the flight cannot see.
		if client, cachedErr, hit := s.cachedResult(clientID); hit {
			if cachedErr != nil {
				return nil, cachedErr
			}

			return client, nil
		}

		// context.WithoutCancel: the flight must not be hostage to whichever
		// caller happened to arrive first. singleflight hands ONE execution to
		// every waiter, so with the raw ctx a caller who disconnects mid-fetch
		// cancels the fetch for everyone waiting on it — and, before the guard in
		// resolveUncached, negative-cached that cancellation, denying the
		// client_id to every later caller for cimdTransientNegativeCacheTTL.
		//
		// That was an unauthenticated, targeted denial of service: resolution
		// runs before the principal chain, so an attacker needed only to open a
		// request for a victim's client_id and abort it, once per 10 seconds, to
		// keep that client unable to log anyone in. Detaching cancellation costs
		// nothing — the fetch is independently bounded by cimdFetchTimeout, and
		// completing it populates the cache for the waiters who are still there.
		return s.resolveUncached(context.WithoutCancel(ctx), clientID, u.Hostname())
	})
	if err != nil {
		return nil, err
	}

	client, ok := res.(*domain.OAuthClient)
	if !ok || client == nil {
		// Unreachable: every non-error path above returns a non-nil
		// *domain.OAuthClient. Kept because singleflight erases the type, so a
		// future edit that returns something else would otherwise surface as a
		// nil-pointer panic inside the authorize handler rather than an error.
		return nil, fmt.Errorf("%w: resolution returned no client", ErrCIMDInvalidDocument)
	}

	return cloneCIMDClient(client), nil
}

// resolveUncached performs the actual fetch, validation, synthesis and caching
// for one client_id. Split out of ResolveClient so the singleflight callback
// stays readable; it must only be called from inside a flight, because it
// assumes the caller has established there is no usable cache entry.
//
// clientIDHost is the already-parsed host of clientID, passed in rather than
// re-derived: ResolveClient has parsed it and run it past domainAllowed before
// entering the flight, so re-parsing here would repeat that work and introduce
// an error branch that cannot be reached. It is a pure function of clientID,
// which is the singleflight key, so every caller sharing a flight agrees on it.
func (s *CIMDService) resolveUncached(
	ctx context.Context, clientID, clientIDHost string,
) (*domain.OAuthClient, error) {
	doc, docTTL, err := s.fetch(ctx, clientID)
	if err != nil {
		// A CANCELLED fetch says nothing about the origin, so it must never be
		// cached. It is not evidence the document is unreachable — only that
		// somebody stopped waiting for it — and caching it turns one abandoned
		// request into a denial for every later caller. Defence in depth behind
		// the context.WithoutCancel in ResolveClient, which stops the caller's
		// cancellation reaching here at all; both are cheap and the failure mode
		// is bad enough to want either one alone to be sufficient.
		//
		// A genuine timeout is NOT exempt: exceeding cimdFetchTimeout is real
		// evidence about the origin, and the transient TTL is the right response.
		if errors.Is(err, context.Canceled) {
			return nil, err
		}

		// Negative-cache the failure so replaying a dead URL can't force a
		// fresh timeout-bounded outbound fetch per request. Fetch errors are
		// transient (origin blip) and get the short TTL; validation errors are
		// deterministic and keep the longer one.
		ttl := cimdNegativeCacheTTL
		if errors.Is(err, ErrCIMDFetch) {
			ttl = cimdTransientNegativeCacheTTL
		}
		s.storeResult(clientID, cimdCacheEntry{err: err}, ttl)
		return nil, err
	}
	client, droppedGrants, err := synthesizeCIMDClient(clientID, doc, s.now())
	if err == nil && HasInlineJWKS(client.JWKS) {
		if keyErr := validateKeyMaterial(client.JWKS, "", true, keyMaterialRules{profile: s.profile}); keyErr != nil {
			err = fmt.Errorf("%w: %v", ErrCIMDInvalidDocument, keyErr)
		}
	}
	if err != nil {
		s.storeResult(clientID, cimdCacheEntry{err: err}, cimdNegativeCacheTTL)
		return nil, err
	}
	if err := s.redirectHostsAllowed(clientIDHost, client.RedirectURIs); err != nil {
		s.storeResult(clientID, cimdCacheEntry{err: err}, cimdNegativeCacheTTL)
		return nil, err
	}

	s.storeResult(clientID, cimdCacheEntry{client: client}, docTTL)
	resolved := log.Info().
		Str("client_id", clientID).
		Str("client_name", truncateForLog(client.Name, maxLoggedClientNameLen)).
		Int("redirect_uris", len(client.RedirectURIs))
	if len(droppedGrants) > 0 {
		// info, not warn: for a conformant document this is the designed
		// outcome, not a fault. Reported at all because the client is told
		// nothing — cimdOAuthError deliberately withholds the cause — so the
		// server log is the only place the narrowing is visible. Truncated
		// because the values are attacker-chosen (see truncateGrantTypesForLog).
		resolved = resolved.
			Strs("dropped_grant_types", truncateGrantTypesForLog(droppedGrants)).
			Strs("effective_grant_types", client.GrantTypes)
	}
	resolved.Msg("CIMD: resolved client from metadata document")
	return client, nil
}

// cimdDisplayURI returns uri when it is safe to put in front of a human, and
// "" otherwise.
//
// Safe here means one thing: an absolute https:// URL. These values end up in
// an href and an img src on a consent screen, so a `javascript:` or `data:`
// value is script execution on the authorization server's own origin, handed
// over by whoever published the document. http:// is refused too — the document
// itself must be served over https (draft §3), and a mixed-content logo would
// be blocked by the browser anyway while a mixed-content client_uri downgrades
// the one link a user might click to check who is asking.
//
// Dropping rather than rejecting the whole document is deliberate. These fields
// are decoration; a malformed one must not deny a client the ability to log
// anyone in. The consent screen then falls back to the client_id host, which
// draft §8.5 requires it to show regardless.
func cimdDisplayURI(uri string) string {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return ""
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}

	return uri
}

// redirectHostsAllowed enforces the deployment allow-list on https redirect
// destinations, not just on the host that published the document.
//
// An allow-listed publisher reads as a vetted party, and that only holds if
// the destination is vetted too. Without this check the two come apart on any
// host where more than one party can publish a path: a user-content path, a
// raw-file CDN, a bucket with broad write, a shared internal app host. Publish
// a document there naming redirect_uri https://evil.example/cb and the
// deployment sends a victim through the real login page and then to
// evil.example with a code from a genuine sign-in.
//
// Same host as the client_id passes without being listed: a document may always
// name callbacks on the host that published it, which is the ordinary case and
// needs no extra configuration.
//
// Loopback http and private-use schemes are exempt. Their destination is the
// caller's own machine, not a host anybody publishes to, so a deployment-wide
// host allow-list has nothing to say about them — and they are the native and
// MCP client shape, which must keep working.
//
// In open mode (no allow-list) domainAllowed admits everything, so this is a
// no-op. Each account's CIMD admission policy (EvaluateCIMDAdmission) then
// applies the same host rule per account, after the user signs in.
func (s *CIMDService) redirectHostsAllowed(clientIDHost string, redirectURIs []string) error {
	for _, raw := range redirectURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			// Non-https was already scheme-checked by validateCIMDRedirectURI;
			// a parse failure cannot survive it either.
			continue
		}

		host := u.Hostname()
		if strings.EqualFold(host, clientIDHost) || s.domainAllowed(host) {
			continue
		}

		return fmt.Errorf("%w: redirect_uri host %q is neither the client_id host nor in cimd.allowed_domains",
			ErrCIMDDomainNotAllowed, host)
	}

	return nil
}

// domainAllowed reports whether host passes the optional allowlist. An empty
// allowlist means "any host" (SSRF guard still applies at fetch time).
func (s *CIMDService) domainAllowed(host string) bool {
	if len(s.allowedDomains) == 0 {
		return true
	}
	_, ok := s.allowedDomains[strings.ToLower(host)]
	return ok
}

// fetch performs the SSRF-guarded GET and JSON-decodes the (size-capped) body.
// The returned duration is the positive-cache TTL for the document: the
// response's Cache-Control max-age when it asks for LESS than the configured
// TTL (clamped to cimdPositiveCacheFloor), the configured TTL otherwise. A
// client that rotates its redirect_uris can thus shorten how long a stale
// document is honored; it can never extend past the configured/24h cap.
func (s *CIMDService) fetch(ctx context.Context, docURL string) (*cimdMetadataDocument, time.Duration, error) {
	// Bound the fetch at cimdFetchTimeout regardless of the injected client's
	// own Timeout (the production SSRF-guarded client is wired at 10s), so the
	// documented 5s ceiling holds and a slow origin can't stall the request
	// path longer than that.
	ctx, cancel := context.WithTimeout(ctx, cimdFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, docURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrCIMDFetch, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		// Network error, timeout, or SSRF-guard dial rejection. Don't echo the
		// underlying message to the client (it can reveal our DNS view / internal
		// topology); the wrapped cause is preserved for server-side logs.
		return nil, 0, fmt.Errorf("%w: %v", ErrCIMDFetch, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%w: unexpected HTTP status %d", ErrCIMDFetch, resp.StatusCode)
	}

	// Read one byte past the cap so an over-limit document is detected rather
	// than silently truncated into malformed JSON.
	body, err := io.ReadAll(io.LimitReader(resp.Body, s.maxDocumentBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrCIMDFetch, err)
	}
	if int64(len(body)) > s.maxDocumentBytes {
		return nil, 0, fmt.Errorf("%w: document exceeds %d-byte limit", ErrCIMDInvalidDocument, s.maxDocumentBytes)
	}

	var doc cimdMetadataDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: response is not valid JSON: %v", ErrCIMDInvalidDocument, err)
	}
	return &doc, s.positiveCacheTTL(resp.Header.Get("Cache-Control")), nil
}

// positiveCacheTTL derives the positive-cache TTL from a response's
// Cache-Control header. A max-age (or no-store/no-cache) SHORTER than the
// configured TTL is honored, clamped to cimdPositiveCacheFloor; anything
// else — absent header, unparseable value, or a max-age longer than the
// configured TTL — yields the configured TTL. Directives only ever shorten
// the window (draft: the AS caps cache lifetime regardless of Cache-Control).
func (s *CIMDService) positiveCacheTTL(cacheControl string) time.Duration {
	ttl := s.cacheTTL
	for _, directive := range strings.Split(cacheControl, ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))
		if directive == "no-store" || directive == "no-cache" {
			return cimdPositiveCacheFloor
		}
		if v, ok := strings.CutPrefix(directive, "max-age="); ok {
			secs, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || secs < 0 {
				continue
			}
			if maxAge := time.Duration(secs) * time.Second; maxAge < ttl {
				ttl = max(maxAge, cimdPositiveCacheFloor)
			}
		}
	}
	return ttl
}

// maxLoggedDroppedGrantTypes and maxLoggedGrantTypeLen bound what a CIMD
// document can write into the log. Both the number of entries and their contents
// are attacker-chosen — the document is unauthenticated, unregistered, and
// capped only by defaultCIMDMaxDocumentBytes — so an unbounded log line lets one
// resolution emit most of a 5 KiB document as log text, and distinct URLs
// sidestep the resolution cache. internal/handler applies the same
// countermeasure to the attacker-supplied grant_type on the token endpoint.
const (
	maxLoggedDroppedGrantTypes = 8
	maxLoggedGrantTypeLen      = 64
	// maxLoggedClientNameLen bounds client_name on the resolution log line. The
	// same reasoning applies to it as to the grant types: client_name is only
	// trimmed and checked non-empty (synthesizeCIMDClient), never
	// length-limited, so it can carry most of a 5 KiB document. It is NOT
	// truncated at the source — the stored value is what a consent screen shows
	// the user, and shortening that would change what they are asked to trust.
	// Only the log copy is bounded. client_id needs no equivalent: it is already
	// capped at maxCIMDClientIDLength.
	maxLoggedClientNameLen = 128
)

// truncateForLog bounds one attacker-supplied value written to the log, marking
// the elision so the output does not silently understate the input.
func truncateForLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}

// truncateGrantTypesForLog caps the slice length and each entry's length,
// appending a marker when either bound trims something so the log does not
// silently understate what the document declared.
func truncateGrantTypesForLog(gts []string) []string {
	out := make([]string, 0, min(len(gts), maxLoggedDroppedGrantTypes)+1)
	for _, gt := range gts[:min(len(gts), maxLoggedDroppedGrantTypes)] {
		out = append(out, truncateForLog(gt, maxLoggedGrantTypeLen))
	}
	if len(gts) > maxLoggedDroppedGrantTypes {
		out = append(out, fmt.Sprintf("…and %d more", len(gts)-maxLoggedDroppedGrantTypes))
	}
	return out
}

// effectiveCIMDGrantTypes narrows a document's grant_types to the set this
// server will actually offer a CIMD client, returning the kept set and the
// dropped entries (in document order, de-duplicated).
//
// A CIMD document is a single declaration the client publishes to EVERY
// authorization server it talks to; there is no registration response and no way
// to tailor it per server. RFC 7591 §2 lets an AS ignore metadata it does not
// understand, and §3.2.1 lets it substitute the grant types it supports — so
// honouring the supported subset is the only behaviour available to a protocol
// with no registration round trip. Rejecting the document instead meant a client
// that listed, say, device_code — a grant ZeroID does not implement and could
// therefore never issue — could not log in at all, and could not fix it without
// dropping that grant for every other server it works with.
//
// The kept set is what gets stored on the synthesized client, and that is what
// carries the security property — see cimdAllowedGrantTypes for exactly how.
// Returning the raw document list instead would hand a zero-registration client
// whatever it asked for, which is precisely the hole the old allow-list existed
// to close.
//
// An empty or absent list defaults to [authorization_code] (draft §2). The
// caller decides what a missing authorization_code means — this narrows only.
func effectiveCIMDGrantTypes(declared []string) (kept, dropped []string) {
	if len(declared) == 0 {
		return []string{string(domain.GrantTypeAuthorizationCode)}, nil
	}
	seen := make(map[string]bool, len(declared))
	for _, gt := range declared {
		if seen[gt] {
			// A document may repeat a value; the synthesized client should not.
			continue
		}
		seen[gt] = true
		if gt == "" {
			// A stray empty entry declares nothing; reporting it as "dropped"
			// would just put `[""]` in the log.
			continue
		}
		if cimdAllowedGrantTypes[gt] {
			kept = append(kept, gt)
		} else {
			dropped = append(dropped, gt)
		}
	}
	return kept, dropped
}

// idJAGProfileContradicted reports whether doc claims the ID-JAG grant profile
// without declaring both grants §8 requires. Checked against the document's
// DECLARED grant_types, not the kept set: §8's MUST is on the client's
// declaration, and token-exchange is never kept, so checking kept would flag
// every conformant document too. A document that does not claim the profile
// is never contradicted, whatever it lists.
func idJAGProfileContradicted(doc *cimdMetadataDocument) bool {
	if !slices.Contains(doc.AuthorizationGrantProfiles, idJAGGrantProfile) {
		return false
	}
	return !slices.Contains(doc.GrantTypes, grantTypeTokenExchangeURN) ||
		!slices.Contains(doc.GrantTypes, grantTypeJWTBearerURN)
}

// applyIDJAGProfileGrantRule enforces draft-ietf-oauth-identity-assertion-
// authz-grant-04 §8 on a document that claims the ID-JAG profile: "A client
// that includes urn:ietf:params:oauth:grant-profile:id-jag in
// authorization_grant_profiles_supported for this specification MUST also
// include both urn:ietf:params:oauth:grant-type:token-exchange and
// urn:ietf:params:oauth:grant-type:jwt-bearer in its grant_types".
//
// A document that claims the profile without both grants contradicts itself
// about how it redeems an ID-JAG, so jwt-bearer is withdrawn from the kept set
// and reported as dropped. Narrowed, not rejected, for the same reason as
// effectiveCIMDGrantTypes: the document is published to every AS at once, and
// its authorization_code use here is unaffected. token-exchange itself is
// never kept; the client spends it at its IdP, not here.
func applyIDJAGProfileGrantRule(doc *cimdMetadataDocument, kept, dropped []string) ([]string, []string) {
	if !idJAGProfileContradicted(doc) {
		return kept, dropped
	}
	i := slices.Index(kept, grantTypeJWTBearerURN)
	if i < 0 {
		return kept, dropped
	}
	kept = slices.Delete(slices.Clone(kept), i, i+1)
	return kept, append(dropped, grantTypeJWTBearerURN)
}

// synthesizeCIMDClient validates the document against the fetch URL and turns it
// into an ephemeral public OAuth client. Pure (no I/O, no logging) so it is
// unit-testable in isolation. `now` timestamps the synthesized record.
//
// The second return is the grant types the document declared that this server
// does not offer CIMD clients — reported rather than logged here so the
// synthesizer stays pure and one resolution produces one log line. See
// effectiveCIMDGrantTypes.
func synthesizeCIMDClient(clientID string, doc *cimdMetadataDocument, now time.Time) (client *domain.OAuthClient, droppedGrantTypes []string, err error) {
	// Self-reference (draft §4): the document's own client_id MUST equal the URL
	// it was fetched from. This is what stops an attacker from hosting a document
	// that claims someone else's client_id.
	if doc.ClientID != clientID {
		return nil, nil, fmt.Errorf("%w: document client_id %q does not match its URL", ErrCIMDInvalidDocument, doc.ClientID)
	}

	// redirect_uris is required and must be non-empty for the authorization_code
	// flow — it is CIMD's primary anti-impersonation control. Each entry must
	// also pass the OAuth 2.1 scheme rules (https, loopback http, or a
	// private-use scheme) so a document cannot allow-list a plaintext
	// non-loopback callback for its own codes.
	if len(doc.RedirectURIs) == 0 {
		return nil, nil, fmt.Errorf("%w: redirect_uris is required and must be non-empty", ErrCIMDInvalidDocument)
	}
	for _, ru := range doc.RedirectURIs {
		if err := validateCIMDRedirectURI(ru); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCIMDInvalidDocument, err)
		}
	}

	// token_endpoint_auth_method: "none" (the default) or private_key_jwt.
	//
	// This used to refuse everything but "none", on the reasoning that honouring
	// key-based auth from a self-published document "would let any party on the
	// internet assert a confidential client identity with no registration step".
	// That reasoning does not survive the self-reference check twelve lines
	// above (zeroid#264). A CIMD client_id IS the URL its document was fetched
	// from, so the only identity anyone can assert is one for a URL they already
	// control — which they can assert TODAY as a public client. Requiring a
	// signed assertion on top does not hand out a new identity; it adds a proof
	// obligation to an existing one.
	//
	// The distinction that matters, and the one this preserves: a key-based CIMD
	// client is more AUTHENTICATED, not more AUTHORIZED. Its authority is
	// bounded by exactly the two things that bounded it before, neither of which
	// this touches — cimdAllowedGrantTypes (a provable subset of
	// {authorization_code, refresh_token, jwt-bearer}) and the reachability
	// bound that TestCIMDClientReachabilityIsBounded pins. In particular
	// client_credentials stays refused; granting it to a self-asserted client is
	// zeroid#266 and is a genuinely different question, because it removes the
	// user from the loop.
	authMethod := doc.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "none"
	}
	if !cimdAllowedAuthMethods[authMethod] {
		return nil, nil, fmt.Errorf(
			"%w: token_endpoint_auth_method must be \"none\" or %q; %q is not supported for a self-published client",
			ErrCIMDInvalidDocument, clientAuthMethodPrivateKeyJWT, doc.TokenEndpointAuthMethod)
	}

	// Key material is read ONLY for private_key_jwt. A document that publishes
	// `jwks` while declaring "none" is not refused — a CIMD document is one
	// declaration published to every AS at once, so it may carry keys for a
	// purpose this server has no part in. It is simply not copied onto the
	// synthesized client, so there is no path by which a public client's
	// assertion could ever be checked against it. Same reasoning as the
	// grant-type intersection in zeroid#344: narrow, do not reject.
	var jwks json.RawMessage
	var jwksURI string
	if authMethod == clientAuthMethodPrivateKeyJWT {
		if err := validateCIMDKeyMaterial(clientID, doc); err != nil {
			return nil, nil, err
		}
		jwks, jwksURI = doc.JWKS, doc.JWKSURI
	}

	// grant_types default to [authorization_code]. The document's list is
	// INTERSECTED with the CIMD allow-list rather than validated against it:
	// unsupported entries are dropped, and only a missing authorization_code is
	// fatal. See effectiveCIMDGrantTypes for why.
	grantTypes, dropped := effectiveCIMDGrantTypes(doc.GrantTypes)
	grantTypes, dropped = applyIDJAGProfileGrantRule(doc, grantTypes, dropped)
	profileContradicted := idJAGProfileContradicted(doc)
	if !slices.Contains(grantTypes, string(domain.GrantTypeAuthorizationCode)) {
		return nil, nil, fmt.Errorf("%w: grant_types must include authorization_code", ErrCIMDInvalidDocument)
	}

	// response_types, when present, must contain "code" (the only response type
	// the authorization_code flow supports).
	if len(doc.ResponseTypes) > 0 && !slices.Contains(doc.ResponseTypes, "code") {
		return nil, nil, fmt.Errorf("%w: response_types must include \"code\"", ErrCIMDInvalidDocument)
	}

	// client_name is REQUIRED here, though the draft only RECOMMENDS it.
	//
	// It is the string a human is asked to trust: a consent screen identifies the
	// application by client_name, so an absent one degrades the prompt to a raw
	// URL — both less legible and, for a URL an attacker chose, actively
	// misleading. The document's publisher is anonymous by construction: there is
	// no registration and no secret, so this label is most of what consent has to
	// go on.
	//
	// We used to fall back to the client_id. That made the weakest case — a
	// document that declined to name itself — silently indistinguishable from a
	// well-formed one, and put the choice of what the user reads in the hands of
	// whoever picked the URL.
	name := strings.TrimSpace(doc.ClientName)
	if name == "" {
		return nil, nil, fmt.Errorf("%w: client_name is required and must be non-empty", ErrCIMDInvalidDocument)
	}

	// An empty scope means "no client-side scope ceiling": the principal
	// resolver's narrowing governs (intersectScopes treats an empty allowed set
	// as unrestricted). Same as a registry public client with no scopes.
	// strings.Fields never returns nil, so no empty-slice normalization needed.
	scopes := strings.Fields(doc.Scope)

	// client_type follows the same convergence the registered paths adopted in
	// zeroid#348: a key holder is confidential (RFC 6749 §2.1), whichever route
	// produced it. Safe to vary here only because that change removed every read
	// of the raw column outside domain/ and left a ratchet test enforcing it —
	// consumers ask MayObtainAuthorizationCode / RequiresClientAuthentication,
	// both of which answer correctly for either value.
	clientType := "public"
	if authMethod == clientAuthMethodPrivateKeyJWT {
		clientType = "confidential"
	}

	return &domain.OAuthClient{
		ClientID:                 clientID,
		Name:                     name,
		ClientURI:                cimdDisplayURI(doc.ClientURI),
		LogoURI:                  cimdDisplayURI(doc.LogoURI),
		ClientType:               clientType,
		TokenEndpointAuthMethod:  authMethod,
		JWKS:                     jwks,
		JWKSURI:                  jwksURI,
		GrantTypes:               grantTypes,
		RedirectURIs:             doc.RedirectURIs,
		Scopes:                   scopes,
		RegistrationSource:       cimdRegistrationSource,
		IsActive:                 true,
		CreatedAt:                now,
		UpdatedAt:                now,
		IDJAGProfileContradicted: profileContradicted,
	}, dropped, nil
}

// validateCIMDKeyMaterial enforces the key contract for a private_key_jwt CIMD
// document. Pure, so synthesizeCIMDClient stays pure.
//
// Shares validateKeyMaterial with the registered path so the two cannot drift;
// the two policy differences are declared, not reimplemented:
//
//   - NO private-endpoint hatch. The registered path has one because an operator
//     controls what they register; an anonymous document has no operator.
//   - jwks_uri must be on the client_id's OWN host. Without that, a document can
//     point this server at an arbitrary third-party https host and drive fetches
//     to it with no credential — verifyClientAssertion resolves the key set
//     before it verifies the signature, so a garbage assertion works just as
//     well. See keyMaterialRules.sameHostAs for why same-host is the correct
//     posture rather than merely a mitigation.
//
// Failing here rather than at first authentication is the same trade the
// registered path makes: a document declaring private_key_jwt with no usable key
// describes a client that could never authenticate, and saying so at resolution
// time is an actionable error instead of a 401 the publisher debugs later.
func validateCIMDKeyMaterial(clientID string, doc *cimdMetadataDocument) error {
	// The client_id is already known to parse as an absolute https URL with a
	// non-empty host — IsCIMDClientID gates that before any fetch happens — so
	// a parse failure here is not reachable in practice. Treat it as a refusal
	// rather than ignoring the error: silently skipping the host comparison is
	// the one outcome that must not happen.
	u, err := url.Parse(clientID)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: client_id is not a usable URL", ErrCIMDInvalidDocument)
	}
	if err := validateKeyMaterial(doc.JWKS, doc.JWKSURI, true, keyMaterialRules{sameHostAs: u.Hostname()}); err != nil {
		return fmt.Errorf("%w: %v", ErrCIMDInvalidDocument, err)
	}

	return nil
}

// RedirectDeliversLocally reports whether a redirect destination can only reach
// the caller's own device: a loopback http:// callback (RFC 8252 §7.3) or a
// private-use scheme (§7.1). Both are the native/CLI/MCP client shape.
//
// It exists so the self-asserted carve-out can ask the question it actually
// means. That carve-out refuses to redirect to a CIMD client because its
// redirect_uris are attacker-CHOSEN, which would make the authorization
// endpoint an unauthenticated redirector "with the AS's own origin as the first
// hop" — a threat about a REMOTE destination. A 302 to 127.0.0.1 has no remote
// hop and no third party: the code lands on the machine the user is sitting at,
// and an attacker who can listen there already has local code execution. That is
// the same reasoning RFC 8252 uses to accept loopback callbacks from clients
// nobody registered, and it does not weaken with CIMD.
//
// It matters because loopback is the DOMINANT MCP shape — the canonical document
// in docs/cimd.md lists exactly these — so refusing there costs the entire
// browser leg and buys nothing. Web MCP clients with real https callbacks are a
// different case and stay subject to the allow-list.
//
// Private-use schemes are included on the same footing validateCIMDRedirectURI
// already gives them. Squatting one needs an attacker app installed on the
// victim's device, which is the local-code-execution case again; RFC 8252 §8.1
// notes the risk and still accepts them.
//
// Callers must pass a redirect_uri already matched against the client's
// registered list — this judges reachability, not membership.
func RedirectDeliversLocally(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}

	switch u.Scheme {
	case "https":
		return false
	case "http":
		return isLoopbackHost(u.Hostname())
	case "":
		// Not an absolute URI. validateCIMDRedirectURI rejects these, so this is
		// unreachable for a CIMD client; fail closed rather than guess.
		return false
	default:
		return true
	}
}

// validateCIMDRedirectURI enforces OAuth 2.1 §2.3-style redirect URI scheme
// rules on a CIMD document entry: https:// always OK; http:// only for
// loopback hosts (native/CLI callbacks per RFC 8252 §7.3); any other non-empty
// scheme is treated as a private-use scheme (native apps, e.g. myapp:/cb).
// Relative URIs are rejected — a redirect target must be absolute.
func validateCIMDRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect_uri %q is not a valid URI", raw)
	}
	// A fragment is never valid on a redirect URI (RFC 6749 §3.1.2) — it would
	// clobber the fragment the server appends. Reject regardless of scheme.
	if u.Fragment != "" {
		return fmt.Errorf("redirect_uri %q must not contain a fragment", raw)
	}
	switch u.Scheme {
	case "https", "http":
		// https:// and loopback http:// must be absolute (host present) and
		// carry no userinfo. url.Parse accepts rootless forms like "https:/cb"
		// (Host == "") — those are not usable redirect targets and must not
		// pass validation just because the scheme matched.
		if u.Host == "" {
			return fmt.Errorf("redirect_uri %q must be an absolute URI with a host", raw)
		}
		if u.User != nil {
			return fmt.Errorf("redirect_uri %q must not contain userinfo", raw)
		}
		if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect_uri %q: http is only permitted for loopback hosts", raw)
		}
		return nil
	case "":
		return fmt.Errorf("redirect_uri %q must be an absolute URI", raw)
	default:
		// Private-use scheme (RFC 8252 §7.1) — native app callback.
		return nil
	}
}

// cachedResult returns the memoized outcome for clientID if present and
// unexpired: (client, nil, true) for a positive entry, (nil, err, true) for a
// negative one, (nil, nil, false) on a miss. Stale entries are evicted on
// access. Positive hits return a COPY so a caller cannot mutate the cached
// instance.
func (s *CIMDService) cachedResult(clientID string) (*domain.OAuthClient, error, bool) {
	// The clone happens OUTSIDE the lock. It is six slice allocations, and this
	// runs on every cache hit for every CIMD request — /oauth2/authorize, the
	// code exchange and every refresh rotation — against one service-wide mutex.
	// Copying the pointer under the lock and cloning after it keeps the critical
	// section to a map lookup and a time comparison. Safe because cached entries
	// are never mutated in place: storeResult always writes a fresh clone, so the
	// instance this pointer names cannot change under us.
	s.mu.Lock()
	e, ok := s.cache[clientID]
	if ok && s.now().After(e.expiresAt) {
		delete(s.cache, clientID)
		ok = false
	}
	s.mu.Unlock()

	if !ok {
		return nil, nil, false
	}
	if e.err != nil {
		return nil, e.err, true
	}

	return cloneCIMDClient(e.client), nil, true
}

// cloneCIMDClient copies c so the result shares no slice backing storage with
// c. A plain `*c` struct copy leaves the slice fields aliasing the original — a
// caller appending to or mutating one of them would corrupt the cached entry and
// race every other caller holding a copy.
//
// This list WAS an enumeration that went stale the moment a slice field was
// added: zeroid#264 put `jwks` on the synthesized client and did not add it
// here, so every caller resolving a key-based CIMD client shared one backing
// array for its VERIFICATION KEY MATERIAL — with the cache and with each other.
// Nothing mutated it, so nothing broke and -race stayed silent, which is exactly
// how the next one would land too. `metadata` was missing for the same reason
// and had simply never been populated.
//
// TestCloneCIMDClientCoversEveryReferenceField walks the struct by reflection
// and fails if any slice-kinded field is left aliasing, so adding a field to
// domain.OAuthClient cannot quietly reintroduce this. The enumeration below is
// still explicit — it is fast and readable — but it is now checked rather than
// trusted.
func cloneCIMDClient(c *domain.OAuthClient) *domain.OAuthClient {
	cp := *c
	cp.GrantTypes = slices.Clone(c.GrantTypes)
	cp.RedirectURIs = slices.Clone(c.RedirectURIs)
	cp.Scopes = slices.Clone(c.Scopes)
	cp.Contacts = slices.Clone(c.Contacts)
	cp.JWKS = slices.Clone(c.JWKS)
	cp.Metadata = slices.Clone(c.Metadata)
	return &cp
}

// storeResult caches entry under clientID for ttl, keeping the map bounded:
// when the cap is reached it sweeps expired entries, and if the map is somehow
// still full it evicts one arbitrary entry rather than growing. Positive
// entries store a COPY of the client.
func (s *CIMDService) storeResult(clientID string, entry cimdCacheEntry, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.cache[clientID]; !exists && len(s.cache) >= s.maxCacheEntries {
		now := s.now()
		for k, v := range s.cache {
			if now.After(v.expiresAt) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= s.maxCacheEntries {
			for k := range s.cache {
				delete(s.cache, k)
				break
			}
		}
	}
	if entry.client != nil {
		entry.client = cloneCIMDClient(entry.client)
	}
	entry.expiresAt = s.now().Add(ttl)
	s.cache[clientID] = entry
}
