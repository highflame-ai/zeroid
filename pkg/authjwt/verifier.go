package authjwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog"
)

var (
	ErrNoToken           = errors.New("authjwt: no token provided")
	ErrInvalidToken      = errors.New("authjwt: invalid token")
	ErrExpiredToken      = errors.New("authjwt: token expired")
	ErrInvalidIssuer     = errors.New("authjwt: invalid issuer")
	ErrInvalidAudience   = errors.New("authjwt: invalid audience")
	ErrInvalidTenant     = errors.New("authjwt: token is for another tenant")
	ErrUnsupportedAlg    = errors.New("authjwt: unsupported signing algorithm")
	ErrUnsupportedType   = errors.New("authjwt: token is not an access token")
	ErrNoKeySet          = errors.New("authjwt: no JWKS available")
	ErrInsufficientScope = errors.New("authjwt: insufficient scope")
	ErrResourceMismatch  = errors.New("authjwt: token is not bound to this resource")
	ErrTokenRevoked      = errors.New("authjwt: token revoked or inactive")
	ErrIntrospectFailed  = errors.New("authjwt: introspection request failed")
)

// allowedAlgorithms restricts which signing algorithms are accepted.
// Prevents algorithm confusion attacks.
var allowedAlgorithms = map[jwa.SignatureAlgorithm]struct{}{
	jwa.RS256():   {},
	jwa.ES256():   {},
	jwa.MLDSA44(): {},
	jwa.MLDSA65(): {},
	jwa.MLDSA87(): {},
}

// allowedTokenTypes are the JOSE `typ` values that identify an access token.
// Any other value names a different kind of token — a WIMSE proof token is
// typed wpt+jwt — and such a token must not be usable as a bearer token.
var allowedTokenTypes = map[string]struct{}{
	"JWT":    {},
	"at+jwt": {},
}

// Verifier validates ZeroID-issued JWTs using a remote JWKS.
type Verifier struct {
	jwks          *JWKSClient
	issuer        string
	audience      string
	accountID     string
	projectID     string
	introspectURL string
	httpClient    *http.Client
	logger        zerolog.Logger
}

// VerifierConfig configures a Verifier.
type VerifierConfig struct {
	// JWKSURL is the URL of the JWKS endpoint (e.g., "https://auth.example.com/.well-known/jwks.json").
	// To also accept post-quantum (ML-DSA) access tokens, use the server's
	// /.well-known/jwks-pq.json, which lists every key.
	// Required.
	JWKSURL string

	// Issuer is the expected "iss" claim value. If set, tokens with a
	// different issuer are rejected. Recommended for production.
	Issuer string

	// Audience is the expected "aud" claim value. If set, tokens without this
	// audience are rejected.
	//
	// NOT an authorization signal, and not proof a token was minted for you.
	// ZeroID stamps `aud` on every token it issues (defaulting to the issuer URL
	// to satisfy JWT-SVID §3), and since RFC 8707 resource binding a caller may
	// set it to any absolute URI by passing the RFC 8707 `resource` parameter at
	// the token endpoint. So pinning this to your own identifier does not
	// establish that the authorization server intended the token for your service
	// — any tenant principal can request that value.
	//
	// Use it as a routing/hygiene filter if you like. Authorize on the claims
	// that carry authority: `scopes`, the principal (`sub` / identity_type /
	// trust_level), and — for a resource binding ZeroID actually recorded — the
	// `resource` claim (Claims.Resource), which callers cannot forge because it
	// is server-reserved.
	Audience string

	// AccountID and ProjectID name the one tenant this service serves. If set,
	// a token whose account_id or project_id claim differs, or is missing, is
	// rejected. Every tenant of a ZeroID server shares its issuer and signing
	// keys, so set these on a single-tenant service: without them a token of
	// any tenant passes. A service that serves many tenants leaves them empty
	// and must scope each request by Claims.AccountID and Claims.ProjectID.
	// ProjectID needs AccountID.
	AccountID string
	ProjectID string

	// IntrospectURL is the URL of the token introspection endpoint (RFC 7662).
	// Required for VerifyRealTime(). Typically "https://auth.example.com/oauth2/token/introspect".
	// If not set, VerifyRealTime() falls back to local-only validation.
	IntrospectURL string

	// Logger for verification events. Defaults to no-op.
	Logger zerolog.Logger

	// JWKSOptions are passed to the underlying JWKS client.
	JWKSOptions []JWKSOption
}

// NewVerifier creates a Verifier that validates tokens against a remote JWKS.
//
// Returns an error only for config-level problems (empty JWKSURL, ProjectID
// without AccountID). The initial
// JWKS fetch is best-effort — if the issuer is briefly unreachable at startup
// (cross-service race during cluster bootstrap), the verifier still returns
// successfully and the JWKS will be fetched lazily on the first Verify() call.
// Call Close() to release resources.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.JWKSURL == "" {
		return nil, fmt.Errorf("authjwt: JWKSURL is required")
	}
	if cfg.ProjectID != "" && cfg.AccountID == "" {
		return nil, errors.New("authjwt: ProjectID needs AccountID: two accounts may use the same project ID")
	}

	opts := append(cfg.JWKSOptions, WithLogger(cfg.Logger))
	jwks, err := NewJWKSClient(cfg.JWKSURL, opts...)
	if err != nil {
		return nil, err
	}

	return &Verifier{
		jwks:          jwks,
		issuer:        cfg.Issuer,
		audience:      cfg.Audience,
		accountID:     cfg.AccountID,
		projectID:     cfg.ProjectID,
		introspectURL: cfg.IntrospectURL,
		httpClient:    http.DefaultClient,
		logger:        cfg.Logger,
	}, nil
}

// Verify parses and validates a JWT string, returning the extracted claims.
// It performs:
//  1. JWS signature verification against the cached JWKS (auto-matches kid+alg)
//  2. Algorithm allowlist check (RS256, ES256 and ML-DSA only)
//  3. Standard claim validation (exp, iat, nbf)
//  4. Issuer verification (if configured)
//  5. Tenant verification (if configured)
//  6. On unknown kid: one-time JWKS refresh + retry (handles key rotation)
func (v *Verifier) Verify(ctx context.Context, tokenString string) (*Claims, error) {
	if tokenString == "" {
		return nil, ErrNoToken
	}

	claims, err := v.verify(ctx, tokenString)
	if err != nil {
		// If verification failed, check if it's a kid miss — try refreshing JWKS once.
		kid := extractKID(tokenString)
		if kid != "" && v.jwks.RefreshIfMissing(ctx, kid) {
			// Retry with refreshed key set.
			claims, err = v.verify(ctx, tokenString)
			if err != nil {
				return nil, err
			}
			return claims, nil
		}
		return nil, err
	}

	return claims, nil
}

func (v *Verifier) verify(ctx context.Context, tokenString string) (*Claims, error) {
	keySet := v.jwks.KeySet()
	if keySet == nil || keySet.Len() == 0 {
		// Cold path: the initial fetch failed (or hasn't run yet) and no
		// background refresh has populated the cache. Try once synchronously
		// before failing the verification — this is the lazy fetch that lets
		// startup races resolve themselves on first use.
		if err := v.jwks.EnsureLoaded(ctx); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNoKeySet, err)
		}
		keySet = v.jwks.KeySet()
		if keySet == nil || keySet.Len() == 0 {
			return nil, ErrNoKeySet
		}
	}

	// Reject alg=none / HS* before any further work — JWT-SVID §3.
	if err := validateAlg(tokenString); err != nil {
		return nil, err
	}

	// Parse and validate in one step. WithKeySet uses kid+alg to select the key.
	parseOpts := []jwt.ParseOption{
		jwt.WithKeySet(keySet),
		jwt.WithValidate(true),
		jwt.WithContext(ctx),
	}
	if v.issuer != "" {
		parseOpts = append(parseOpts, jwt.WithIssuer(v.issuer))
	}
	if v.audience != "" {
		parseOpts = append(parseOpts, jwt.WithAudience(v.audience))
	}

	token, err := jwt.Parse([]byte(tokenString), parseOpts...)
	if err != nil {
		// jwx v4 swapped the function-style sentinels (ErrTokenExpired() etc.)
		// for typed error structs that satisfy errors.Is via their (*Is) method.
		if errors.Is(err, jwt.TokenExpiredError{}) {
			return nil, fmt.Errorf("%w: %v", ErrExpiredToken, err)
		}
		if errors.Is(err, jwt.InvalidIssuerError{}) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
		}
		if errors.Is(err, jwt.InvalidAudienceError{}) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAudience, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	// An assertion ZeroID issued for a third party, which holds it, is not an
	// access token. Only a verifier configured with its audience (checked
	// above) may accept it.
	if v.audience == "" && token.Has("exchange_only") {
		return nil, fmt.Errorf("%w: the token is an assertion for another audience", ErrInvalidAudience)
	}

	// Verify the algorithm is in our allowlist.
	if err := v.checkHeader(tokenString); err != nil {
		return nil, err
	}

	claims := extractClaims(token)
	if (v.accountID != "" && claims.AccountID != v.accountID) || (v.projectID != "" && claims.ProjectID != v.projectID) {
		return nil, ErrInvalidTenant
	}
	return claims, nil
}

// checkHeader parses the JWS header to verify the algorithm and the token
// type are both acceptable.
// This is defense-in-depth — lestrrat-go/jwx already validates the signature
// against the key type, but we explicitly reject unexpected algorithms, and
// nothing in the claims says whether the token is an access token or a proof
// token, so the header has to answer that.
func (v *Verifier) checkHeader(tokenString string) error {
	msg, err := jws.Parse([]byte(tokenString))
	if err != nil {
		return fmt.Errorf("%w: cannot parse JWS: %v", ErrInvalidToken, err)
	}
	sigs := msg.Signatures()
	if len(sigs) == 0 {
		return fmt.Errorf("%w: no signatures", ErrInvalidToken)
	}
	// jwx v4: Headers.Algorithm() returns (alg, present); a header without
	// alg is rejected here so we never let a malformed JOSE through.
	alg, ok := sigs[0].ProtectedHeaders().Algorithm()
	if !ok {
		return fmt.Errorf("%w: missing alg header", ErrInvalidToken)
	}
	if _, allowed := allowedAlgorithms[alg]; !allowed {
		return fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}
	// A token is usable as a bearer access token only if its typ says so. The
	// header is signed, so a holder cannot strip or change this. An absent typ
	// is accepted for tokens minted before the field was set; a typ that names
	// another token kind (a WIMSE proof token, wpt+jwt) is refused.
	if typ, present := sigs[0].ProtectedHeaders().Type(); present && typ != "" {
		if _, allowed := allowedTokenTypes[typ]; !allowed {
			return fmt.Errorf("%w: typ %q", ErrUnsupportedType, typ)
		}
	}
	return nil
}

// VerifyRealTime performs local JWT validation followed by a server-side
// introspection call (RFC 7662) to confirm the token has not been revoked.
// Use this for high-stakes operations where real-time revocation checking matters.
//
// If IntrospectURL was not configured, this falls back to local-only validation
// (equivalent to Verify).
func (v *Verifier) VerifyRealTime(ctx context.Context, tokenString string) (*Claims, error) {
	// Step 1: local validation (signature, expiry, issuer, audience).
	claims, err := v.Verify(ctx, tokenString)
	if err != nil {
		return nil, err
	}

	// Step 2: server-side introspection.
	if v.introspectURL == "" {
		v.logger.Warn().Msg("introspect URL not configured, falling back to local-only validation")
		return claims, nil
	}

	active, err := v.introspect(ctx, tokenString)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntrospectFailed, err)
	}
	if !active {
		return nil, ErrTokenRevoked
	}

	return claims, nil
}

// introspect calls the RFC 7662 introspection endpoint and returns whether
// the token is active.
func (v *Verifier) introspect(ctx context.Context, tokenString string) (bool, error) {
	form := url.Values{"token": {tokenString}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.introspectURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, fmt.Errorf("build introspect request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("introspect HTTP call: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("introspect returned status %d", resp.StatusCode)
	}

	var result struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, fmt.Errorf("decode introspect response: %w", err)
	}

	return result.Active, nil
}

// Close releases resources held by the verifier (stops JWKS background refresh).
func (v *Verifier) Close() {
	v.jwks.Close()
}

// extractKID reads the kid from a JWT header without full parsing/validation.
func extractKID(tokenString string) string {
	msg, err := jws.Parse([]byte(tokenString))
	if err != nil {
		return ""
	}
	sigs := msg.Signatures()
	if len(sigs) == 0 {
		return ""
	}
	// jwx v4: KeyID() returns (string, present); absent kid → empty.
	kid, _ := sigs[0].ProtectedHeaders().KeyID()
	return kid
}
