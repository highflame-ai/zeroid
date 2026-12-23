// Package integration_test contains end-to-end integration tests for the
// ZeroID service. Tests spin up a real PostgreSQL container via testcontainers,
// wire the full service stack through zeroid.NewServer, and exercise every
// supported OAuth2 flow through an httptest.Server.
package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/domain"
)

const (
	testIssuer    = "https://auth.test.zeroid.dev"
	testKeyID     = "test-key-1"
	testAccountID = "acct-test-001"
	testProjectID = "proj-test-001"
	testWIMSE     = "zeroid.dev"
	// testSigningJWKSName is the branded well-known suffix this test
	// deployment configures; the verification JWKS is served at
	// /.well-known/<testSigningJWKSName>.
	testSigningJWKSName = "test-receipt-keys"

	// authorization_code / refresh_token test constants.
	testHMACSecret  = "test-hmac-secret-zeroid-32bytes!!"
	testCLIClientID = "zeroid-cli-test"
	testMCPClientID = "zeroid-mcp-test"
	testRedirectURI = "http://localhost:9999/callback"
)

// adminPath prepends the default admin route prefix to a relative path.
// With the default prefix "" (admin at the router root) this is the identity
// function; it stays so tests keep working if a deployment prefix returns.
func adminPath(path string) string {
	return zeroid.DefaultAdminPathPrefix + path
}

// testServer is the shared httptest.Server for all tests in this package.
var testServer *httptest.Server

// testZeroIDServer is the zeroid.Server instance, exposed for tests that need
// direct access to server methods (e.g., IdentityExists).
var testZeroIDServer *zeroid.Server

// testServiceTokens is the service_tokens block the shared server starts with.
var testServiceTokens zeroid.ServiceTokensConfig

// testServerPrivKey is the server's ECDSA signing key, accessible so tests can
// build valid assertions without going through disk files.
var testServerPrivKey *ecdsa.PrivateKey

// testVerifyOnlyRSAKey is an RSA key the server publishes and trusts but does
// not sign with (keys.rsa_verify_only_keys), under testVerifyOnlyRSAKeyID.
var testVerifyOnlyRSAKey *rsa.PrivateKey

const testVerifyOnlyRSAKeyID = "test-rsa-0"

// testDB is a bun.DB handle connected to the same postgres container the server
// uses. Exposed so tests can exercise repository-level transactional semantics
// directly, bypassing the HTTP surface.
var testDB *bun.DB

// testTrustedServiceHeader gates the test TrustedServiceValidator: requests
// carrying this header (any non-empty value) are treated as a trusted internal
// service for external-principal exchange. The value is echoed back as the
// service name (the `trusted_by` claim).
const testTrustedServiceHeader = "X-Test-Trusted-Service"

// cibaInitiatorHeaders marks a bc-authorize call as coming from a trusted
// service, the way a deployer that fronts public CIBA clients with its own
// service relays them. Public clients are refused at bc-authorize without it
// (backchannel.allow_unauthenticated_public_clients defaults to false).
func cibaInitiatorHeaders() map[string]string {
	return map[string]string{testTrustedServiceHeader: "ciba-test-initiator"}
}

// testApproverSubHeader stands in for a deployer's user-authentication layer
// on the CIBA approve/deny endpoints: when present, the test global middleware
// sets a session-authenticated zeroid.ApproverIdentity with this subject.
const testApproverSubHeader = "X-Test-Approver-Sub"

// testApprovalChannelWriteHeader stands in for a deployer's most trusted admin
// caller: when present, the test global middleware marks the request with
// zeroid.WithTrustedApprovalChannelWrite.
const testApprovalChannelWriteHeader = "X-Test-Approval-Channel-Write"

// testCallerIdentityIDHeader and testCallerWIMSEHeader stand in for a
// deployer's admin authentication having verified that the request was made
// by a registered identity acting as itself: when either is present, the test
// AdminAuth middleware marks the request with zeroid.WithCallerIdentity. A
// real deployer derives the value from the credential it verified, never from
// a header the client sets.
//
// testCallerScopesHeader (space-separated) and testCallerAPIKeyIDHeader stand
// in for the verified token's scopes and api_key_id claims; a request that
// sends no scopes header stands for a token with no scopes.
// testTrustedOwnerWriteHeader marks the request zeroid.WithTrustedOwnerWrite.
const (
	testCallerIdentityIDHeader  = "X-Test-Caller-Identity-ID"
	testCallerWIMSEHeader       = "X-Test-Caller-WIMSE-URI"
	testCallerScopesHeader      = "X-Test-Caller-Scopes"
	testCallerAPIKeyIDHeader    = "X-Test-Caller-API-Key-ID"
	testTrustedOwnerWriteHeader = "X-Test-Trusted-Owner-Write"
)

// testInteractiveLoginURL is the stub consent surface for the #276 tests.
const testInteractiveLoginURL = "https://studio.example.test/login"

// trustedServiceCtxKey is the context key the test global middleware uses to
// pass the trusted-service name through to the validator.
type trustedServiceCtxKey struct{}

// revocationEventCapture is a thread-safe sink for RevocationEvents emitted by
// the server's RevocationNotifier. Tests filter by JTI / account so the shared
// server doesn't leak events across tests.
type revocationEventCapture struct {
	mu     sync.Mutex
	events []zeroid.RevocationEvent
}

func (c *revocationEventCapture) add(e zeroid.RevocationEvent) {
	c.mu.Lock()
	c.events = append(c.events, e)
	c.mu.Unlock()
}

// forJTI returns every captured event whose JTI matches.
func (c *revocationEventCapture) forJTI(jti string) []zeroid.RevocationEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []zeroid.RevocationEvent
	for _, e := range c.events {
		if e.JTI == jti {
			out = append(out, e)
		}
	}
	return out
}

// forReason returns every captured event whose Reason matches.
func (c *revocationEventCapture) forReason(reason string) []zeroid.RevocationEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []zeroid.RevocationEvent
	for _, e := range c.events {
		if e.Reason == reason {
			out = append(out, e)
		}
	}
	return out
}

// count returns the total number of captured events.
func (c *revocationEventCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

// revocationCapture is the shared sink, wired into the server in TestMain.
var revocationCapture = &revocationEventCapture{}

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	ctx := context.Background()

	// Start a real PostgreSQL container.
	pgContainer, err := tcpostgres.Run(ctx,
		"postgres:14-alpine",
		tcpostgres.WithDatabase("zeroid_test"),
		tcpostgres.WithUsername("zeroid"),
		tcpostgres.WithPassword("zeroid"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start postgres: %v\n", err)
		return 1
	}
	defer pgContainer.Terminate(ctx) //nolint:errcheck

	dbURL, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		fmt.Fprintf(os.Stderr, "get connection string: %v\n", err)
		return 1
	}
	sharedDBURL = dbURL // used by federation-test helpers (external_idp_test.go).

	// Generate the server's ECDSA P-256 key pair and write to temp files.
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate key pair: %v\n", err)
		return 1
	}
	testServerPrivKey = privKey

	// The deployment's own workload issuer (service_workload_token_test.go):
	// a cluster serving one signing key, as Kubernetes does for its
	// service-account tokens.
	stopWorkloadIssuer, err := startTestWorkloadIssuer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start workload issuer: %v\n", err)
		return 1
	}
	defer stopWorkloadIssuer()

	// Internal service tokens (service_tokens_test.go). Every client named
	// here is under the reserved prefix. Kept in testServiceTokens so a test
	// that changes them can put them back.
	testServiceTokens = zeroid.ServiceTokensConfig{
		AccountID:             testServiceAccount,
		ProjectID:             testServiceProject,
		AssertedTenantClients: []string{testAssertingClient, testWorkloadClient},
		SessionBrokerClients:  []string{testBrokerClient, testWorkloadBrokerClient},
		ServedResources: map[string][]string{
			testOnBehalfClient: {testServedResourcePrefix},
		},
		// Services that authenticate with their cluster's token, not a
		// key (CAP-IDN-038). The JWKS is on loopback, hence the hatch.
		WorkloadIssuer: zeroid.ServiceWorkloadIssuerConfig{
			Issuer:                testWorkloadIssuer,
			JWKSURI:               testWorkloadJWKSURL,
			AllowPrivateEndpoints: true,
		},
		WorkloadClients: map[string]string{
			testWorkloadClient:          testWorkloadSubject,
			testWorkloadSwitchingClient: testWorkloadSwitchingSubject,
			testWorkloadOutsideClient:   testWorkloadOutsideSubject,
			testWorkloadBrokerClient:    testWorkloadBrokerSubject,
		},
	}

	privPath, pubPath, cleanKeys, err := writeKeyFiles(privKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "write key files: %v\n", err)
		return 1
	}
	defer cleanKeys()

	// Generate RSA 2048 key pair for RS256 signing (api_key grant).
	rsaPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate RSA key pair: %v\n", err)
		return 1
	}
	rsaPrivPath, rsaPubPath, cleanRSA, err := writeRSAKeyFiles(rsaPrivKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "write RSA key files: %v\n", err)
		return 1
	}
	defer cleanRSA()

	testVerifyOnlyRSAKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate verify-only RSA key pair: %v\n", err)
		return 1
	}
	_, verifyOnlyPubPath, cleanVerifyOnly, err := writeRSAKeyFiles(testVerifyOnlyRSAKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "write verify-only RSA key files: %v\n", err)
		return 1
	}
	defer cleanVerifyOnly()

	// Build zeroid.Config for the test server.
	cfg := zeroid.Config{
		Server: zeroid.ServerConfig{
			Port:                   "0", // not used — httptest picks a port
			Env:                    "test",
			ShutdownTimeoutSeconds: 5,
		},
		Database: zeroid.DatabaseConfig{
			URL:          dbURL,
			MaxOpenConns: 5,
			MaxIdleConns: 2,
		},
		Keys: zeroid.KeysConfig{
			PrivateKeyPath:    privPath,
			PublicKeyPath:     pubPath,
			KeyID:             testKeyID,
			RSAPrivateKeyPath: rsaPrivPath,
			RSAPublicKeyPath:  rsaPubPath,
			RSAKeyID:          "test-rsa-1",
			RSAVerifyOnlyKeys: []string{testVerifyOnlyRSAKeyID + "=" + verifyOnlyPubPath},
		},
		Token: zeroid.TokenConfig{
			Issuer:         testIssuer,
			DefaultTTL:     3600,
			MaxTTL:         90 * 24 * 3600, // 90 days — needed for authorization_code CLI tokens
			HMACSecret:     testHMACSecret,
			AuthCodeIssuer: testIssuer,
			// Accept-and-verify posture for the suite (this is the LoadConfig
			// default, but a struct literal doesn't get koanf defaults — so set
			// it explicitly, else the suite would run strict and every
			// anonymous introspect()/revoke() helper call would 401). The
			// strict-mode path is exercised by toggling
			// SetRequireTokenInspectionAuth in its dedicated test.
			AllowUnauthenticatedTokenInspection: true,
		},
		Telemetry: zeroid.TelemetryConfig{
			Enabled: false,
		},
		Logging: zeroid.LoggingConfig{
			Level: "warn",
		},
		// Integration tests register CIBA notification endpoints under the
		// RFC 6761 reserved `.example.test` TLD (e.g. https://ping.example.test/cb)
		// which never resolves. Disable the SSRF guard so the resolver-failure
		// path doesn't reject test fixtures. Production deployments keep this
		// false — see GHSA-599q-j34m-33vc.
		Backchannel: zeroid.BackchannelConfig{
			AllowPrivateNotificationEndpoints: true,
		},
		// The attestation OIDC verifier fixtures run a discovery + JWKS
		// httptest server on 127.0.0.1, which the new SSRF guard blocks by
		// default. Relax it for this test deployment, exactly as the
		// Backchannel flag above does for loopback notification endpoints.
		// Production deployments keep this false.
		Attestation: zeroid.AttestationConfig{
			AllowPrivateIssuerEndpoints: true,
		},
		// Same reason as the two flags above: the private_key_jwt `jwks_uri`
		// fixtures serve a key set from an httptest listener on 127.0.0.1,
		// which the SSRF guard blocks by default. Production keeps this false —
		// a registered jwks_uri is attacker-supplied wherever DCR is open.
		// Client secrets use the default (SHA-256) storage, so the bcrypt
		// upgrade path runs end to end (client_secret_hash_test.go).
		ClientAuth: zeroid.ClientAuthConfig{
			AllowPrivateJWKSEndpoints: true,
		},
		// Opt this test deployment into workload-attested signing with a
		// branded well-known name + purpose allowlist — exactly what a
		// product deployer supplies. ZeroID itself ships product-agnostic.
		SigningCreds: zeroid.SigningCredsConfig{
			MaxTTLSeconds:      3600,
			AuditRetentionDays: 400,
			AllowedPurposes:    []string{"receipt", "authz_audit"},
			JWKSPurpose:        "receipt",
			WellKnownJWKSName:  testSigningJWKSName,
		},
		// Client ids only EnsureClient may register (service_token_foundations_test.go).
		ReservedClientIDs: zeroid.ReservedClientIDsConfig{
			Names:    []string{testReservedClientID},
			Prefixes: []string{testReservedClientPrefix},
		},
		// Internal service tokens (service_tokens_test.go). Every client named
		// here is under the reserved prefix.
		ServiceTokens: testServiceTokens,
		WIMSEDomain:   testWIMSE,
	}

	// Create the server — handles DB connection, migrations, and wiring.
	srv, err := zeroid.NewServer(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create server: %v\n", err)
		return 1
	}

	testZeroIDServer = srv

	// Install a capturing RevocationNotifier so revocation tests can
	// assert that exactly one event fires per revoked JTI on every path. Force
	// synchronous dispatch so assertions are deterministic without sleeps racing
	// the detached goroutine.
	srv.SetRevocationNotifier(func(_ context.Context, e zeroid.RevocationEvent) error {
		revocationCapture.add(e)
		return nil
	})
	srv.SetRevocationNotifyDispatchSync(true)

	// Reserved scopes under a test-only prefix, so no other test's scopes are
	// affected. The authorizer refuses keys created by testDemotedUser.
	if err := srv.SetReservedScopes([]string{testReservedPrefix}, func(_ context.Context, g zeroid.ReservedScopeGrant) error {
		if g.CreatedBy == testDemotedUser {
			return fmt.Errorf("%w: the key's creator is no longer an org owner or admin", zeroid.ErrReservedScopeDenied)
		}
		if g.CreatedBy == testBrokenAuthorizerUser {
			return errors.New("admin unreachable at http://internal-admin:8040")
		}
		return nil
	}, testReservedMaxTTL); err != nil {
		fmt.Fprintf(os.Stderr, "set reserved scopes: %v\n", err)
		return 1
	}

	// Wire a TrustedServiceValidator gated on a test header so the
	// external-principal exchange (role / privilege_scope) tests can exercise
	// both the trusted and untrusted caller paths against the same server.
	srv.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(testTrustedServiceHeader) != "" {
				r = r.WithContext(context.WithValue(r.Context(), trustedServiceCtxKey{}, r.Header.Get(testTrustedServiceHeader)))
			}
			if r.Header.Get(testApprovalChannelWriteHeader) != "" {
				r = r.WithContext(zeroid.WithTrustedApprovalChannelWrite(r.Context()))
			}
			if r.Header.Get(testReservedScopeWriteHeader) != "" {
				r = r.WithContext(zeroid.WithReservedScopeWrite(r.Context()))
			}
			if sub := r.Header.Get(testApproverSubHeader); sub != "" {
				r = r.WithContext(zeroid.WithApproverIdentity(r.Context(), zeroid.ApproverIdentity{
					Subject: sub,
					Issuer:  testApproverIssuer,
					Auth:    zeroid.ApproverAuthSession,
					Email:   sub + "@approver.example.test",
					Name:    "Approver " + sub,
				}))
			}
			next.ServeHTTP(w, r)
		})
	})
	// The admin authentication layer, which is where a deployer marks a
	// request made by a registered identity acting as itself.
	srv.AdminAuth(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, uri := r.Header.Get(testCallerIdentityIDHeader), r.Header.Get(testCallerWIMSEHeader)
			if id != "" || uri != "" {
				r = r.WithContext(zeroid.WithCallerIdentity(r.Context(), zeroid.CallerIdentity{
					IdentityID: id,
					WIMSEURI:   uri,
					Scopes:     strings.Fields(r.Header.Get(testCallerScopesHeader)),
					APIKeyID:   r.Header.Get(testCallerAPIKeyIDHeader),
				}))
			}
			if r.Header.Get(testTrustedOwnerWriteHeader) != "" {
				r = r.WithContext(zeroid.WithTrustedOwnerWrite(r.Context()))
			}
			next.ServeHTTP(w, r)
		})
	})
	// Login surface for the interactive-authentication tests (#276). A real
	// deployer points this at their own consent page; the tests only need a
	// stable absolute URL to assert the redirect and its return_to against.
	srv.SetInteractiveLoginURL(func(*zeroid.AuthorizeRequest) string {
		return testInteractiveLoginURL
	})

	srv.SetTrustedServiceValidator(func(ctx context.Context) (string, error) {
		if name, ok := ctx.Value(trustedServiceCtxKey{}).(string); ok && name != "" {
			return name, nil
		}
		return "", fmt.Errorf("caller is not a trusted service")
	})

	// A deployer's session grant: a trusted service names the person and the
	// tenant and presents no subject_token, the way an embedder wires
	// Server.ExternalPrincipalExchange behind its own grant. Tests use it to
	// mint a person's token without a subject (personToken).
	srv.RegisterGrant(testUserSessionGrant, func(ctx context.Context, req zeroid.GrantRequest) (*domain.AccessToken, error) {
		return srv.ExternalPrincipalExchange(ctx, req)
	})
	// The same session grant, registered as accepting RFC 8707 resource.
	srv.RegisterGrantAcceptingResource(testUserSessionResourceGrant, func(ctx context.Context, req zeroid.GrantRequest) (*domain.AccessToken, error) {
		return srv.ExternalPrincipalExchange(ctx, req)
	})

	// Header-based stub for the GET leg. The form-field stub below cannot
	// serve GET at all: the handler binds AuthorizeRequest.Form to the POST
	// body only, so on a GET req.Form is empty by construction — that IS the
	// property keeping credentials out of URLs. A GET-capable resolver must
	// therefore read headers, which is exactly what deployers are told to do.
	//
	// Registered FIRST so it wins when both are present; it declines (returns
	// ErrPrincipalNotApplicable) whenever its header is absent, so the
	// form-field stub still serves every POST test unchanged.
	srv.RegisterPrincipalResolver("test-header-stub", func(_ context.Context, req *zeroid.AuthorizeRequest) (*zeroid.Principal, error) {
		// Interaction trigger for the #276 tests: stands in for a session-cookie
		// resolver that recognises the request but finds nobody signed in.
		// Checked before the credential header so a test can ask for the
		// interaction path without also supplying a principal.
		if req.Header("X-Test-Interaction-Required") != "" {
			return nil, zeroid.ErrPrincipalInteractionRequired
		}

		// Denial trigger: stands in for a consent front end reporting that the
		// authenticated user declined.
		// "with-interaction" joins it with ErrPrincipalInteractionRequired, to
		// pin that the denial wins: the handler must not restart a login the
		// user has just declined.
		switch req.Header("X-Test-Access-Denied") {
		case "":
		case "with-interaction":
			return nil, errors.Join(zeroid.ErrPrincipalInteractionRequired, zeroid.ErrPrincipalAccessDenied)
		default:
			return nil, zeroid.ErrPrincipalAccessDenied
		}

		acct := req.Header("X-Test-Principal-Account")
		if acct == "" {
			return nil, zeroid.ErrPrincipalNotApplicable
		}

		return &zeroid.Principal{
			AccountID: acct,
			ProjectID: req.Header("X-Test-Principal-Project"),
			UserID:    req.Header("X-Test-Principal-User"),
		}, nil
	})

	// Stub PrincipalResolver for /oauth2/authorize tests. Reads its
	// behaviour from magic form fields so a single resolver covers
	// every test shape (happy path, not-applicable, rejected). Tests
	// that don't hit /oauth2/authorize never trigger it.
	//
	// Form-field protocol:
	//   test_principal_account → AccountID (required to "apply")
	//   test_principal_project → ProjectID
	//   test_principal_user    → UserID
	//   test_principal_email   → UserEmail
	//   test_principal_name    → UserName
	//   test_principal_scopes  → Scopes (space-separated; empty means the
	//                            principal has no scope restriction of its
	//                            own — see Principal.Scopes)
	//   test_principal_reject  → "true" returns a non-sentinel error
	//   test_principal_deny    → "true" returns ErrPrincipalAccessDenied,
	//                            wrapped (resolvers may wrap it)
	//   (anything else)        → ErrPrincipalNotApplicable
	//
	// Registered second, after the header stub above; it reads req.Form, so
	// it is POST-only by construction and declines every GET.
	srv.RegisterPrincipalResolver("test-stub", func(_ context.Context, req *zeroid.AuthorizeRequest) (*zeroid.Principal, error) {
		if req.Form("test_principal_reject") == "true" {
			return nil, fmt.Errorf("stub resolver: deliberate rejection for test")
		}
		if req.Form("test_principal_deny") == "true" {
			return nil, fmt.Errorf("stub consent: user declined: %w", zeroid.ErrPrincipalAccessDenied)
		}
		acct := req.Form("test_principal_account")
		if acct == "" {
			return nil, zeroid.ErrPrincipalNotApplicable
		}
		return &zeroid.Principal{
			AccountID: acct,
			ProjectID: req.Form("test_principal_project"),
			UserID:    req.Form("test_principal_user"),
			UserEmail: req.Form("test_principal_email"),
			UserName:  req.Form("test_principal_name"),
			Scopes:    strings.Fields(req.Form("test_principal_scopes")),
		}, nil
	})

	testServer = httptest.NewServer(srv.Router())
	defer testServer.Close()

	// Open a separate bun.DB handle for tests that need direct repo access.
	// Uses the same connection string the server is wired to.
	sqldb := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbURL)))
	testDB = bun.NewDB(sqldb, pgdialect.New())
	defer testDB.Close() //nolint:errcheck

	// Register the CLI and MCP test clients in the oauth_clients table.
	// These are public PKCE clients — no client_secret, no linked identity.
	registerTestOAuthClient(testCLIClientID, []string{"authorization_code"})
	registerTestOAuthClient(testMCPClientID, []string{"authorization_code", "refresh_token"})

	return m.Run()
}

// writeKeyFiles serialises privKey to temp PEM files and returns their paths
// plus a cleanup function. Uses formats expected by JWKSService:
// "EC PRIVATE KEY" (SEC 1) and "PUBLIC KEY" (PKIX).
func writeKeyFiles(privKey *ecdsa.PrivateKey) (privPath, pubPath string, cleanup func(), err error) {
	privDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return "", "", nil, fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return "", "", nil, fmt.Errorf("marshal public key: %w", err)
	}

	privFile, err := os.CreateTemp("", "zeroid-test-priv-*.pem")
	if err != nil {
		return "", "", nil, err
	}
	if err := pem.Encode(privFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		_ = privFile.Close()
		_ = os.Remove(privFile.Name())
		return "", "", nil, err
	}
	_ = privFile.Close()

	pubFile, err := os.CreateTemp("", "zeroid-test-pub-*.pem")
	if err != nil {
		_ = os.Remove(privFile.Name())
		return "", "", nil, err
	}
	if err := pem.Encode(pubFile, &pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}); err != nil {
		_ = pubFile.Close()
		_ = os.Remove(privFile.Name())
		_ = os.Remove(pubFile.Name())
		return "", "", nil, err
	}
	_ = pubFile.Close()

	return privFile.Name(), pubFile.Name(), func() {
		_ = os.Remove(privFile.Name())
		_ = os.Remove(pubFile.Name())
	}, nil
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

// post sends a JSON POST to path and returns the response.
func post(t *testing.T, path string, body any, headers map[string]string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPost, path, body, headers)
}

// get sends a GET to path and returns the response.
func get(t *testing.T, path string, headers map[string]string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodGet, path, nil, headers)
}

func doRequest(t *testing.T, method, path string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, testServer.URL+path, bodyReader)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

// decode reads and JSON-decodes a response body, closing it after.
func decode(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&m))
	return m
}

// testUserSessionGrant is the custom grant registered in runTests that
// reaches the external-principal exchange with no subject_token.
const testUserSessionGrant = "test_user_session"

// Reserved client ids configured on the test server.
const (
	testReservedClientID     = "platform-gateway"
	testReservedClientPrefix = "reserved-svc-"
)

// personToken mints a person's token for userID in the tenant through the
// trusted session grant, which presents no subject_token. Use it wherever a
// test needs a real token naming a person, including as the subject_token of
// the external-principal exchange, which verifies the subject it is given.
func personToken(t *testing.T, accountID, projectID, userID string) string {
	t.Helper()
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": testUserSessionGrant,
		"account_id": accountID,
		"project_id": projectID,
		"user_id":    userID,
	}, map[string]string{testTrustedServiceHeader: "trusted-service"})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	tok, _ := decode(t, resp)["access_token"].(string)
	require.NotEmpty(t, tok)
	return tok
}

// adminHeaders returns headers required for admin /api/v1 endpoints.
// ZeroID admin routes have no built-in auth — only tenant context headers.
func adminHeaders() map[string]string {
	return map[string]string{
		"X-Account-ID": testAccountID,
		"X-Project-ID": testProjectID,
	}
}

// uid returns a unique agent ID for each test to avoid conflicts.
// uidSeq breaks ties: two uid calls inside one clock tick (two in the same
// struct literal, say) returned the same value and collided on unique keys.
var uidSeq atomic.Int64

func uid(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), uidSeq.Add(1))
}

// ── Platform setup helpers ────────────────────────────────────────────────────

type identityResp struct {
	ID            string   `json:"id"`
	ExternalID    string   `json:"external_id"`
	WIMSEURI      string   `json:"wimse_uri"`
	AllowedScopes []string `json:"allowed_scopes"`
}

type oauthClientResp struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// Key is a private_key_jwt client's signing key; nil for a secret client.
	Key *ecdsa.PrivateKey `json:"-"`
}

// registerIdentity calls POST /api/v1/identities and returns the created identity.
func registerIdentity(t *testing.T, externalID string, scopes []string, publicKeyPEM ...string) identityResp {
	t.Helper()
	body := map[string]any{
		"external_id":    externalID,
		"trust_level":    "unverified",
		"owner_user_id":  "user-test-owner",
		"allowed_scopes": scopes,
	}
	if len(publicKeyPEM) > 0 && publicKeyPEM[0] != "" {
		body["public_key_pem"] = publicKeyPEM[0]
	}
	resp := post(t, adminPath("/identities"), body, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode, "registerIdentity: expected 201")
	raw := decode(t, resp)
	return identityResp{
		ID:         raw["id"].(string),
		ExternalID: raw["external_id"].(string),
		WIMSEURI:   raw["wimse_uri"].(string),
	}
}

// registerOAuthClient creates a confidential M2M OAuth client via POST /api/v1/oauth/clients.
// Returns client_id + client_secret. Identity link happens at token issuance, not registration.
func registerOAuthClient(t *testing.T, clientID string, scopes []string) oauthClientResp {
	t.Helper()
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":    clientID,
		"name":         clientID + "-client",
		"confidential": true,
		"grant_types":  []string{"client_credentials"},
		"scopes":       scopes,
	}, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "registerOAuthClient: expected 201")
	raw := decode(t, resp)
	client := raw["client"].(map[string]any)
	return oauthClientResp{
		ClientID:     client["client_id"].(string),
		ClientSecret: raw["client_secret"].(string),
	}
}

// ecPublicKeyPEM encodes an ECDSA public key to PKIX PEM string.
func ecPublicKeyPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, pem.Encode(&buf, &pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return buf.String()
}

// buildAssertion creates a self-signed ES256 JWT assertion for jwt_bearer and token_exchange flows.
// issuerWIMSE is the agent's WIMSE URI used as both the iss and sub claims —
// for self-asserting agents, RFC 7523 §3 (2) requires sub to identify the
// principal, which is the same agent the assertion is for.
func buildAssertion(t *testing.T, privKey *ecdsa.PrivateKey, issuerWIMSE string) string {
	t.Helper()
	now := time.Now()
	tok, err := jwt.NewBuilder().
		Issuer(issuerWIMSE).
		Subject(issuerWIMSE).
		Audience([]string{testIssuer}).
		IssuedAt(now).
		Expiration(now.Add(5 * time.Minute)).
		Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), privKey))
	require.NoError(t, err)
	return string(signed)
}

// newRequest builds an *http.Request for use with doRaw.
func newRequest(t *testing.T, method, path string, body any, headers map[string]string) *http.Request {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, testServer.URL+path, bodyReader)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

// introspect calls POST /oauth2/token/introspect and returns the decoded response.
func introspect(t *testing.T, tokenStr string) map[string]any {
	t.Helper()
	resp := post(t, "/oauth2/token/introspect", map[string]string{"token": tokenStr}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)
}

// writeRSAKeyFiles serialises an RSA private key to temp PEM files (PKCS1 private, PKIX public)
// and returns their paths plus a cleanup function.
func writeRSAKeyFiles(privKey *rsa.PrivateKey) (privPath, pubPath string, cleanup func(), err error) {
	privDER := x509.MarshalPKCS1PrivateKey(privKey)
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return "", "", nil, fmt.Errorf("marshal RSA public key: %w", err)
	}

	privFile, err := os.CreateTemp("", "zeroid-test-rsa-priv-*.pem")
	if err != nil {
		return "", "", nil, err
	}
	if err := pem.Encode(privFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER}); err != nil {
		_ = privFile.Close()
		_ = os.Remove(privFile.Name())
		return "", "", nil, err
	}
	_ = privFile.Close()

	pubFile, err := os.CreateTemp("", "zeroid-test-rsa-pub-*.pem")
	if err != nil {
		_ = os.Remove(privFile.Name())
		return "", "", nil, err
	}
	if err := pem.Encode(pubFile, &pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}); err != nil {
		_ = pubFile.Close()
		_ = os.Remove(privFile.Name())
		_ = os.Remove(pubFile.Name())
		return "", "", nil, err
	}
	_ = pubFile.Close()

	return privFile.Name(), pubFile.Name(), func() {
		_ = os.Remove(privFile.Name())
		_ = os.Remove(pubFile.Name())
	}, nil
}

// registerTestOAuthClient registers a global public PKCE client via Server.EnsureClient.
// Called once in TestMain before any tests run.
// grantTypes controls token behaviour: include "refresh_token" for MCP-style
// short-lived tokens with refresh rotation.
func registerTestOAuthClient(clientID string, grantTypes []string) {
	err := testZeroIDServer.EnsureClient(context.Background(), zeroid.OAuthClientConfig{
		ClientID:     clientID,
		Name:         clientID + "-test-client",
		GrantTypes:   grantTypes,
		RedirectURIs: []string{testRedirectURI},
	})
	if err != nil {
		panic(fmt.Sprintf("registerTestOAuthClient(%s): %v", clientID, err))
	}
}

// registerCIBATestClient registers a public client whose registered scopes
// bound the CIBA requests made through it.
func registerCIBATestClient(clientID string, scopes ...string) {
	err := testZeroIDServer.EnsureClient(context.Background(), zeroid.OAuthClientConfig{
		ClientID:     clientID,
		Name:         clientID + "-test-client",
		GrantTypes:   []string{"client_credentials"},
		RedirectURIs: []string{testRedirectURI},
		Scopes:       scopes,
	})
	if err != nil {
		panic(fmt.Sprintf("registerCIBATestClient(%s): %v", clientID, err))
	}
}

// agentRegistration holds the response from POST /api/v1/agents/register.
type agentRegistration struct {
	AgentID string // identity UUID
	APIKey  string // plaintext zid_sk_* key
}

// buildPKCEPair generates a random PKCE code verifier and its S256 challenge.
func buildPKCEPair(t *testing.T) (verifier, challenge string) {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	return
}

// buildAuthCode mints an HS256 auth code JWT that the server accepts for the
// authorization_code grant. The JWT mirrors what a real authorization endpoint
// would issue after user authentication.
func buildAuthCode(t *testing.T, clientID, userID, redirectURI, codeChallenge string, scopes []string) string {
	t.Helper()
	now := time.Now()
	tok, err := jwt.NewBuilder().
		Issuer(testIssuer).
		Subject("auth-code").
		IssuedAt(now).
		Expiration(now.Add(5*time.Minute)).
		Claim("cid", clientID).
		Claim("uid", userID).
		Claim("aid", testAccountID).
		Claim("pid", testProjectID).
		Claim("cc", codeChallenge).
		Claim("ruri", redirectURI).
		Claim("scp", scopes).
		Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), []byte(testHMACSecret)))
	require.NoError(t, err)
	return string(signed)
}

// generateKey generates a fresh ECDSA P-256 key pair for use in token_exchange tests.
func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// identityIDFromToken introspects a token and returns the identity_id claim.
func identityIDFromToken(t *testing.T, token string) string {
	t.Helper()
	result := introspect(t, token)

	if id, ok := result["identity_id"].(string); ok && id != "" {
		return id
	}

	// Fall back: look up by external_id parsed from the sub claim.
	sub, ok := result["sub"].(string)
	require.True(t, ok, "introspect response must have sub claim")

	externalID, err := extractExternalIDFromWIMSE(sub)
	require.NoError(t, err)

	listResp := get(t, adminPath("/identities"), adminHeaders())
	require.Equal(t, http.StatusOK, listResp.StatusCode)
	body := decode(t, listResp)
	items, ok := body["identities"].([]any)
	require.True(t, ok)
	for _, item := range items {
		identity := item.(map[string]any)
		if identity["external_id"].(string) == externalID {
			return identity["id"].(string)
		}
	}
	t.Fatalf("could not find identity for external_id=%s", externalID)
	return ""
}

// extractExternalIDFromWIMSE parses spiffe://{domain}/{acct}/{proj}/{identity_type}/{external_id}.
func extractExternalIDFromWIMSE(wimseURI string) (string, error) {
	const prefix = "spiffe://" + testWIMSE + "/"
	if len(wimseURI) <= len(prefix) {
		return "", fmt.Errorf("invalid WIMSE URI: %s", wimseURI)
	}
	parts := strings.Split(wimseURI[len(prefix):], "/")
	if len(parts) != 4 {
		return "", fmt.Errorf("unexpected WIMSE URI format: %s (got %d parts)", wimseURI, len(parts))
	}
	return parts[3], nil
}

// registerAgent calls POST /api/v1/agents/register and returns the identity ID and API key.
func registerAgent(t *testing.T, externalID string) agentRegistration {
	t.Helper()
	resp := post(t, adminPath("/agents/register"), map[string]any{
		"name":        externalID,
		"external_id": externalID,
		"sub_type":    "orchestrator",
		"trust_level": "first_party",
		"created_by":  "test-user",
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode, "registerAgent: expected 201")
	raw := decode(t, resp)
	agent := raw["identity"].(map[string]any)
	return agentRegistration{
		AgentID: agent["id"].(string),
		APIKey:  raw["api_key"].(string),
	}
}
