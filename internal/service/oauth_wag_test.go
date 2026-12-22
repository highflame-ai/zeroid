package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// signedTypedAssertion is an ES256 token from iss with the given JWS typ,
// signed by a key no issuer trusts: these tests stop before the signature is
// checked, or check that it fails.
func signedTypedAssertion(t *testing.T, iss, typ string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	tok, err := jwt.NewBuilder().Issuer(iss).Subject("agent-7f3a").
		Audience([]string{"https://zeroid.example"}).IssuedAt(now).Expiration(now.Add(time.Minute)).
		JwtID("jti-1").Build()
	require.NoError(t, err)
	hdr := jws.NewHeaders()
	require.NoError(t, hdr.Set(jws.TypeKey, typ))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(hdr)))
	require.NoError(t, err)
	return string(signed)
}

func requireWAGError(t *testing.T, err error, code string, status int) *OAuthError {
	t.Helper()
	var oe *OAuthError
	require.ErrorAs(t, err, &oe)
	require.Equal(t, code, oe.Code, "description: %s", oe.Description)
	require.Equal(t, status, oe.HTTPStatus)
	return oe
}

func TestIsWAGAssertion(t *testing.T) {
	require.True(t, isWAGAssertion(signedTypedAssertion(t, "https://wip.example", WAGTyp)))
	for _, typ := range []string{"JWT", "oauth-id-jag+jwt", "at+jwt", "application/oauth-wag+jwt"} {
		require.False(t, isWAGAssertion(signedTypedAssertion(t, "https://wip.example", typ)), typ)
	}
	require.False(t, isWAGAssertion("not-a-jwt"))
	require.False(t, isWAGAssertion(""))
}

func TestWAGRequestedScope(t *testing.T) {
	cases := []struct {
		name    string
		claims  map[string]any
		request string
		want    string
		code    string
	}{
		{"the claim, when the request names none", map[string]any{"scope": "tools:read tools:write"}, "", "tools:read tools:write", ""},
		{"no claim and no request asks for nothing", map[string]any{}, "", "", ""},
		{"no claim: the request is asked for", map[string]any{}, "tools:read", "tools:read", ""},
		{"an empty claim restricts nothing", map[string]any{"scope": ""}, "tools:read", "tools:read", ""},
		{"the request narrows the claim", map[string]any{"scope": "tools:read tools:write"}, "tools:read", "tools:read", ""},
		{"the request cannot widen the claim", map[string]any{"scope": "tools:read"}, "tools:read admin", "", oautherror.InvalidScope},
		{"a non-string claim is refused", map[string]any{"scope": []any{"tools:read"}}, "", "", oautherror.InvalidGrant},
		{"extra whitespace is not a scope", map[string]any{"scope": "  tools:read   tools:write "}, "", "tools:read tools:write", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := wagRequestedScope(tc.claims, tc.request)
			if tc.code != "" {
				require.Equal(t, tc.code, oauthCode(err))
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// The access token outlives the assertion by at most wagAccessTokenGrace
// (§5.2), and an assertion with no time left is refused rather than minting a
// token of the policy's default lifetime (a TTL of 0 means "default" to
// IssueCredential).
func TestWAGAccessTokenTTL(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	cases := []struct {
		name string
		ttl  int
		exp  time.Time
		want int
		code string
	}{
		{"the policy's lifetime when the assertion outlasts it", 900, now.Add(time.Hour), 900, ""},
		{"the policy's lifetime when the grace covers it", 300, now.Add(45 * time.Second), 300, ""},
		{"the assertion's remaining time plus grace when shorter", 900, now.Add(45 * time.Second), 345, ""},
		{"no policy lifetime takes the assertion's limit", 0, now.Add(45 * time.Second), 345, ""},
		{"an expired assertion is refused", 900, now.Add(-time.Second), 0, oautherror.InvalidGrant},
		{"less than a second left is refused", 900, now.Add(500 * time.Millisecond), 0, oautherror.InvalidGrant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := wagAccessTokenTTL(tc.ttl, tc.exp, now)
			if tc.code != "" {
				require.Equal(t, tc.code, oauthCode(err))
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestWAGNickname(t *testing.T) {
	require.Equal(t, "Billing reconciler", wagNickname(map[string]any{"nickname": " Billing reconciler "}))
	require.Empty(t, wagNickname(map[string]any{}))
	require.Empty(t, wagNickname(map[string]any{"nickname": 42}))
	require.Empty(t, wagNickname(map[string]any{"nickname": "   "}))
	require.Empty(t, wagNickname(map[string]any{"nickname": strings.Repeat("a", maxWAGNicknameLength+1)}))
	require.Equal(t, strings.Repeat("é", maxWAGNicknameLength),
		wagNickname(map[string]any{"nickname": strings.Repeat("é", maxWAGNicknameLength)}), "characters, not bytes")
	require.Empty(t, wagNickname(map[string]any{"nickname": "line\nbreak"}))
}

// First contact names an agent by its WAG nickname, on this grant only.
func TestFirstContactArrivalName(t *testing.T) {
	claims := map[string]any{"nickname": "Billing reconciler"}
	require.Equal(t, "Billing reconciler",
		firstContactArrivalName(firstContactArrival{subjectKey: "agent-7f3a", grant: federatedGrantWAG, claims: claims}))
	require.Equal(t, "agent-7f3a",
		firstContactArrivalName(firstContactArrival{subjectKey: "agent-7f3a", grant: federatedGrantClientCredentials, claims: claims}))
	require.Equal(t, "agent-7f3a",
		firstContactArrivalName(firstContactArrival{subjectKey: "agent-7f3a", grant: federatedGrantWAG}))
}

// Without workload issuer rows nothing can name a Workload Identity
// Provider, and the grant is refused outright.
func TestWAGBearer_NeedsWorkloadIssuerRows(t *testing.T) {
	_, err := (&OAuthService{}).wagBearer(context.Background(), TokenRequest{
		Assertion: signedTypedAssertion(t, "https://wip.example", WAGTyp),
	})
	requireWAGError(t, err, oautherror.InvalidGrant, http.StatusBadRequest)
	require.False(t, (&OAuthService{}).AcceptsWorkloadAuthorizationGrants())
}

func TestWAGBearer_RefusesClientAuthentication(t *testing.T) {
	reg := NewDBExternalIssuerRegistry(&fakeIssuerRows{}, true, nil)
	defer reg.Close()
	s := &OAuthService{externalIssuerRegistry: reg}
	require.True(t, s.AcceptsWorkloadAuthorizationGrants())
	assertion := signedTypedAssertion(t, "https://wip.example", WAGTyp)
	for name, req := range map[string]TokenRequest{
		"a client secret":    {Assertion: assertion, ClientID: "c", ClientSecret: "s"},
		"a client assertion": {Assertion: assertion, ClientAssertion: "x.y.z", ClientAssertionType: clientAssertionTypeJWTBearer},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := s.wagBearer(context.Background(), req)
			requireWAGError(t, err, oautherror.InvalidRequest, http.StatusBadRequest)
		})
	}
}

// Before the assertion verifies, every refusal is one generic invalid_grant
// (RFC 7523 §3.1), never client_credentials' invalid_client, and names
// nothing an unsigned probe could learn from.
func TestWAGBearer_UnverifiedRefusalsAreGenericInvalidGrant(t *testing.T) {
	const iss = "https://wip.example"
	constrained := issuerRow("w1", "acct", iss, domain.IssuerKindWorkload, refusedURL)
	constrained.ClaimConstraints = map[string][]string{"team": {"payments"}}
	cases := map[string][]*domain.ExternalIssuer{
		"no row for the issuer": nil,
		"a person row only":     {issuerRow("p1", "acct", iss, domain.IssuerKindPerson, refusedURL)},
		"constraints unmet":     {constrained},
		"ambiguous": {
			issuerRow("w1", "acct", iss, domain.IssuerKindWorkload, refusedURL),
			issuerRow("w2", "acct", iss, domain.IssuerKindWorkload, refusedURL),
		},
	}
	for name, rows := range cases {
		t.Run(name, func(t *testing.T) {
			reg := NewDBExternalIssuerRegistry(&fakeIssuerRows{rows: rows}, true, nil)
			defer reg.Close()
			s := &OAuthService{externalIssuerRegistry: reg}
			_, err := s.wagBearer(context.Background(), TokenRequest{Assertion: signedTypedAssertion(t, iss, WAGTyp)})
			oe := requireWAGError(t, err, oautherror.InvalidGrant, http.StatusBadRequest)
			require.Equal(t, wagNotAccepted, oe.Description)
			require.False(t, strings.Contains(oe.Description, "ambiguous") || strings.Contains(oe.Description, "constraint"))
		})
	}
}

// A server-side failure to verify keeps its 5xx status, so the workload
// retries, but not its description, which names the issuer.
func TestWAGBearer_ServerFailureNamesNoIssuer(t *testing.T) {
	const iss = "https://wip.internal.example"
	reg := NewDBExternalIssuerRegistry(&fakeIssuerRows{rows: []*domain.ExternalIssuer{
		issuerRow("w1", "acct", iss, domain.IssuerKindWorkload, refusedURL),
	}}, true, nil)
	defer reg.Close()
	s := &OAuthService{externalIssuerRegistry: reg}
	_, err := s.wagBearer(context.Background(), TokenRequest{Assertion: signedTypedAssertion(t, iss, WAGTyp)})
	var oe *OAuthError
	require.ErrorAs(t, err, &oe)
	require.GreaterOrEqual(t, oe.HTTPStatus, http.StatusInternalServerError)
	require.Equal(t, wagUnavailable, oe.Description)
	require.NotContains(t, oe.Error(), "wip.internal.example")
}

func TestWAGRefusal(t *testing.T) {
	t.Run("the generic pre-verification refusal becomes this grant's", func(t *testing.T) {
		oe := requireWAGError(t, wagRefusal(unverifiedWorkload(nil)),
			oautherror.InvalidGrant, http.StatusBadRequest)
		require.Equal(t, wagNotAccepted, oe.Description)
		oe = requireWAGError(t, wagRefusal(unverifiedWorkload(errors.New("constraint unmet"))),
			oautherror.InvalidGrant, http.StatusBadRequest)
		require.Equal(t, wagNotAccepted, oe.Description, "the reason stays in the cause, never the answer")
	})
	t.Run("a refusal after verification keeps its reason", func(t *testing.T) {
		oe := requireWAGError(t, wagRefusal(oauthUnauthorized("assertion aud must name exactly one audience", nil)),
			oautherror.InvalidGrant, http.StatusBadRequest)
		require.Equal(t, "assertion aud must name exactly one audience", oe.Description)
	})
	t.Run("a server failure keeps its status and names nothing", func(t *testing.T) {
		in := oauthServerError("failed to load JWKS for issuer https://wip.example", errors.New("boom"))
		oe := requireWAGError(t, wagRefusal(in), in.Code, in.HTTPStatus)
		require.Equal(t, wagUnavailable, oe.Description)
	})
	t.Run("anything else passes through", func(t *testing.T) {
		plain := errors.New("plain")
		require.Same(t, plain, wagRefusal(plain))
	})
}

// A WAG is an authorization grant: presented as a client assertion it is
// refused, generically and before its keys are fetched (RFC 8725 §3.11).
func TestFederatedClientCredentials_RefusesAWorkloadAuthorizationGrant(t *testing.T) {
	const iss = "https://wip.example"
	reg := NewDBExternalIssuerRegistry(&fakeIssuerRows{}, true, nil)
	defer reg.Close()
	entry, err := reg.EntryForRow(issuerRow("w1", "acct", iss, domain.IssuerKindWorkload, refusedURL))
	require.NoError(t, err)

	_, err = (&OAuthService{}).federatedClientCredentials(context.Background(), TokenRequest{
		ClientAssertion:     signedTypedAssertion(t, iss, WAGTyp),
		ClientAssertionType: clientAssertionTypeJWTBearer,
	}, entry)
	oe := requireWAGError(t, err, oautherror.InvalidClient, http.StatusUnauthorized)
	require.Equal(t, "invalid client credentials", oe.Description)
}

// A WAG is not an ID token either.
func TestRequireIDToken_RefusesAWorkloadAuthorizationGrant(t *testing.T) {
	raw := signedTypedAssertion(t, "https://wip.example", WAGTyp)
	parsed, err := jwt.ParseInsecure([]byte(raw))
	require.NoError(t, err)
	err = requireIDToken(raw, parsed)
	require.Equal(t, oautherror.InvalidGrant, oauthCode(err))
	require.Contains(t, err.Error(), "workload authorization grant")
}

func TestOAuthServerMetadataURL(t *testing.T) {
	cases := map[string]string{
		"https://wip.example":              "https://wip.example/.well-known/oauth-authorization-server",
		"https://wip.example/":             "https://wip.example/.well-known/oauth-authorization-server",
		"https://platform.example/tenant1": "https://platform.example/.well-known/oauth-authorization-server/tenant1",
		"http://127.0.0.1:8080/wip":        "http://127.0.0.1:8080/.well-known/oauth-authorization-server/wip",
	}
	for iss, want := range cases {
		got, err := oauthServerMetadataURL(iss)
		require.NoError(t, err, iss)
		require.Equal(t, want, got, iss)
	}
	_, err := oauthServerMetadataURL("not a url")
	require.Error(t, err)
}

// A Workload Identity Provider that is an OAuth server but not an OpenID
// Provider publishes RFC 8414 metadata only. Discovery reads it when there is
// no OpenID document, and holds it to the same rules.
func TestExternalIssuerDiscovery_RFC8414Fallback(t *testing.T) {
	svc := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{
		Store: IssuerStoreDB, AllowPrivateEndpoints: true, HTTPClient: http.DefaultClient,
	})
	ctx := context.Background()
	server := func(t *testing.T, docIssuer func(base string) string) *httptest.Server {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/oauth-authorization-server/wip":
				_ = json.NewEncoder(w).Encode(map[string]string{"issuer": docIssuer(srv.URL), "jwks_uri": srv.URL + "/wip/keys"})
			case "/wip/keys":
				_, _ = w.Write([]byte(testJWKS(t, "k1")))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("metadata at the RFC 8414 location is used", func(t *testing.T) {
		srv := server(t, func(base string) string { return base + "/wip" })
		got, err := svc.Check(ctx, srv.URL+"/wip", "")
		require.NoError(t, err)
		require.True(t, got.Reachable, "check = %+v", got)
		require.Equal(t, srv.URL+"/wip/keys", got.JWKSURI)
	})
	t.Run("its issuer must still be the issuer", func(t *testing.T) {
		srv := server(t, func(string) string { return "https://victim.example" })
		got, _ := svc.Check(ctx, srv.URL+"/wip", "")
		require.Equal(t, "discovery_issuer_mismatch", got.Error)
	})
}
