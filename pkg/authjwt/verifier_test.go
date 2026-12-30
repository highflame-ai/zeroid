package authjwt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/highflame-ai/zeroid/pkg/authjwt"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// testKeySet holds both key pairs and serves a JWKS endpoint for tests.
type testKeySet struct {
	ecPriv  *ecdsa.PrivateKey
	rsaPriv *rsa.PrivateKey
	set     jwk.Set
	server  *httptest.Server
}

func newTestKeySet(t *testing.T) *testKeySet {
	t.Helper()

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	set := jwk.NewSet()

	ecPub, err := jwk.Import[jwk.Key](ecPriv.Public())
	if err != nil {
		t.Fatalf("create EC JWK: %v", err)
	}
	_ = ecPub.Set(jwk.KeyIDKey, "ec-key-1")
	_ = ecPub.Set(jwk.AlgorithmKey, jwa.ES256())
	_ = ecPub.Set(jwk.KeyUsageKey, "sig")
	_ = set.AddKey(ecPub)

	rsaPub, err := jwk.Import[jwk.Key](rsaPriv.Public())
	if err != nil {
		t.Fatalf("create RSA JWK: %v", err)
	}
	_ = rsaPub.Set(jwk.KeyIDKey, "rsa-key-1")
	_ = rsaPub.Set(jwk.AlgorithmKey, jwa.RS256())
	_ = rsaPub.Set(jwk.KeyUsageKey, "sig")
	_ = set.AddKey(rsaPub)

	ts := &testKeySet{ecPriv: ecPriv, rsaPriv: rsaPriv, set: set}
	ts.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ts.set)
	}))
	t.Cleanup(ts.server.Close)

	return ts
}

func makeHeaders(kid string) jws.Headers {
	h := jws.NewHeaders()
	_ = h.Set(jws.KeyIDKey, kid)
	return h
}

func (ks *testKeySet) signES256(t *testing.T, claims map[string]any) string {
	t.Helper()
	token := jwt.New()
	for k, v := range claims {
		_ = token.Set(k, v)
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), ks.ecPriv, jws.WithProtectedHeaders(makeHeaders("ec-key-1"))))
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	return string(signed)
}

func (ks *testKeySet) signRS256(t *testing.T, claims map[string]any) string {
	t.Helper()
	token := jwt.New()
	for k, v := range claims {
		_ = token.Set(k, v)
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), ks.rsaPriv, jws.WithProtectedHeaders(makeHeaders("rsa-key-1"))))
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return string(signed)
}

func baseClaims(issuer string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":        issuer,
		"sub":        "user-123",
		"aud":        []string{"https://shield.example.com"},
		"iat":        now.Unix(),
		"exp":        now.Add(1 * time.Hour).Unix(),
		"jti":        "jti-abc",
		"account_id": "acc-001",
		"project_id": "proj-001",
		"grant_type": "api_key",
	}
}

func agentClaims(issuer string) map[string]any {
	c := baseClaims(issuer)
	c["external_id"] = "agent-smith"
	c["identity_type"] = "agent"
	c["sub_type"] = "orchestrator"
	c["trust_level"] = "verified_third_party"
	c["grant_type"] = "client_credentials"
	c["framework"] = "langchain"
	c["publisher"] = "acme-corp"
	c["capabilities"] = []string{"read_file", "call_tool"}
	c["delegation_depth"] = 1
	c["act"] = map[string]any{
		"sub": "orchestrator-1",
		"iss": issuer,
	}
	return c
}

func newVerifier(t *testing.T, ks *testKeySet, issuer string) *authjwt.Verifier {
	t.Helper()
	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
		JWKSURL: ks.server.URL,
		Issuer:  issuer,
	})
	if err != nil {
		t.Fatalf("create verifier: %v", err)
	}
	t.Cleanup(v.Close)
	return v
}

func TestVerifyRS256Token(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	token := ks.signRS256(t, baseClaims(issuer))
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify RS256: %v", err)
	}

	assertEqual(t, "AccountID", claims.AccountID, "acc-001")
	assertEqual(t, "ProjectID", claims.ProjectID, "proj-001")
	assertEqual(t, "Subject", claims.Subject, "user-123")
	assertEqual(t, "GrantType", claims.GrantType, "api_key")
	assertEqual(t, "Issuer", claims.Issuer, issuer)
	assertEqual(t, "JWTID", claims.JWTID, "jti-abc")
}

func TestVerifyES256Token(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	token := ks.signES256(t, agentClaims(issuer))
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify ES256: %v", err)
	}

	assertEqual(t, "ExternalID", claims.ExternalID, "agent-smith")
	assertEqual(t, "IdentityType", claims.IdentityType, "agent")
	assertEqual(t, "SubType", claims.SubType, "orchestrator")
	assertEqual(t, "TrustLevel", claims.TrustLevel, "verified_third_party")
	assertEqual(t, "Framework", claims.Framework, "langchain")
	assertEqual(t, "Publisher", claims.Publisher, "acme-corp")

	if claims.DelegationDepth != 1 {
		t.Errorf("DelegationDepth = %d, want %d", claims.DelegationDepth, 1)
	}
	if claims.ActorClaims == nil {
		t.Fatal("ActorClaims is nil")
	}
	assertEqual(t, "ActorClaims.Subject", claims.ActorClaims.Subject, "orchestrator-1")

	if len(claims.Capabilities) != 2 {
		t.Fatalf("Capabilities = %v, want 2 items", claims.Capabilities)
	}
	assertEqual(t, "Capabilities[0]", claims.Capabilities[0], "read_file")
	assertEqual(t, "Capabilities[1]", claims.Capabilities[1], "call_tool")
}

func TestCustomClaims(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	c := baseClaims(issuer)
	c["application_id"] = "app-xyz"
	c["gateway_id"] = "gw-123"
	c["product"] = "guardrails"
	c["user_email"] = "test@example.com"

	token := ks.signRS256(t, c)
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	// These should be in Custom, not typed fields.
	assertEqual(t, "Custom application_id", claims.GetCustomString("application_id"), "app-xyz")
	assertEqual(t, "Custom gateway_id", claims.GetCustomString("gateway_id"), "gw-123")
	assertEqual(t, "Custom product", claims.GetCustomString("product"), "guardrails")
	assertEqual(t, "Custom user_email", claims.GetCustomString("user_email"), "test@example.com")

	// Typed fields should still work.
	assertEqual(t, "AccountID", claims.AccountID, "acc-001")
}

// TestMissionIDClaim pins the mission_id (issue #81) extraction. The
// claim must populate Claims.MissionID directly rather than landing in
// Custom — downstream services log/filter via the typed accessor and
// MUST NOT have to fish through Custom for it.
func TestMissionIDClaim(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	const mid = "11111111-2222-3333-4444-555555555555"

	c := baseClaims(issuer)
	c["mission_id"] = mid

	token := ks.signRS256(t, c)
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	assertEqual(t, "MissionID typed field", claims.MissionID, mid)
	// Must NOT also leak into Custom — known claim, typed home.
	if got := claims.GetCustomString("mission_id"); got != "" {
		t.Errorf("mission_id leaked into Custom: %q (should be empty — claim is typed)", got)
	}
}

// TestMissionIDClaimAbsent verifies that a token with no mission_id
// claim leaves MissionID as the zero value and does not error out.
func TestMissionIDClaimAbsent(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	c := baseClaims(issuer) // no mission_id
	token := ks.signRS256(t, c)
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	assertEqual(t, "MissionID empty when absent", claims.MissionID, "")
}

func TestVerifyExpiredToken(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	c := baseClaims(issuer)
	c["exp"] = time.Now().Add(-1 * time.Hour).Unix()

	token := ks.signRS256(t, c)
	_, err := v.Verify(context.Background(), token)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestVerifyWrongIssuer(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "https://auth.legit.com")

	token := ks.signRS256(t, baseClaims("https://auth.evil.com"))
	_, err := v.Verify(context.Background(), token)
	if err == nil {
		t.Fatal("expected error for wrong issuer")
	}
}

func TestVerifyEmptyToken(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	_, err := v.Verify(context.Background(), "")
	if err != authjwt.ErrNoToken {
		t.Errorf("expected ErrNoToken, got: %v", err)
	}
}

func TestVerifyGarbageToken(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	_, err := v.Verify(context.Background(), "not.a.jwt")
	if err == nil {
		t.Fatal("expected error for garbage token")
	}
}

// TestVerifyRejectsAlgNone covers the JWT-SVID §3 / RFC 7519 §6 requirement
// that `alg: none` MUST be rejected by any compliant verifier. The token is
// hand-crafted (no library will sign one for you) to guarantee the JOSE
// header carries alg=none. The pre-parse alg peek (validateAlg in alg.go,
// from #103) rejects this at the JWS layer before any parse logic runs.
func TestVerifyRejectsAlgNone(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	// Build  base64url(header).base64url(payload).  with empty signature.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"attacker","iss":"https://auth.test.com"}`))
	token := header + "." + payload + "."

	_, err := v.Verify(context.Background(), token)
	if err == nil {
		t.Fatal("alg=none token MUST be rejected (JWT-SVID §3)")
	}
	// validateAlg (alg.go) wraps with ErrInvalidToken when alg is outside
	// the JWT-SVID allow-list. The error message also contains the offending
	// alg value so a future maintainer can grep for it in a regression.
	if !errors.Is(err, authjwt.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidToken, got: %v", err)
	}
}

// TestVerifyRejectsHS256 covers the HS256-confusion attack class: an
// attacker signs with HS256 using the RSA public key as the HMAC secret,
// hoping a verifier that doesn't pin the algorithm will accept it.
// validateAlg's allow-list rejects HS256 outright before any signature
// verification runs.
func TestVerifyRejectsHS256(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	// Sign with HS256 using an arbitrary symmetric secret. The actual key
	// material doesn't matter — verifier.Verify must reject before checking
	// the signature.
	tok := jwt.New()
	_ = tok.Set(jwt.IssuerKey, "https://auth.test.com")
	_ = tok.Set(jwt.SubjectKey, "attacker")
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), []byte("any-symmetric-key-will-do")))
	if err != nil {
		t.Fatalf("sign HS256: %v", err)
	}

	_, err = v.Verify(context.Background(), string(signed))
	if err == nil {
		t.Fatal("HS256 token MUST be rejected to prevent algorithm-confusion attacks")
	}
	if !errors.Is(err, authjwt.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidToken, got: %v", err)
	}
}

// TestVerifyRejectsNonAccessTokenType covers token-kind confusion. A WIMSE
// proof token is signed with the same key, issuer and claims shape as an
// access token, so the header typ is the only thing that distinguishes them.
// A proof token typed wpt+jwt must not verify as a bearer token.
func TestVerifyRejectsNonAccessTokenType(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	sign := func(typ string) string {
		t.Helper()
		token := jwt.New()
		for k, val := range baseClaims("") {
			_ = token.Set(k, val)
		}
		h := makeHeaders("ec-key-1")
		if typ != "" {
			_ = h.Set(jws.TypeKey, typ)
		}
		signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), ks.ecPriv, jws.WithProtectedHeaders(h)))
		if err != nil {
			t.Fatalf("sign with typ %q: %v", typ, err)
		}
		return string(signed)
	}

	if _, err := v.Verify(context.Background(), sign("wpt+jwt")); !errors.Is(err, authjwt.ErrUnsupportedType) {
		t.Fatalf("a proof token presented as a bearer token must be refused, got: %v", err)
	}

	for _, typ := range []string{"JWT", "at+jwt", ""} {
		if _, err := v.Verify(context.Background(), sign(typ)); err != nil {
			t.Errorf("typ %q must be accepted as an access token, got: %v", typ, err)
		}
	}
}

func TestMiddleware(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	mw := authjwt.Middleware(authjwt.MiddlewareConfig{
		Verifier:    v,
		ExemptPaths: []string{"/health", "/.well-known/"},
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := authjwt.ClaimsFromContext(r.Context())
		if claims != nil {
			w.Write([]byte(claims.AccountID))
		} else {
			w.Write([]byte("no-claims"))
		}
	}))

	t.Run("valid token", func(t *testing.T) {
		token := ks.signRS256(t, baseClaims(issuer))
		req := httptest.NewRequest("GET", "/v1/guard", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assertStatus(t, rec, 200)
		assertEqual(t, "body", rec.Body.String(), "acc-001")
	})

	t.Run("missing token returns 401", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/v1/guard", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertStatus(t, rec, 401)
	})

	t.Run("exempt path /health bypasses auth", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/health", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assertStatus(t, rec, 200)
		assertEqual(t, "body", rec.Body.String(), "no-claims")
	})

	t.Run("exempt path /.well-known/ bypasses auth", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/.well-known/jwks.json", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertStatus(t, rec, 200)
	})

	t.Run("invalid token returns 401", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/v1/guard", nil)
		req.Header.Set("Authorization", "Bearer garbage.token.here")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertStatus(t, rec, 401)
	})

	t.Run("expired token returns 401", func(t *testing.T) {
		c := baseClaims(issuer)
		c["exp"] = time.Now().Add(-1 * time.Hour).Unix()
		token := ks.signRS256(t, c)
		req := httptest.NewRequest("GET", "/v1/guard", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertStatus(t, rec, 401)
	})
}

func TestMiddlewareAllowUnauthenticated(t *testing.T) {
	ks := newTestKeySet(t)
	v := newVerifier(t, ks, "")

	mw := authjwt.Middleware(authjwt.MiddlewareConfig{
		Verifier:             v,
		AllowUnauthenticated: true,
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := authjwt.ClaimsFromContext(r.Context())
		if claims != nil {
			w.Write([]byte("authenticated"))
		} else {
			w.Write([]byte("anonymous"))
		}
	}))

	t.Run("no token passes through", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/v1/detect", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assertStatus(t, rec, 200)
		assertEqual(t, "body", rec.Body.String(), "anonymous")
	})

	t.Run("invalid token still rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/v1/detect", nil)
		req.Header.Set("Authorization", "Bearer bad-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertStatus(t, rec, 401)
	})
}

func TestJWKSClientRefreshOnUnknownKID(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}

	// Start with an empty JWKS, then add the key on second fetch.
	callCount := 0
	set := jwk.NewSet()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount >= 2 {
			// Add the key on refresh.
			pub, _ := jwk.Import[jwk.Key](ecPriv.Public())
			_ = pub.Set(jwk.KeyIDKey, "rotated-key")
			_ = pub.Set(jwk.AlgorithmKey, jwa.ES256())
			_ = pub.Set(jwk.KeyUsageKey, "sig")
			freshSet := jwk.NewSet()
			_ = freshSet.AddKey(pub)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(freshSet)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(set)
	}))
	defer server.Close()

	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
		JWKSURL: server.URL,
	})
	if err != nil {
		t.Fatalf("create verifier: %v", err)
	}
	defer v.Close()

	// Sign a token with the "rotated-key" kid.
	token := jwt.New()
	now := time.Now()
	_ = token.Set("iss", "https://auth.test.com")
	_ = token.Set("sub", "test")
	_ = token.Set("iat", now.Unix())
	_ = token.Set("exp", now.Add(1*time.Hour).Unix())
	_ = token.Set("account_id", "acc-rotated")

	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, "rotated-key")

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), ecPriv, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Verify — should fail on first JWKS (empty), trigger refresh, then succeed.
	claims, err := v.Verify(context.Background(), string(signed))
	if err != nil {
		t.Fatalf("verify after key rotation: %v", err)
	}
	assertEqual(t, "AccountID", claims.AccountID, "acc-rotated")
}

// An assertion ZeroID issued for a third party is accepted only by a verifier
// configured with that audience.
func TestVerifyExchangeOnly(t *testing.T) {
	ks := newTestKeySet(t)
	const issuer, partner = "https://auth.test.com", "https://partner.test.com"
	c := baseClaims(issuer)
	c["aud"], c["exchange_only"] = []string{partner}, true
	token := ks.signRS256(t, c)

	for audience, want := range map[string]error{"": authjwt.ErrInvalidAudience, partner: nil} {
		v, err := authjwt.NewVerifier(authjwt.VerifierConfig{JWKSURL: ks.server.URL, Issuer: issuer, Audience: audience})
		if err != nil {
			t.Fatalf("create verifier: %v", err)
		}
		defer v.Close()
		if _, err := v.Verify(context.Background(), token); !errors.Is(err, want) {
			t.Errorf("audience %q: got %v, want %v", audience, err, want)
		}
	}
}

func TestVerifyAudience(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"

	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
		JWKSURL:  ks.server.URL,
		Issuer:   issuer,
		Audience: "my-mcp-server",
	})
	if err != nil {
		t.Fatalf("create verifier: %v", err)
	}
	defer v.Close()

	t.Run("matching audience passes", func(t *testing.T) {
		c := baseClaims(issuer)
		c["aud"] = []string{"my-mcp-server"}
		token := ks.signRS256(t, c)
		claims, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		assertEqual(t, "AccountID", claims.AccountID, "acc-001")
	})

	t.Run("wrong audience rejected", func(t *testing.T) {
		c := baseClaims(issuer)
		c["aud"] = []string{"other-service"}
		token := ks.signRS256(t, c)
		_, err := v.Verify(context.Background(), token)
		if err == nil {
			t.Fatal("expected error for wrong audience")
		}
	})
}

// A verifier that names its tenant refuses every other tenant's token, and one
// that names none accepts them all, as before.
func TestVerifyTenant(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.example.com"
	noTenant := baseClaims(issuer)
	delete(noTenant, "account_id")
	delete(noTenant, "project_id")
	token, bare := ks.signRS256(t, baseClaims(issuer)), ks.signRS256(t, noTenant)

	for name, tc := range map[string]struct {
		account, project, token string
		wantErr                 error
	}{
		"not configured":              {"", "", token, nil},
		"not configured, no claims":   {"", "", bare, nil},
		"same account":                {"acc-001", "", token, nil},
		"same account and project":    {"acc-001", "proj-001", token, nil},
		"another account":             {"acc-002", "", token, authjwt.ErrInvalidTenant},
		"another project":             {"acc-001", "proj-002", token, authjwt.ErrInvalidTenant},
		"another account's project":   {"acc-002", "proj-001", token, authjwt.ErrInvalidTenant},
		"token without tenant claims": {"acc-001", "", bare, authjwt.ErrInvalidTenant},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
				JWKSURL: ks.server.URL, Issuer: issuer, AccountID: tc.account, ProjectID: tc.project,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			if _, err := v.Verify(context.Background(), tc.token); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify: got %v, want %v", err, tc.wantErr)
			}
			want := http.StatusOK
			if tc.wantErr != nil {
				want = http.StatusUnauthorized
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			authjwt.Middleware(authjwt.MiddlewareConfig{Verifier: v})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
			assertStatus(t, rec, want)
		})
	}
}

func TestProjectNeedsAccount(t *testing.T) {
	if _, err := authjwt.NewVerifier(authjwt.VerifierConfig{JWKSURL: "https://auth.example.com/jwks", ProjectID: "p"}); err == nil {
		t.Fatal("a project ID alone does not name a tenant")
	}
}

func TestScopeEnforcement(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	c := agentClaims(issuer)
	c["scopes"] = []string{"repo:read", "repo:write"}
	token := ks.signES256(t, c)

	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	t.Run("HasScope true", func(t *testing.T) {
		if !claims.HasScope("repo:read") {
			t.Error("expected HasScope(repo:read) = true")
		}
	})

	t.Run("HasScope false", func(t *testing.T) {
		if claims.HasScope("admin:delete") {
			t.Error("expected HasScope(admin:delete) = false")
		}
	})

	t.Run("RequireScope passes", func(t *testing.T) {
		if err := claims.RequireScope("repo:write"); err != nil {
			t.Errorf("RequireScope(repo:write) = %v, want nil", err)
		}
	})

	t.Run("RequireScope fails", func(t *testing.T) {
		err := claims.RequireScope("admin:delete")
		if err == nil {
			t.Fatal("expected error for missing scope")
		}
	})
}

func TestAgentIdentity(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"
	v := newVerifier(t, ks, issuer)

	t.Run("agent token returns AgentIdentity", func(t *testing.T) {
		c := agentClaims(issuer)
		c["scopes"] = []string{"tool:call"}
		c["owner_user_id"] = "user-admin"
		token := ks.signES256(t, c)

		claims, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}

		agent := claims.Agent()
		if agent == nil {
			t.Fatal("Agent() returned nil for agent token")
		}

		assertEqual(t, "ExternalID", agent.ExternalID, "agent-smith")
		assertEqual(t, "IdentityType", agent.IdentityType, "agent")
		assertEqual(t, "SubType", agent.SubType, "orchestrator")
		assertEqual(t, "TrustLevel", agent.TrustLevel, "verified_third_party")
		assertEqual(t, "Framework", agent.Framework, "langchain")
		assertEqual(t, "Publisher", agent.Publisher, "acme-corp")
		assertEqual(t, "DelegatedBy", agent.DelegatedBy, "orchestrator-1")
		assertEqual(t, "Owner", agent.Owner, "user-admin")

		if agent.DelegationDepth != 1 {
			t.Errorf("DelegationDepth = %d, want 1", agent.DelegationDepth)
		}
		if len(agent.Scopes) != 1 || agent.Scopes[0] != "tool:call" {
			t.Errorf("Scopes = %v, want [tool:call]", agent.Scopes)
		}
	})

	t.Run("human token returns nil", func(t *testing.T) {
		token := ks.signRS256(t, baseClaims(issuer))
		claims, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if claims.Agent() != nil {
			t.Error("Agent() should return nil for human token")
		}
	})
}

func TestVerifyRealTime(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"

	t.Run("active token passes", func(t *testing.T) {
		introspectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"active":true}`))
		}))
		defer introspectServer.Close()

		v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
			JWKSURL:       ks.server.URL,
			Issuer:        issuer,
			IntrospectURL: introspectServer.URL,
		})
		if err != nil {
			t.Fatalf("create verifier: %v", err)
		}
		defer v.Close()

		token := ks.signRS256(t, baseClaims(issuer))
		claims, err := v.VerifyRealTime(context.Background(), token)
		if err != nil {
			t.Fatalf("VerifyRealTime: %v", err)
		}
		assertEqual(t, "AccountID", claims.AccountID, "acc-001")
	})

	t.Run("revoked token rejected", func(t *testing.T) {
		introspectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"active":false}`))
		}))
		defer introspectServer.Close()

		v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
			JWKSURL:       ks.server.URL,
			Issuer:        issuer,
			IntrospectURL: introspectServer.URL,
		})
		if err != nil {
			t.Fatalf("create verifier: %v", err)
		}
		defer v.Close()

		token := ks.signRS256(t, baseClaims(issuer))
		_, err = v.VerifyRealTime(context.Background(), token)
		if err == nil {
			t.Fatal("expected error for revoked token")
		}
	})

	t.Run("no introspect URL falls back to local", func(t *testing.T) {
		v := newVerifier(t, ks, issuer) // no IntrospectURL
		token := ks.signRS256(t, baseClaims(issuer))
		claims, err := v.VerifyRealTime(context.Background(), token)
		if err != nil {
			t.Fatalf("VerifyRealTime fallback: %v", err)
		}
		assertEqual(t, "AccountID", claims.AccountID, "acc-001")
	})
}

// TestNewVerifier_StartsWithUnreachableJWKS verifies that a transient
// startup race (issuer not yet listening) no longer crashes the caller.
// NewVerifier must succeed; the verifier is usable once the issuer
// comes up.
func TestNewVerifier_StartsWithUnreachableJWKS(t *testing.T) {
	// Stand up a server, capture its URL, then close it so the URL is dead.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{JWKSURL: deadURL})
	if err != nil {
		t.Fatalf("NewVerifier with unreachable JWKS should not error, got: %v", err)
	}
	t.Cleanup(v.Close)
}

// TestVerify_LazyFetchOnFirstUse simulates the cluster-bootstrap race:
// NewVerifier is called while the issuer is still starting (server returns
// errors), then the issuer comes up and the first Verify() call must
// succeed via lazy fetch — no restart required.
func TestVerify_LazyFetchOnFirstUse(t *testing.T) {
	ks := newTestKeySet(t)
	issuer := "https://auth.test.com"

	// Wrap the test JWKS server in a switchable proxy: 503 until ready=true.
	var ready atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		// Forward to the real test JWKS server.
		w.Header().Set("Content-Type", "application/json")
		// Re-encode the keyset directly — cheaper than chaining through net/http.
		_ = json.NewEncoder(w).Encode(ks.set)
	}))
	defer proxy.Close()

	v, err := authjwt.NewVerifier(authjwt.VerifierConfig{
		JWKSURL: proxy.URL,
		Issuer:  issuer,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	defer v.Close()

	// Issuer is still "starting" — verify must fail cleanly with ErrNoKeySet,
	// not crash, not hang past the request timeout.
	token := ks.signRS256(t, baseClaims(issuer))
	if _, err := v.Verify(context.Background(), token); !errors.Is(err, authjwt.ErrNoKeySet) {
		t.Fatalf("expected ErrNoKeySet while issuer down, got: %v", err)
	}

	// Issuer comes up. The next Verify() must lazy-fetch and succeed
	// without any external trigger (no Close+New, no manual refresh).
	ready.Store(true)
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify after issuer up: %v", err)
	}
	assertEqual(t, "AccountID", claims.AccountID, "acc-001")
}

// TestEnsureLoaded_FollowersRespectContext verifies that when one caller is
// already running the cold-cache fetch, a second caller with a tighter
// deadline returns on its own deadline rather than blocking up to the full
// fetch timeout.
func TestEnsureLoaded_FollowersRespectContext(t *testing.T) {
	// Server: first request fails fast (503) so NewJWKSClient's best-effort
	// warmup doesn't block the test setup. Subsequent requests — the
	// leader's lazy fetch — hang on `block` until cleanup unblocks them.
	block := make(chan struct{})
	served := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if served.Add(1) == 1 {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		<-block
	}))
	// Cleanups run LIFO; we register srv.Close first so close(block) runs
	// before it — otherwise srv.Close blocks forever on the hanging handler's
	// goroutine and the test deadlocks.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })

	c, err := authjwt.NewJWKSClient(srv.URL, authjwt.WithRequestTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("NewJWKSClient: %v", err)
	}
	t.Cleanup(c.Close)

	// Leader: starts the (now-hanging) lazy fetch in a goroutine.
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_ = c.EnsureLoaded(context.Background())
	}()

	// Beat to let the leader actually issue its HTTP request and register
	// loadInFlight before the follower joins.
	time.Sleep(50 * time.Millisecond)

	// Follower: 100ms deadline. Must return on its own deadline, not block
	// for the leader's full requestTimeout (2s here, 10s in production).
	followerCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = c.EnsureLoaded(followerCtx)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got: %v", err)
	}
	// Generous upper bound to absorb CI jitter while still ruling out the
	// "stuck behind leader's full fetch timeout" failure mode.
	if elapsed > 1*time.Second {
		t.Fatalf("follower stuck for %s; expected ~100ms (leader's fetch should not block follower's ctx)", elapsed)
	}
}

// Helpers

func assertEqual(t *testing.T, field, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", field, got, want)
	}
}

func assertStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, want, rec.Body.String())
	}
}
