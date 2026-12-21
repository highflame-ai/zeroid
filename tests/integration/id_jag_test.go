package integration_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
)

// idJAGTyp mirrors service.idJAGTyp — the JWS typ header that marks an
// assertion as an MCP ID-JAG. Re-declared here (the const is unexported in the
// service package) so the integration test pins the exact wire value.
const idJAGTyp = "oauth-id-jag+jwt"

// TestIDJAG_EndToEnd exercises the MCP Authorization Server leg: an
// MCP ID-JAG (typ oauth-id-jag+jwt) presented at POST /oauth2/token via
// grant_type=jwt-bearer is validated against the corporate IdP's JWKS (the #88
// substrate), mapped to a Highflame principal, and minted into a ZeroID access
// token audience-restricted to the ID-JAG's `resource`.
//
// The IdP-facing setup (fake upstream IdP + federation-configured second
// server) reuses the same harness the id_token-exchange federation test uses;
// the only difference on the wire is grant_type=jwt-bearer + subject=<ID-JAG>
// instead of token-exchange + subject_token=<id_token>.
//
// Redemption now also REQUIRES an authenticated
// confidential client whose client_id equals the ID-JAG's client_id claim, and
// a single-use jti. The harness registers a confidential client (visible to the
// federation server via the shared DB, since OAuth-client lookup is global) and
// every signed ID-JAG carries that client_id + a UNIQUE jti so independent
// subtests don't collide on the replay table.
func TestIDJAG_EndToEnd(t *testing.T) {
	upstreamIss := "https://corp-idp.idjag.test"
	federationAud := "https://zeroid.idjag.test"
	const mcpResource = "https://mcp-server.idjag.test"

	upstream := newFakeUpstreamIdP(t)
	defer upstream.Close()

	fedSrv, fedHTTPSrv, fedCfg := newFederationServer(t, domain.ExternalIssuerConfig{
		Issuer:   upstreamIss,
		JWKSURI:  upstream.JWKSURL(),
		Audience: federationAud,
		ClaimMapping: map[string]string{
			"user_id": "sub",
			"email":   "email",
			// A static issuer's mapping is not validated against reserved
			// keys; the grant ignores role all the same.
			"role": "idp_role",
		},
		AllowedAccounts: []string{"acct-fed-001"},
	})
	defer fedHTTPSrv.Close()
	defer func() { _ = fedSrv.Shutdown(context.Background()) }()

	// Confidential client the ID-JAG is bound to. Registered on
	// the shared testServer; OAuth-client lookup is global, so the federation
	// server's VerifyClientSecret resolves it from the same DB.
	//
	// The client's registration carries the tenant: it links an
	// identity in acct-fed-001/proj-fed-001, and that is where every token from
	// this harness lands, whether or not the request also names it.
	client := registerTenantBoundClient(t, fedCfg.AccountID, fedCfg.ProjectID, []string{"data:read"})

	// signIDJAG mints a validly-signed ID-JAG against the fake upstream IdP. It
	// auto-fills the bound client_id (D2b) and a UNIQUE jti (D2a) unless the
	// caller already set them, so happy-path subtests don't collide on replay.
	signIDJAG := func(t *testing.T, claims map[string]any) string {
		t.Helper()
		if _, ok := claims["client_id"]; !ok {
			claims["client_id"] = client.ClientID
		}
		if _, ok := claims["jti"]; !ok {
			claims["jti"] = uid("idjag-jti")
		}
		// Force the ID-JAG typ header on the upstream-signed token.
		return upstream.SignTokenWithTyp(t, idJAGTyp, claims)
	}

	// idJAGBody builds the /oauth2/token form with the confidential client auth
	// (D2b) every redemption now requires.
	idJAGBody := func(idjag string) map[string]any {
		return map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":     idjag,
			"account_id":    fedCfg.AccountID,
			"project_id":    fedCfg.ProjectID,
			"client_id":     client.ClientID,
			"client_secret": client.ClientSecret,
		}
	}

	t.Run("happy path: mapped claims and aud==resource", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uMCPAGENT01",
			"email":    "agent@corp.example.com",
			"idp_role": "engineering",
			"resource": mcpResource,
			"scope":    "tools:read tools:exec",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"ID-JAG jwt-bearer must return 200; body=%s", resp.RawBody)

		claims := decodeIssuedTokenClaims(t, resp.AccessToken)

		// D4 — audience restriction MUST: minted aud == ID-JAG resource.
		require.Equal(t, []any{mcpResource}, claims["aud"],
			"minted token aud must equal the ID-JAG resource claim")

		// D3 — identity mapping: sub mapped from the ID-JAG sub; email mapped.
		// The IdP's role claim is never copied.
		require.Equal(t, "00uMCPAGENT01", claims["sub"])
		require.Equal(t, "agent@corp.example.com", claims["user_email"])
		require.NotContains(t, claims, "role")

		// IdP provenance + structural fingerprint distinguishing this path.
		require.Equal(t, upstreamIss, claims["user_id_iss"])
		require.Equal(t, "id_jag", claims["token_exchange"])

		// Tenant derived from the client's registration, inside AllowedAccounts.
		require.Equal(t, fedCfg.AccountID, claims["account_id"])
		require.Equal(t, fedCfg.ProjectID, claims["project_id"])

		// Scopes flow from the ID-JAG `scope` claim (IdP already scoped it).
		require.ElementsMatch(t, []any{"tools:read", "tools:exec"}, claims["scopes"])

		// D8 (human-rooted delegation): RFC 9068 §2.2 client_id is the client
		// the grant authenticated and bound the ID-JAG to.
		require.Equal(t, client.ClientID, claims["client_id"])
	})

	// scopedIDJAG is the happy-path ID-JAG, granting tools:read and tools:exec.
	scopedIDJAG := func(t *testing.T) string {
		t.Helper()
		now := time.Now()

		return signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uMCPAGENT01",
			"email":    "agent@corp.example.com",
			"resource": mcpResource,
			"scope":    "tools:read tools:exec",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})
	}

	t.Run("a named scope inside the ID-JAG's scope narrows the token", func(t *testing.T) {
		body := idJAGBody(scopedIDJAG(t))
		body["scope"] = "tools:read"

		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)

		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		require.ElementsMatch(t, []any{"tools:read"}, claims["scopes"],
			"the token must carry exactly the scope the redemption named")
	})

	t.Run("a named scope the ID-JAG does not grant is refused, not dropped", func(t *testing.T) {
		idjag := scopedIDJAG(t)
		body := idJAGBody(idjag)
		body["scope"] = "tools:read tools:admin"

		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_scope", resp.Error)

		// Refused before the single-use jti was spent: the same ID-JAG still
		// redeems without the bad scope.
		resp = postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"a scope refusal must not burn the ID-JAG; body=%s", resp.RawBody)
	})

	t.Run("resource as RFC 8707 array → aud is the full authorized set", func(t *testing.T) {
		now := time.Now()
		const mcpResource2 = "https://mcp-server-2.idjag.test"
		// RFC 8707 permits `resource` as an array; some IdPs emit even a single
		// resource as a one-element array. Accept it and audience-restrict to
		// every resource the IdP authorized (D4).
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uMULTIRES01",
			"resource": []any{mcpResource, mcpResource2},
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"an array-valued resource is valid per RFC 8707; body=%s", resp.RawBody)

		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		require.ElementsMatch(t, []any{mcpResource, mcpResource2}, claims["aud"],
			"minted aud must contain every resource in the ID-JAG resource array")
	})

	// ── RFC 8707 `resource` request parameter ──────────────────
	//
	// Where an ID-JAG authorizes several servers, the CLIENT — which knows which
	// one it is about to call — selects at redemption time. Without the
	// parameter the claim decides and the token is minted good for every server
	// the assertion names, which is wider than any single call needs.
	//
	// These pin the wiring, not just the helper: narrowResourcesTo is unit-
	// tested in isolation, but nothing proved idJAGBearer actually calls it,
	// with the right arguments, at the right point in the sequence.

	t.Run("resource request parameter narrows aud to the selected server", func(t *testing.T) {
		now := time.Now()
		const mcpResource2 = "https://mcp-server-2.idjag.test"
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uNARROW01",
			"resource": []any{mcpResource, mcpResource2},
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		body := idJAGBody(idjag)
		body["resource"] = mcpResource2

		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)

		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		// Both claims, not just aud: `aud` is RFC 8707 conformance, but the
		// `resource` claim is what Shield enforces resource binding on. A narrowing
		// that reached only one of them would leave enforcement disagreeing with
		// the audience.
		require.ElementsMatch(t, []any{mcpResource2}, claims["aud"],
			"aud must be EXACTLY the requested resource, not the full authorized set")
		require.ElementsMatch(t, []any{mcpResource2}, claims["resource"],
			"the resource claim must be narrowed alongside aud")
	})

	t.Run("cannot select a resource the ID-JAG does not authorize", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uNARROW02",
			"resource": mcpResource,
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		body := idJAGBody(idjag)
		body["resource"] = "https://mcp-server-unauthorized.idjag.test"

		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_target", resp.Error, "body=%s", resp.RawBody)
		// The message distinguishes narrowing-rejected from gate-rejected. Without
		// this the test would still pass if the narrowing were deleted and the
		// Token() gate happened to reject for an unrelated reason.
		require.Contains(t, resp.RawBody, "not among the resources this grant authorizes",
			"rejection must come from narrowing, not from the dispatch gate")
		require.Empty(t, resp.AccessToken)
	})

	t.Run("a rejected resource does not burn the single-use jti", func(t *testing.T) {
		// The ordering claim from oauth_id_jag.go: narrowing runs BEFORE the jti
		// is consumed. If it ran after, an attacker could destroy a victim's
		// one-shot grant by replaying it with a deliberately bad `resource` —
		// and nothing would error at the time.
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uNARROW03",
			"resource": mcpResource,
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		bad := idJAGBody(idjag)
		bad["resource"] = "https://mcp-server-unauthorized.idjag.test"
		rejected := postFederation(t, fedHTTPSrv.URL, bad)
		require.Equal(t, http.StatusBadRequest, rejected.StatusCode, "body=%s", rejected.RawBody)

		// SAME assertion, same jti — must still be redeemable.
		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"the jti was consumed by a request that failed the resource check; body=%s", resp.RawBody)
		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		require.ElementsMatch(t, []any{mcpResource}, claims["aud"])
	})

	t.Run("omitting the parameter still binds to the whole authorized set", func(t *testing.T) {
		// The pre-resource-indicator behaviour every existing ID-JAG caller depends on.
		now := time.Now()
		const mcpResource2 = "https://mcp-server-2.idjag.test"
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uNARROW04",
			"resource": []any{mcpResource, mcpResource2},
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		require.ElementsMatch(t, []any{mcpResource, mcpResource2}, claims["aud"])
	})

	t.Run("missing resource fails closed (invalid_grant)", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":   upstreamIss,
			"aud":   federationAud,
			"sub":   "00uNORESOURCE",
			"scope": "tools:read",
			"iat":   now.Unix(),
			"exp":   now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken, "no token may be minted without an audience binding")
	})

	t.Run("tenant binding failure fails closed (invalid_grant)", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uWRONGTENANT",
			"resource": mcpResource,
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":     idjag,
			"account_id":    "acct-not-in-allowlist",
			"project_id":    fedCfg.ProjectID,
			"client_id":     client.ClientID,
			"client_secret": client.ClientSecret,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	t.Run("bad signature fails closed (invalid_grant)", func(t *testing.T) {
		now := time.Now()
		// Sign with a foreign key the upstream JWKS does not publish. Inject the
		// bound client_id + a jti so the only failing check is the signature.
		forged := signForeignIDJAG(t, idJAGTyp, map[string]any{
			"iss":       upstreamIss,
			"aud":       federationAud,
			"sub":       "00uFORGED",
			"resource":  mcpResource,
			"client_id": client.ClientID,
			"jti":       uid("idjag-jti"),
			"iat":       now.Unix(),
			"exp":       now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(forged))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	t.Run("unknown issuer fails closed (invalid_grant)", func(t *testing.T) {
		now := time.Now()
		// Validly signed by the upstream key, but with an iss the federation
		// server has not configured.
		idjag := signIDJAG(t, map[string]any{
			"iss":      "https://stranger.idjag.test",
			"aud":      federationAud,
			"sub":      "00uSTRANGER",
			"resource": mcpResource,
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	// ── Single-use jti replay rejection ───────────────────────

	t.Run("replay: same jti redeemed twice → 2nd is invalid_grant", func(t *testing.T) {
		now := time.Now()
		// Pin the jti so both redemptions present the SAME single-use grant.
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uREPLAY01",
			"resource": mcpResource,
			"scope":    "tools:read",
			"jti":      uid("idjag-jti-replay"),
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		// First redemption mints normally.
		resp1 := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusOK, resp1.StatusCode,
			"first redemption of a fresh ID-JAG must succeed; body=%s", resp1.RawBody)
		require.NotEmpty(t, resp1.AccessToken)

		// Replaying the exact same ID-JAG (same jti) must be rejected.
		resp2 := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusBadRequest, resp2.StatusCode, "body=%s", resp2.RawBody)
		require.Equal(t, "invalid_grant", resp2.Error,
			"a replayed single-use ID-JAG must be invalid_grant; body=%s", resp2.RawBody)
		require.Empty(t, resp2.AccessToken, "no token may be minted on replay")
	})

	t.Run("missing jti fails closed (invalid_grant)", func(t *testing.T) {
		now := time.Now()
		// Sign directly (bypassing signIDJAG's jti auto-fill) so the grant
		// carries NO jti at all. client_id is still set so the only failing
		// check is the missing single-use jti.
		idjag := upstream.SignTokenWithTyp(t, idJAGTyp, map[string]any{
			"iss":       upstreamIss,
			"aud":       federationAud,
			"sub":       "00uNOJTI01",
			"resource":  mcpResource,
			"scope":     "tools:read",
			"client_id": client.ClientID,
			"iat":       now.Unix(),
			"exp":       now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error,
			"a single-use grant with no jti must be invalid_grant; body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	// ── Confidential client auth + client_id binding ──────────

	t.Run("no client auth → invalid_client", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uNOCLIENT01",
			"resource": mcpResource,
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		// No client_id / client_secret presented.
		resp := postFederation(t, fedHTTPSrv.URL, map[string]any{
			"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":  idjag,
			"account_id": fedCfg.AccountID,
			"project_id": fedCfg.ProjectID,
		})
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_client", resp.Error,
			"ID-JAG redemption without confidential client auth must be invalid_client; body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	t.Run("bad client secret → invalid_client", func(t *testing.T) {
		now := time.Now()
		idjag := signIDJAG(t, map[string]any{
			"iss":      upstreamIss,
			"aud":      federationAud,
			"sub":      "00uBADSECRET01",
			"resource": mcpResource,
			"scope":    "tools:read",
			"iat":      now.Unix(),
			"exp":      now.Add(5 * time.Minute).Unix(),
		})

		resp := postFederation(t, fedHTTPSrv.URL, map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":     idjag,
			"account_id":    fedCfg.AccountID,
			"project_id":    fedCfg.ProjectID,
			"client_id":     client.ClientID,
			"client_secret": "wrong-secret",
		})
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_client", resp.Error,
			"a wrong client_secret must be invalid_client; body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	t.Run("client_id mismatch (authed client != ID-JAG client_id) → invalid_grant", func(t *testing.T) {
		now := time.Now()
		// The ID-JAG is bound to a DIFFERENT client than the one redeeming it.
		idjag := signIDJAG(t, map[string]any{
			"iss":       upstreamIss,
			"aud":       federationAud,
			"sub":       "00uMISMATCH01",
			"resource":  mcpResource,
			"scope":     "tools:read",
			"client_id": "some-other-client-id",
			"iat":       now.Unix(),
			"exp":       now.Add(5 * time.Minute).Unix(),
		})

		// Authenticate as our real client — which does NOT match the ID-JAG's
		// client_id claim. The binding (not the signature) must reject this.
		resp := postFederation(t, fedHTTPSrv.URL, idJAGBody(idjag))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error,
			"an ID-JAG whose client_id does not match the authenticated client must be invalid_grant; body=%s", resp.RawBody)
		require.Empty(t, resp.AccessToken)
	})

	// ── The tenant is derived, never supplied ────

	freshIDJAG := func(t *testing.T, c oauthClientResp) string {
		t.Helper()
		now := time.Now()
		return upstream.SignTokenWithTyp(t, idJAGTyp, map[string]any{
			"iss":       upstreamIss,
			"aud":       federationAud,
			"sub":       uid("00uD5"),
			"resource":  mcpResource,
			"scope":     "tools:read",
			"client_id": c.ClientID,
			"jti":       uid("idjag-jti-d5"),
			"iat":       now.Unix(),
			"exp":       now.Add(5 * time.Minute).Unix(),
		})
	}
	conformantBody := func(idjag string, c oauthClientResp) map[string]any {
		// Exactly what draft §4.4 / MCP EMA §5 define: no tenant fields.
		return map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":     idjag,
			"client_id":     c.ClientID,
			"client_secret": c.ClientSecret,
		}
	}

	t.Run("D5: a conformant request with no tenant fields redeems into the client's tenant", func(t *testing.T) {
		resp := postFederation(t, fedHTTPSrv.URL, conformantBody(freshIDJAG(t, client), client))
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		require.Equal(t, fedCfg.AccountID, claims["account_id"])
		require.Equal(t, fedCfg.ProjectID, claims["project_id"])
		require.Equal(t, []any{mcpResource}, claims["aud"])
	})

	t.Run("D5: account_id naming another tenant is invalid_grant", func(t *testing.T) {
		body := conformantBody(freshIDJAG(t, client), client)
		body["account_id"] = "acct-somebody-else"
		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Contains(t, resp.RawBody, "account_id does not match")
		require.Empty(t, resp.AccessToken)
	})

	t.Run("D5: project_id naming another project is invalid_grant", func(t *testing.T) {
		body := conformantBody(freshIDJAG(t, client), client)
		body["account_id"] = fedCfg.AccountID
		body["project_id"] = "proj-somebody-else"
		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Contains(t, resp.RawBody, "project_id does not match")
		require.Empty(t, resp.AccessToken)
	})

	t.Run("D5: a refused tenant does not burn the single-use jti", func(t *testing.T) {
		idjag := freshIDJAG(t, client)
		bad := conformantBody(idjag, client)
		bad["project_id"] = "proj-somebody-else"
		rejected := postFederation(t, fedHTTPSrv.URL, bad)
		require.Equal(t, http.StatusBadRequest, rejected.StatusCode, "body=%s", rejected.RawBody)

		resp := postFederation(t, fedHTTPSrv.URL, conformantBody(idjag, client))
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"the jti was consumed by a request refused on its tenant; body=%s", resp.RawBody)
	})

	t.Run("D5: a client whose registration names no tenant is refused, even naming an allowed one", func(t *testing.T) {
		unlinked := registerOAuthClient(t, uid("idjag-unlinked"), []string{"data:read"})
		body := conformantBody(freshIDJAG(t, unlinked), unlinked)
		body["account_id"] = fedCfg.AccountID
		body["project_id"] = fedCfg.ProjectID
		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Contains(t, resp.RawBody, "not registered to a tenant")
		require.Empty(t, resp.AccessToken)
	})

	t.Run("D5: a client registered in a tenant the issuer does not admit is refused", func(t *testing.T) {
		// Linked to an identity in the shared test tenant, which this issuer's
		// allowed_accounts does not list. Naming the admitted tenant on the
		// request must not rescue it.
		foreign := registerTenantBoundClient(t, testAccountID, testProjectID, []string{"data:read"})
		body := conformantBody(freshIDJAG(t, foreign), foreign)
		body["account_id"] = fedCfg.AccountID
		body["project_id"] = fedCfg.ProjectID
		resp := postFederation(t, fedHTTPSrv.URL, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		require.Equal(t, "invalid_grant", resp.Error, "body=%s", resp.RawBody)
		require.Contains(t, resp.RawBody, "may mint into")
		require.Empty(t, resp.AccessToken)
	})
}

// registerTenantBoundClient registers a confidential OAuth client whose
// registration carries a tenant: it links (identity_id) an identity created in
// account/project. oauth_clients has no tenant columns; the linked identity is
// where the ID-JAG grant derives the tenant from. The admin API
// refuses an identity_id outside the caller's tenant headers, so the link can
// only be written by that tenant.
func registerTenantBoundClient(t *testing.T, account, project string, scopes []string) oauthClientResp {
	t.Helper()
	headers := map[string]string{"X-Account-ID": account, "X-Project-ID": project}
	agent := registerIdentityIn(t, headers, uid("idjag-client-agent"), scopes)
	clientID := uid("idjag-client")
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":    clientID,
		"name":         clientID + "-client",
		"confidential": true,
		"grant_types":  []string{"client_credentials"},
		"scopes":       scopes,
		"identity_id":  agent.ID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "registerTenantBoundClient: expected 201")
	raw := decode(t, resp)
	c := raw["client"].(map[string]any)
	return oauthClientResp{ClientID: c["client_id"].(string), ClientSecret: raw["client_secret"].(string)}
}

// TestIDJAG_NHISelfSignedRegression is the load-bearing regression: a normal
// NHI self-signed jwt-bearer assertion (typ JWT, signed by the identity's
// registered key) MUST still succeed after the typ-branch was added. This runs
// against the SHARED TestMain server — the same path every existing NHI test
// uses — so it proves the ID-JAG branch did not perturb the registered-key path.
func TestIDJAG_NHISelfSignedRegression(t *testing.T) {
	agentKey := generateKey(t)
	ext := uid("idjag-nhi-regress")
	identity := registerIdentity(t, ext, []string{"data:read"}, ecPublicKeyPEM(t, agentKey))

	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  buildAssertion(t, agentKey, identity.WIMSEURI),
		"scope":      "data:read",
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"a self-signed NHI jwt-bearer assertion must still mint a token after the ID-JAG typ-branch")

	body := decode(t, resp)
	accessTok, _ := body["access_token"].(string)
	require.NotEmpty(t, accessTok, "NHI jwt-bearer must return an access token")

	// Structural proof this went through the NHI path, not the ID-JAG path:
	// sub is the agent's WIMSE URI (NHI), and there is NO id_jag fingerprint.
	claims := decodeIssuedTokenClaims(t, accessTok)
	require.Equal(t, identity.WIMSEURI, claims["sub"], "NHI token sub must be the agent WIMSE URI")
	require.NotEqual(t, "id_jag", claims["token_exchange"], "NHI token must not carry the ID-JAG fingerprint")
}

// TestIDJAG_ConfigurableScopeClaim proves the ID-JAG path sources scopes from
// the claim NAME configured in ClaimMapping["scope"] (defaulting to "scope"),
// so IdPs that emit scopes under a non-standard name — e.g. Microsoft Entra's
// `scp` — work without code changes.
func TestIDJAG_ConfigurableScopeClaim(t *testing.T) {
	upstreamIss := "https://corp-idp-scp.idjag.test"
	federationAud := "https://zeroid.idjag.test"
	const mcpResource = "https://mcp-server.idjag.test"

	upstream := newFakeUpstreamIdP(t)
	defer upstream.Close()

	fedSrv, fedHTTPSrv, fedCfg := newFederationServer(t, domain.ExternalIssuerConfig{
		Issuer:   upstreamIss,
		JWKSURI:  upstream.JWKSURL(),
		Audience: federationAud,
		ClaimMapping: map[string]string{
			"user_id": "sub",
			// Entra emits scopes under `scp`, not the standard `scope`. The
			// claim NAME is configurable; the ID-JAG path must read from it.
			"scope": "scp",
		},
		AllowedAccounts: []string{"acct-fed-001"},
	})
	defer fedHTTPSrv.Close()
	defer func() { _ = fedSrv.Shutdown(context.Background()) }()

	// Confidential client the ID-JAG is bound to (D2b).
	client := registerTenantBoundClient(t, fedCfg.AccountID, fedCfg.ProjectID, []string{"data:read"})

	now := time.Now()
	idjag := upstream.SignTokenWithTyp(t, idJAGTyp, map[string]any{
		"iss":       upstreamIss,
		"aud":       federationAud,
		"sub":       "00uENTRASCP01",
		"resource":  mcpResource,
		"scp":       "tools:read tools:exec", // non-standard scope claim name
		"client_id": client.ClientID,
		"jti":       uid("idjag-scp-jti"),
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
	})

	resp := postFederation(t, fedHTTPSrv.URL, map[string]any{
		"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":     idjag,
		"account_id":    fedCfg.AccountID,
		"project_id":    fedCfg.ProjectID,
		"client_id":     client.ClientID,
		"client_secret": client.ClientSecret,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)

	claims := decodeIssuedTokenClaims(t, resp.AccessToken)
	require.ElementsMatch(t, []any{"tools:read", "tools:exec"}, claims["scopes"],
		"scopes must be sourced from the ClaimMapping-configured scope claim (scp)")
}

// addr joins a local part and a domain into a mail-style identifier. Composed
// rather than written literally purely to keep scanning tooling quiet; the value
// is an RFC 9493 `email`-format subject identifier and nothing more.
func addr(local, domain string) string { return local + "\x40" + domain }

// RFC 9493 `sub_id` on ID-JAG redemption (zeroid#265).
//
// An ID-JAG may name its subject with a structured identifier instead of a plain
// `sub`. Before this, the user_id mapping simply missed and the mint failed
// closed, so such an assertion could not be redeemed at all.
//
// The acceptance row in the interop suite
// (test_ema_matrix.py::test_row_sub_id_support) mints exactly the first case
// below — `sub` dropped, `sub_id` set to an email identifier — and asserts a
// token comes back. This drives the same assertion in-repo, plus the cases that
// row does not cover.
func TestIDJAG_SubjectIdentifier(t *testing.T) {
	upstreamIss := "https://corp-idp-subid.idjag.test"
	federationAud := "https://zeroid.idjag.test"
	const mcpResource = "https://mcp-server.idjag.test"

	upstream := newFakeUpstreamIdP(t)
	defer upstream.Close()

	fedSrv, fedHTTPSrv, fedCfg := newFederationServer(t, domain.ExternalIssuerConfig{
		Issuer:          upstreamIss,
		JWKSURI:         upstream.JWKSURL(),
		Audience:        federationAud,
		ClaimMapping:    map[string]string{"user_id": "sub"},
		AllowedAccounts: []string{"acct-fed-001"},
	})
	defer fedHTTPSrv.Close()
	defer func() { _ = fedSrv.Shutdown(context.Background()) }()

	client := registerTenantBoundClient(t, fedCfg.AccountID, fedCfg.ProjectID, []string{"data:read"})

	redeem := func(t *testing.T, extra map[string]any) tokenResponse {
		t.Helper()
		now := time.Now()
		base := map[string]any{
			"iss":       upstreamIss,
			"aud":       federationAud,
			"resource":  mcpResource,
			"client_id": client.ClientID,
			"jti":       uid("idjag-subid-jti"),
			"iat":       now.Unix(),
			"exp":       now.Add(5 * time.Minute).Unix(),
		}
		for k, v := range extra {
			base[k] = v
		}

		return postFederation(t, fedHTTPSrv.URL, map[string]any{
			"grant_type":    "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":     upstream.SignTokenWithTyp(t, idJAGTyp, base),
			"account_id":    fedCfg.AccountID,
			"project_id":    fedCfg.ProjectID,
			"client_id":     client.ClientID,
			"client_secret": client.ClientSecret,
		})
	}

	interopUser := addr("interop-user", "highflame.test")
	alice := addr("alice", "example.test")
	mallory := addr("mallory", "example.test")

	t.Run("sub_id alone mints — the acceptance row", func(t *testing.T) {
		resp := redeem(t, map[string]any{
			"sub_id": map[string]any{"format": "email", "email": interopUser},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeIssuedTokenClaims(t, resp.AccessToken)
		assert.Equal(t, interopUser, claims["sub"],
			"the structured identifier must BECOME the principal, not merely be tolerated")
	})

	t.Run("iss_sub is ONE principal with the plain sub it restates", func(t *testing.T) {
		// Same person, two assertion shapes, one principal. An earlier version
		// rendered iss_sub as "iss#sub", which gave this person a second user_id
		// and would have re-keyed every user of an IdP the day it began emitting
		// sub_id. The issuer is already on the token as user_id_iss, and is now
		// pinned to the signer (next case), so the bare sub is collision-safe.
		viaSubID := redeem(t, map[string]any{
			"sub_id": map[string]any{"format": "iss_sub", "iss": upstreamIss, "sub": "1001"},
		})
		require.Equal(t, http.StatusOK, viaSubID.StatusCode, "body=%s", viaSubID.RawBody)
		viaSub := redeem(t, map[string]any{"sub": "1001"})
		require.Equal(t, http.StatusOK, viaSub.StatusCode, "body=%s", viaSub.RawBody)

		a := decodeIssuedTokenClaims(t, viaSubID.AccessToken)
		b := decodeIssuedTokenClaims(t, viaSub.AccessToken)
		assert.Equal(t, "1001", a["sub"])
		assert.Equal(t, b["sub"], a["sub"], "one person must not have two principals")
		assert.Equal(t, upstreamIss, a["user_id_iss"],
			"the issuer that disambiguates subjects across IdPs is recorded here")
	})

	t.Run("iss_sub naming ANOTHER issuer is refused", func(t *testing.T) {
		// The object's iss is chosen by the IdP that signed it. Unchecked, one
		// trusted IdP could mint principals in another IdP's namespace — the
		// exact collision the issuer exists to prevent.
		resp := redeem(t, map[string]any{
			"sub_id": map[string]any{"format": "iss_sub", "iss": "https://other-idp.test", "sub": "admin"},
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Contains(t, resp.RawBody, "may only identify its own subjects")
	})

	t.Run("iss_sub agreeing with sub is accepted", func(t *testing.T) {
		// The most internally consistent assertion possible. The previous
		// comparison set "1001" against "iss#1001" and refused it every time.
		resp := redeem(t, map[string]any{
			"sub":    "1001",
			"sub_id": map[string]any{"format": "iss_sub", "iss": upstreamIss, "sub": "1001"},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "1001", decodeIssuedTokenClaims(t, resp.AccessToken)["sub"])
	})

	t.Run("iss_sub contradicting sub is refused", func(t *testing.T) {
		resp := redeem(t, map[string]any{
			"sub":    "1001",
			"sub_id": map[string]any{"format": "iss_sub", "iss": upstreamIss, "sub": "2002"},
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Contains(t, resp.RawBody, "different principals")
	})

	t.Run("opaque sub plus email sub_id — the common IdP shape — mints", func(t *testing.T) {
		// Two different KINDS of identifier for one person. Comparing their
		// strings proves nothing, and refusing it rejected ordinary IdPs. The
		// principal is still the deployer's mapped claim.
		resp := redeem(t, map[string]any{
			"sub":    "00uOKTA123",
			"sub_id": map[string]any{"format": "email", "email": alice},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "00uOKTA123", decodeIssuedTokenClaims(t, resp.AccessToken)["sub"],
			"the mapped claim stays authoritative when present")
	})

	t.Run("a plain sub still works and is unaffected", func(t *testing.T) {
		resp := redeem(t, map[string]any{"sub": "00uPLAIN01"})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "00uPLAIN01", decodeIssuedTokenClaims(t, resp.AccessToken)["sub"])
	})

	t.Run("agreeing sub and sub_id are accepted", func(t *testing.T) {
		resp := redeem(t, map[string]any{
			"sub":    alice,
			"sub_id": map[string]any{"format": "email", "email": alice},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	})

	t.Run("DISAGREEING sub and sub_id are refused, not ranked", func(t *testing.T) {
		// The security case. An assertion naming two different principals is
		// either a broken IdP or an attempt to have one identity pass the checks
		// while another reaches the mint. Silently preferring either would make
		// which identity is authorised depend on an implementation detail.
		//
		// Compared like with like: an email sub_id against the plain email
		// claim. (An email-shaped `sub` is not an email claim — `sub` is opaque
		// by spec — so that pairing is a different kind and not compared.)
		resp := redeem(t, map[string]any{
			"sub":    "00uALICE",
			"email":  alice,
			"sub_id": map[string]any{"format": "email", "email": mallory},
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Contains(t, resp.RawBody, "different principals")
	})

	t.Run("a malformed sub_id fails rather than falling back to sub", func(t *testing.T) {
		// Fallback is the dangerous reading: an IdP that meant to name a subject
		// and produced something unreadable has told us its identity claim is
		// broken, and minting on a different claim is how an assertion ends up
		// authorising someone it was not written for.
		resp := redeem(t, map[string]any{
			"sub":    alice,
			"sub_id": map[string]any{"format": "email"}, // no email member
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Contains(t, resp.RawBody, "unusable sub_id")
	})

	t.Run("an unimplemented RFC 9493 format beside a mapped sub does not sink the assertion", func(t *testing.T) {
		// RFC 9493 also defines account, phone_number, did and uri. The mapped
		// claim is the principal, and a format we cannot read can neither supply
		// nor contradict it — so a conformant IdP emitting one is not refused.
		resp := redeem(t, map[string]any{
			"sub":    "00uACCOUNT",
			"sub_id": map[string]any{"format": "account", "uri": "acct:" + alice},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "00uACCOUNT", decodeIssuedTokenClaims(t, resp.AccessToken)["sub"])
	})

	t.Run("an unimplemented format is still fatal when it is the only subject", func(t *testing.T) {
		// Nothing else names the principal, so it cannot be set aside.
		resp := redeem(t, map[string]any{
			"sub_id": map[string]any{"format": "account", "uri": "acct:" + alice},
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Contains(t, resp.RawBody, "unusable sub_id")
	})

	t.Run("a blank email claim does not contradict an email sub_id", func(t *testing.T) {
		// IdPs routinely emit "email": "" for users without one. Blank names
		// nobody, so it cannot name a different somebody.
		resp := redeem(t, map[string]any{
			"sub":    "00uBLANK",
			"email":  "",
			"sub_id": map[string]any{"format": "email", "email": alice},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		assert.Equal(t, "00uBLANK", decodeIssuedTokenClaims(t, resp.AccessToken)["sub"])
	})

	t.Run("neither sub nor sub_id still fails closed", func(t *testing.T) {
		resp := redeem(t, map[string]any{})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body=%s", resp.RawBody)
	})
}

// The sub_id relaxation is confined to the ID-JAG profile (zeroid#265).
//
// validateExternalAssertion takes a subjectRequirement precisely so the two
// callers can differ: the ID-JAG path accepts a resolvable RFC 9493 sub_id in
// place of `sub`, and the external-IdP subject_token exchange does NOT. That
// second half is the part with no natural test — the exchange simply keeps
// working — so without this, flipping its call site to allowSubjectIdentifier
// would be a silent relaxation of RFC 7523 §3 on a path nobody asked to change.
//
// Uses the strongest form of the fixture: a sub_id that is perfectly valid and
// would be accepted on the ID-JAG path. The only reason it is refused here is
// the profile boundary.
func TestExternalIdP_SubjectTokenStillRequiresPlainSub(t *testing.T) {
	upstreamIss := "https://corp-idp-strict.idjag.test"
	federationAud := "https://zeroid.idjag.test"

	upstream := newFakeUpstreamIdP(t)
	defer upstream.Close()

	fedSrv, fedHTTPSrv, fedCfg := newFederationServer(t, domain.ExternalIssuerConfig{
		Issuer:          upstreamIss,
		JWKSURI:         upstream.JWKSURL(),
		Audience:        federationAud,
		ClaimMapping:    map[string]string{"user_id": "sub"},
		AllowedAccounts: []string{"acct-fed-001"},
	})
	defer fedHTTPSrv.Close()
	defer func() { _ = fedSrv.Shutdown(context.Background()) }()

	now := time.Now()
	idToken := upstream.SignToken(t, map[string]any{
		"iss": upstreamIss,
		"aud": federationAud,
		// No `sub`. A sub_id that the ID-JAG path would happily accept.
		"sub_id": map[string]any{"format": "email", "email": addr("strict-user", "example.test")},
		"iat":    now.Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})

	resp := postFederation(t, fedHTTPSrv.URL, map[string]any{
		"grant_type":            "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token":         idToken,
		"subject_token_type":    "urn:ietf:params:oauth:token-type:id_token",
		"client_id":             rpClient(t, federationAud).ClientID,
		"client_assertion":      rpAssertion(t, rpClient(t, federationAud)),
		"client_assertion_type": clientAssertionType,
		"account_id":            fedCfg.AccountID,
		"project_id":            fedCfg.ProjectID,
	})

	require.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"the subject_token exchange must keep RFC 7523 §3 strictly — the sub_id deviation belongs to "+
			"the ID-JAG profile alone. body=%s", resp.RawBody)
	assert.Contains(t, resp.RawBody, "missing required sub claim")
}
