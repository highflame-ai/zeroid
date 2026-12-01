package integration_test

// Federated client assertions (ADR 0042 D8, path P2): an agent authenticates
// on client_credentials with a token its workload issuer signed for it (here
// a Kubernetes service account token from the mock IdP), resolved to its
// identity through a binding, with no secret and no registered client.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/mockidp"
)

type workloadFed struct {
	f      *dbFederation
	tn     tiTenant
	rowID  string
	agent  string // identity id
	wimse  string
	sub    string // the service account the binding maps
	policy string
}

func newWorkloadFed(t *testing.T) *workloadFed {
	t.Helper()
	w := &workloadFed{f: newDBFederation(t), tn: newTITenant(t)}
	w.policy = createRichCredentialPolicy(t, map[string]any{
		"name":                uid("wl-policy"),
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"tools:read"},
		"max_ttl_seconds":     3600,
	}, w.tn.headers)
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":          uid("wl-agent"),
		"identity_type":        "agent",
		"trust_level":          "unverified",
		"owner_user_id":        "user-test-owner",
		"credential_policy_id": w.policy,
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	got := decode(t, resp)
	_ = resp.Body.Close()
	w.agent, w.wimse = got["id"].(string), got["wimse_uri"].(string)

	status, body := w.f.call(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "Mock cluster", "issuer": w.f.idp.K8sIssuer(),
		"audiences": []string{federationIssuer},
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, status, "create workload row: %v", body)
	w.rowID = body["id"].(string)

	w.sub = "system:serviceaccount:agents:" + uid("sa")
	status, body = w.f.bind(t, w.tn, w.rowID, w.sub, w.agent, false)
	require.Equal(t, http.StatusCreated, status, "bind: %v", body)
	require.Equal(t, true, body["enabled"])
	return w
}

// assertion mints a service account token for w.sub, aud = ZeroID, with a
// fresh jti, then applies overrides.
func (w *workloadFed) assertion(t *testing.T, overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{"sub": w.sub, "aud": federationIssuer, "jti": uid("jti")}
	for k, v := range overrides {
		claims[k] = v
	}
	return w.f.mint(t, mockidp.ProfileK8sServiceAccount, claims)
}

func (w *workloadFed) clientCredentials(t *testing.T, assertion string, extra map[string]any) tokenResponse {
	t.Helper()
	return postFederation(t, w.f.http.URL, merged(map[string]any{
		"grant_type":            "client_credentials",
		"scope":                 "tools:read",
		"client_assertion":      assertion,
		"client_assertion_type": clientAssertionType,
	}, extra))
}

func TestFederatedClientAssertion(t *testing.T) {
	w := newWorkloadFed(t)

	t.Run("mints a token for the bound agent, with no secret and no registered client", func(t *testing.T) {
		resp := w.clientCredentials(t, w.assertion(t, nil), nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, w.wimse, claims["sub"], "the token is the bound agent's")
		// The client is the (issuer, subject) pair: a Kubernetes subject
		// repeats across clusters, and any tenant can bind any subject string.
		assert.Equal(t, w.f.idp.K8sIssuer()+"#"+w.sub, claims["client_id"])
		assert.Equal(t, "client_credentials", claims["grant_type"])
		assert.Equal(t, "federated_assertion", claims["client_auth"])
		assert.Equal(t, w.tn.account, claims["account_id"], "the tenant comes from the binding (D5)")
		assert.Equal(t, w.tn.project, claims["project_id"])
	})

	t.Run("a client_id equal to the sub or to <iss>#<sub> is accepted", func(t *testing.T) {
		for _, id := range []string{w.sub, w.f.idp.K8sIssuer() + "#" + w.sub} {
			resp := w.clientCredentials(t, w.assertion(t, nil), map[string]any{"client_id": id})
			assert.Equal(t, http.StatusOK, resp.StatusCode, "client_id %q: %s", id, resp.RawBody)
		}
	})

	t.Run("an aud naming this server's token endpoint is accepted", func(t *testing.T) {
		// The row lists only the issuer. The token endpoint names the same server
		// (RFC 7523 §3), so the row accepts it without listing it: some platforms
		// always put the token endpoint in aud and ignore the requested audience.
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": federationIssuer + "/oauth2/token"}), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	})

	t.Run("a row that lists only the token endpoint accepts the issuer", func(t *testing.T) {
		status, _ := w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
			map[string]any{"audiences": []string{federationIssuer + "/oauth2/token"}}, w.tn.headers)
		require.Equal(t, http.StatusOK, status)
		t.Cleanup(func() {
			_, _ = w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
				map[string]any{"audiences": []string{federationIssuer}}, w.tn.headers)
		})
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": federationIssuer}), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	})

	t.Run("the replay key names the subject, not the jti alone", func(t *testing.T) {
		other := "system:serviceaccount:agents:" + uid("sa")
		status, body := w.f.bind(t, w.tn, w.rowID, other, w.agent, false)
		require.Equal(t, http.StatusCreated, status, "bind: %v", body)
		jti := uid("jti")
		for _, sub := range []string{w.sub, other} {
			resp := w.clientCredentials(t, w.assertion(t, map[string]any{"sub": sub, "jti": jti}), nil)
			assert.Equal(t, http.StatusOK, resp.StatusCode, "jti %q under %q: %s", jti, sub, resp.RawBody)
		}
	})

	t.Run("a registered private_key_jwt client still takes the registered path", func(t *testing.T) {
		// Its assertion's iss is its own client_id, which names no workload
		// row, so the workload row on this server must not catch it.
		clientID := uid("pkjwt-cc")
		key := generateKey(t)
		reg := post(t, adminPath("/oauth/clients"), map[string]any{
			"client_id":                  clientID,
			"name":                       clientID,
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       clientJWKS(t, key),
			"grant_types":                []string{"client_credentials"},
			"scopes":                     []string{"tools:read"},
			"identity_id":                w.agent,
		}, w.tn.headers)
		require.Equal(t, http.StatusCreated, reg.StatusCode)
		_ = reg.Body.Close()
		resp := postFederation(t, w.f.http.URL, merged(map[string]any{
			"grant_type": "client_credentials", "scope": "tools:read",
		}, clientCreds(t, clientID, key)))
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, clientID, claims["client_id"])
		assert.Nil(t, claims["client_auth"])
	})

	t.Run("claim constraints the assertion does not meet get the generic refusal", func(t *testing.T) {
		status, body := w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
			map[string]any{"claim_constraints": map[string][]string{"team": {"payments"}}}, w.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		t.Cleanup(func() {
			_, _ = w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
				map[string]any{"claim_constraints": map[string][]string{}}, w.tn.headers)
		})
		resp := w.clientCredentials(t, w.assertion(t, nil), nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "invalid client credentials")
		assert.NotContains(t, resp.RawBody, "constraint")
		resp = w.clientCredentials(t, w.assertion(t, map[string]any{"team": "payments"}), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "an assertion that meets them: %s", resp.RawBody)
	})

	t.Run("the agent cannot revoke its own token: there is no client to authenticate as", func(t *testing.T) {
		token := w.clientCredentials(t, w.assertion(t, nil), nil).AccessToken
		require.NotEmpty(t, token)
		call := func(path string, body map[string]any) (int, map[string]any) {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			resp, err := http.Post(w.f.http.URL+path, "application/json", bytes.NewReader(b))
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			return resp.StatusCode, out
		}
		for name, auth := range map[string]map[string]any{
			"a federated assertion": {"client_assertion": w.assertion(t, nil), "client_assertion_type": clientAssertionType},
			"<iss>#<sub>":           {"client_id": w.f.idp.K8sIssuer() + "#" + w.sub},
			// This server requires authentication on token inspection, as
			// production always does.
			"no client authentication": {},
		} {
			status, body := call("/oauth2/token/revoke", merged(map[string]any{"token": token}, auth))
			assert.Equal(t, http.StatusUnauthorized, status, "%s: %v", name, body)
			assert.Equal(t, "invalid_client", body["error"], name)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		replayed := w.assertion(t, nil)
		require.Equal(t, http.StatusOK, w.clientCredentials(t, replayed, nil).StatusCode)

		// A token with no jti (a Google service-account ID token carries
		// none) is single use by its signed claims.
		noJTI := w.assertion(t, map[string]any{"jti": nil})
		require.Equal(t, http.StatusOK, w.clientCredentials(t, noJTI, nil).StatusCode, "a token with no jti is accepted once")
		again := w.clientCredentials(t, noJTI, nil)
		assert.Equal(t, http.StatusUnauthorized, again.StatusCode, "and refused as a replay after")
		// The same claims under another spelling of the signature (its last
		// base64url character's spare bits), which verifies as well: still
		// the same token, so still a replay.
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		last := noJTI[len(noJTI)-1]
		respelled := noJTI[:len(noJTI)-1] + string(alphabet[strings.IndexByte(alphabet, last)^1])
		require.NotEqual(t, noJTI, respelled)
		variant := w.clientCredentials(t, respelled, nil)
		assert.Equal(t, http.StatusUnauthorized, variant.StatusCode, "a respelled token is the same token")
		assert.Contains(t, variant.RawBody, "replay")

		cases := []struct {
			name      string
			assertion string
			extra     map[string]any
			code      string
			contains  string
		}{
			{"a replayed assertion", replayed, nil, "invalid_client", "replay"},
			{"several audiences", w.assertion(t, map[string]any{"aud": []string{federationIssuer, "https://elsewhere.example"}}), nil, "invalid_client", "exactly one audience"},
			{"an audience the row does not trust", w.assertion(t, map[string]any{"aud": "https://elsewhere.example"}), nil, "invalid_client", "invalid client credentials"},
			{"a client_id that is not the sub", w.assertion(t, nil), map[string]any{"client_id": "someone-else"}, "invalid_client", "client_id"},
			{"a subject with no binding", w.assertion(t, map[string]any{"sub": "system:serviceaccount:agents:unbound"}), nil, "invalid_grant", "no enabled binding"},
			{"another tenant named in the request", w.assertion(t, nil), map[string]any{"account_id": uid("other"), "project_id": "p"}, "invalid_grant", "tenant"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := w.clientCredentials(t, tc.assertion, tc.extra)
				requireRefused(t, resp, tc.code)
				assert.Contains(t, resp.RawBody, tc.contains)
			})
		}
	})

	t.Run("the jti is spent before the binding is read", func(t *testing.T) {
		unbound := w.assertion(t, map[string]any{"sub": "system:serviceaccount:agents:" + uid("unbound")})
		requireRefused(t, w.clientCredentials(t, unbound, nil), "invalid_grant")
		resp := w.clientCredentials(t, unbound, nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "replay")
	})

	t.Run("lifetime is capped by the row's max token age, not by time left", func(t *testing.T) {
		mint := func(ttl int) string {
			tok, _, err := w.f.idp.Mint(mockidp.MintRequest{
				Profile: mockidp.ProfileK8sServiceAccount, TTLSeconds: ttl,
				Claims: map[string]any{"sub": w.sub, "aud": federationIssuer, "jti": uid("jti")},
			})
			require.NoError(t, err)
			return tok
		}
		// The Kubernetes TokenRequest API issues nothing shorter than 600 s.
		resp := w.clientCredentials(t, mint(600), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "a fresh 600 s service account token: %s", resp.RawBody)
		resp = w.clientCredentials(t, mint(1200), nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "lifetime")
	})

	t.Run("an audience the row lists but that is not this server", func(t *testing.T) {
		const broad = "https://kubernetes.default.svc"
		status, _ := w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
			map[string]any{"audiences": []string{federationIssuer, broad}}, w.tn.headers)
		require.Equal(t, http.StatusOK, status)
		t.Cleanup(func() {
			_, _ = w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID,
				map[string]any{"audiences": []string{federationIssuer}}, w.tn.headers)
		})
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": broad}), nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "this server's issuer or token endpoint")
	})

	// Until the signature verifies, every refusal is the one an unknown client
	// gets: an unsigned probe learns nothing about which issuers, claims or
	// rows this server trusts.
	requireGeneric := func(t *testing.T, resp tokenResponse) {
		t.Helper()
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "invalid client credentials")
	}

	t.Run("a signature from another issuer's key", func(t *testing.T) {
		forged, _, err := w.f.idp.Mint(mockidp.MintRequest{
			Profile: mockidp.ProfileEntraAppOnly,
			Claims:  map[string]any{"iss": w.f.idp.K8sIssuer(), "sub": w.sub, "aud": federationIssuer, "jti": uid("jti")},
		})
		require.NoError(t, err)
		requireGeneric(t, w.clientCredentials(t, forged, nil))
	})

	t.Run("an unsigned probe", func(t *testing.T) {
		payload, err := json.Marshal(map[string]any{"iss": w.f.idp.K8sIssuer(), "sub": w.sub, "aud": federationIssuer,
			"jti": uid("jti"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		require.NoError(t, err)
		probe := craftUnsignedJWT("none", string(payload))
		resp := w.clientCredentials(t, probe, nil)
		requireGeneric(t, resp)
		assert.NotContains(t, resp.RawBody, "alg")
	})

	t.Run("a client_secret alongside the assertion", func(t *testing.T) {
		requireGeneric(t, w.clientCredentials(t, w.assertion(t, nil), map[string]any{"client_secret": "s3cret"}))
	})

	t.Run("not yet valid", func(t *testing.T) {
		future := time.Now().Add(10 * time.Minute).Unix()
		requireRefused(t, w.clientCredentials(t, w.assertion(t, map[string]any{"nbf": future}), nil), "invalid_client")
	})

	t.Run("no iat", func(t *testing.T) {
		requireGeneric(t, w.clientCredentials(t, w.assertion(t, map[string]any{"iat": nil}), nil))
	})

	t.Run("the wrong client_assertion_type", func(t *testing.T) {
		requireGeneric(t, w.clientCredentials(t, w.assertion(t, nil), map[string]any{"client_assertion_type": "urn:example:other"}))
	})

	t.Run("an agent that is not adopted gets nothing, and the refusal names its state", func(t *testing.T) {
		discovered := w.tn.discoveredAgent(t)
		sub := "system:serviceaccount:agents:" + uid("unadopted")
		status, body := w.f.bind(t, w.tn, w.rowID, sub, discovered, false)
		require.Equal(t, http.StatusCreated, status, "%v", body)
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"sub": sub}), nil)
		requireRefused(t, resp, "invalid_grant")
		assert.Contains(t, resp.RawBody, "discovered")
	})

	t.Run("a disabled issuer row authenticates no one", func(t *testing.T) {
		status, _ := w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID, map[string]any{"enabled": false}, w.tn.headers)
		require.Equal(t, http.StatusOK, status)
		t.Cleanup(func() {
			_, _ = w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID, map[string]any{"enabled": true}, w.tn.headers)
		})
		resp := w.clientCredentials(t, w.assertion(t, nil), nil)
		requireRefused(t, resp, "invalid_client")
		// The assertion is not verified yet, so the refusal says nothing about
		// which issuers this server trusts.
		assert.Contains(t, resp.RawBody, "invalid client credentials")
		assert.NotContains(t, resp.RawBody, "disabled")
	})
}

// A token minted from a federated client assertion is held by whatever runs
// the agent's credential provider, so it cannot enroll a durable key on an
// agent that was meant to hold no secret.
// A federated token lives 15 minutes (ADR 0042 D9), however long the
// identity's policy would allow, and no longer than a stricter policy allows.
func TestFederatedClientAssertion_TokenLifetime(t *testing.T) {
	lifetime := func(t *testing.T, resp tokenResponse) float64 {
		t.Helper()
		require.Equal(t, http.StatusOK, resp.StatusCode, resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)

		return claims["exp"].(float64) - claims["iat"].(float64)
	}

	w := newWorkloadFed(t) // policy max_ttl_seconds 3600
	assert.InDelta(t, 900, lifetime(t, w.clientCredentials(t, w.assertion(t, nil), nil)), 1,
		"15 minutes, not the policy's hour")

	resp := doRequest(t, http.MethodPatch, adminPath("/credential-policies/"+w.policy),
		map[string]any{"max_ttl_seconds": 300}, w.tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	assert.InDelta(t, 300, lifetime(t, w.clientCredentials(t, w.assertion(t, nil), nil)), 1,
		"a stricter policy shortens it instead of refusing the mint")
}

// An agent with no scope limit (no allowed_scopes on its identity or its
// credential policy, as on the tenant default policy) is refused, whatever it
// asks for, rather than granted the scopes it names (highflame-authn#317).
func TestFederatedClientAssertion_NoScopeLimitIsRefused(t *testing.T) {
	w := newWorkloadFed(t)

	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":   uid("wl-agent-default"),
		"identity_type": "agent",
		"trust_level":   "unverified",
		"owner_user_id": "user-test-owner",
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	got := decode(t, resp)
	_ = resp.Body.Close()

	sub := "system:serviceaccount:agents:" + uid("dflt")
	status, body := w.f.bind(t, w.tn, w.rowID, sub, got["id"].(string), false)
	require.Equal(t, http.StatusCreated, status, "%v", body)

	for _, scope := range []string{"nhi:manage credentials:manage anything", ""} {
		tr := w.clientCredentials(t, w.assertion(t, map[string]any{"sub": sub}), map[string]any{"scope": scope})
		assert.Equal(t, http.StatusBadRequest, tr.StatusCode, "scope %q: %s", scope, tr.RawBody)
		assert.Equal(t, "invalid_scope", tr.Error, "scope %q", scope)
		assert.Empty(t, tr.AccessToken, "scope %q", scope)
	}

	// An agent whose policy sets a limit still gets a token within it.
	ok := w.clientCredentials(t, w.assertion(t, nil), nil)
	require.Equal(t, http.StatusOK, ok.StatusCode, ok.RawBody)
	assert.Equal(t, []any{"tools:read"}, decodeJWTPayload(t, ok.AccessToken)["scopes"])
}

// With token.scope_rules=enforce, rules A and B bound an agent with no scope
// limit instead of the refusal above: a request that names no scope is issued
// an identity-only token, and shadow mode records that change as rule A. A
// named scope stays refused in every mode, as rule B refuses a scope nothing
// lists. Off and shadow answer as before.
func TestFederatedClientAssertion_NoScopeLimitUnderScopeRules(t *testing.T) {
	w := newWorkloadFed(t)

	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":   uid("wl-agent-norules"),
		"identity_type": "agent",
		"trust_level":   "unverified",
		"owner_user_id": "user-test-owner",
	}, w.tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	got := decode(t, resp)
	_ = resp.Body.Close()

	sub := "system:serviceaccount:agents:" + uid("norules")
	status, body := w.f.bind(t, w.tn, w.rowID, sub, got["id"].(string), false)
	require.Equal(t, http.StatusCreated, status, "%v", body)

	request := func(scope string) func(t *testing.T) map[string]any {
		return func(t *testing.T) map[string]any {
			req := map[string]any{
				"grant_type":            "client_credentials",
				"client_assertion":      w.assertion(t, map[string]any{"sub": sub}),
				"client_assertion_type": clientAssertionType,
			}
			if scope != "" {
				req["scope"] = scope
			}
			return federationOutcome(t, w.f.http.URL, req)
		}
	}

	t.Run("a request that names no scope is issued none in enforce", func(t *testing.T) {
		run := runModes(t, w.f.srv, request(""))
		require.Equal(t, http.StatusBadRequest, run.today["status"])
		assert.Equal(t, "invalid_scope", run.today["error"], "precondition: today it is refused")

		requireNoScopes(t, run.enforced)
		claims := run.enforced["access_token.claims"].(map[string]any)
		assert.Equal(t, got["wimse_uri"], claims["sub"], "the token is the agent's")

		shadow := scopeRuleLine(t, run.shadowRecords)
		assert.Equal(t, "shadow", shadow["mode"])
		assert.Equal(t, "omitted_request", shadow["rule"])
		line := enforceLine(t, run.records)
		assert.Equal(t, "omitted_request", line["rule"])
		assert.Equal(t, "refused", line["today"])
		assert.Equal(t, "invalid_scope", line["today_code"])
		assert.Equal(t, "issued", line["would"])
		assert.Equal(t, []any{}, line["would_scopes"])
	})

	t.Run("a named scope stays refused in every mode", func(t *testing.T) {
		run := runModes(t, w.f.srv, request("nhi:manage"))
		require.Equal(t, http.StatusBadRequest, run.today["status"])
		assert.Equal(t, "invalid_scope", run.today["error"])
		require.Equal(t, http.StatusBadRequest, run.enforced["status"], "outcome=%v", run.enforced)
		assert.Equal(t, "invalid_scope", run.enforced["error"])
		assert.NotContains(t, run.enforced, "access_token.claims")
		assert.Empty(t, run.records.lines(t), "already invalid_scope, and named: nothing to change")
	})
}

// A server-side failure after the assertion's jti is spent releases it, so
// retrying the same platform token works (highflame-authn#319). A refusal
// keeps it spent: the retry of a refused assertion is a replay.
func TestFederatedClientAssertion_RetryAfterServerFailure(t *testing.T) {
	w := newWorkloadFed(t)
	ctx := context.Background()

	// Move the policy out of the agent's project, so resolving it fails (500).
	_, err := testDB.ExecContext(ctx, "UPDATE credential_policies SET project_id = project_id || '-moved' WHERE id = ?", w.policy)
	require.NoError(t, err)

	assertion := w.assertion(t, nil)
	first := w.clientCredentials(t, assertion, nil)
	require.GreaterOrEqual(t, first.StatusCode, http.StatusInternalServerError, first.RawBody)

	_, err = testDB.ExecContext(ctx, "UPDATE credential_policies SET project_id = replace(project_id, '-moved', '') WHERE id = ?", w.policy)
	require.NoError(t, err)

	retry := w.clientCredentials(t, assertion, nil)
	require.Equal(t, http.StatusOK, retry.StatusCode, "retry after a 5xx: %s", retry.RawBody)

	again := w.clientCredentials(t, assertion, nil)
	assert.Equal(t, http.StatusUnauthorized, again.StatusCode, "a used assertion is still single use: %s", again.RawBody)

	// A refusal (wrong tenant, 400) keeps the jti spent.
	refused := w.assertion(t, nil)
	r1 := w.clientCredentials(t, refused, map[string]any{"account_id": "acct-other", "project_id": "proj-other"})
	require.Equal(t, http.StatusBadRequest, r1.StatusCode, r1.RawBody)
	r2 := w.clientCredentials(t, refused, nil)
	assert.Equal(t, http.StatusUnauthorized, r2.StatusCode, "a refused assertion stays spent: %s", r2.RawBody)
}

func TestFederatedClientAssertion_TokenCannotEnrollAKey(t *testing.T) {
	w := newWorkloadFed(t)
	resp := w.clientCredentials(t, w.assertion(t, nil), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)

	key := generateKey(t)
	raw, err := json.Marshal(map[string]any{
		"new_public_key_pem": ecPublicKeyPEM(t, key),
		"new_key_proof":      "not-checked-before-the-token",
	})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, w.f.http.URL+"/agents/self/public-key", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	enroll, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = enroll.Body.Close() }()
	body := decode(t, enroll)
	assert.Equal(t, http.StatusForbidden, enroll.StatusCode, "%v", body)
	assert.Contains(t, body["detail"], "federated client assertion")
}

// The replay ledger is keyed on (iss, sub, jti): the same subject and jti
// from two issuers are two assertions, not a replay.
func TestFederatedClientAssertion_ReplayKeyNamesTheIssuer(t *testing.T) {
	a, b := newWorkloadFed(t), newWorkloadFed(t)
	status, body := b.f.bind(t, b.tn, b.rowID, a.sub, b.agent, false)
	require.Equal(t, http.StatusCreated, status, "bind: %v", body)
	jti := uid("jti")
	resp := a.clientCredentials(t, a.assertion(t, map[string]any{"jti": jti}), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	resp = b.clientCredentials(t, b.assertion(t, map[string]any{"sub": a.sub, "jti": jti}), nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the same sub and jti under another issuer: %s", resp.RawBody)
}

// '#' is reserved for federated client ids (<iss>#<sub>), so no registered
// client can carry one, by whichever route it is registered.
func TestRegisteredClientIDCannotContainHash(t *testing.T) {
	t.Run("admin registration", func(t *testing.T) {
		resp := post(t, adminPath("/oauth/clients"), map[string]any{
			"client_id": "https://cluster.example#system:serviceaccount:agents:" + uid("sa"),
			"name":      "lookalike",
		}, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.Contains(t, decode(t, resp)["detail"], "'#'")
	})

	t.Run("a binding's presenting client", func(t *testing.T) {
		f := newDBFederation(t)
		tn := newTITenant(t)
		tid := uid("hash-tid")
		rowID := f.entraRow(t, tn, tid, nil)["id"].(string)
		status, body := f.bind(t, tn, rowID, uid("app")+"#1", tn.agent(t).id, true)
		require.Equal(t, http.StatusBadRequest, status, "%v", body)
		assert.Equal(t, "invalid_request", body["code"])
	})
}
