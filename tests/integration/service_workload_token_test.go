// Workload-token service clients (CAP-IDN-038): one of the deployment's own
// services authenticates with the token its cluster signs for it, its
// projected Kubernetes service-account token, instead of a private key. These
// run the real token endpoint, on every grant a service uses.
package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/domain"
)

// The cluster the test control plane "runs in", and the services bound to its
// service accounts (see runTests). Client ids are under the reserved prefix.
const (
	testWorkloadIssuer           = "https://oidc.cluster.test/id/control-plane"
	testWorkloadClient           = "reserved-svc-edge-sync"
	testWorkloadSubject          = "system:serviceaccount:platform:edge-sync"
	testWorkloadSwitchingClient  = "reserved-svc-switching"
	testWorkloadSwitchingSubject = "system:serviceaccount:platform:switching"
	testWorkloadKeyID            = "cluster-sa-1"
	testWorkloadOutsideClient    = "reserved-svc-outside"
	testWorkloadOutsideSubject   = "system:serviceaccount:platform:outside"
	testWorkloadBrokerClient     = "reserved-svc-keyless-broker"
	testWorkloadBrokerSubject    = "system:serviceaccount:platform:keyless-broker"
)

var (
	// testWorkloadKey signs the cluster's service-account tokens;
	// testWorkloadJWKSURL serves its public half.
	testWorkloadKey     *ecdsa.PrivateKey
	testWorkloadJWKSURL string
)

// startTestWorkloadIssuer serves the cluster's JWKS on loopback, as the
// cluster's /openid/v1/jwks does. Called from runTests, before the server
// starts, because the config names the URL.
func startTestWorkloadIssuer() (func(), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := jwk.Import[jwk.Key](&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.KeyIDKey, testWorkloadKeyID); err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.AlgorithmKey, jwa.ES256()); err != nil {
		return nil, err
	}
	set := jwk.NewSet()
	if err := set.AddKey(pub); err != nil {
		return nil, err
	}
	body, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	testWorkloadKey, testWorkloadJWKSURL = key, srv.URL+"/openid/v1/jwks"
	return srv.Close, nil
}

// saToken is a projected service-account token for sub: what the kubelet
// writes into the pod, ten minutes long, audience ZeroID's token endpoint.
// mutate edits the claims before signing; key nil signs with the cluster's.
func saToken(t *testing.T, sub string, mutate func(map[string]any), key *ecdsa.PrivateKey) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss": testWorkloadIssuer,
		"sub": sub,
		"aud": []string{testIssuer}, // the issuer, as RFC 7523bis asks
		"iat": now.Add(-30 * time.Second),
		"nbf": now.Add(-30 * time.Second),
		"exp": now.Add(570 * time.Second),
		"jti": uid("sa-jti"),
		"kubernetes.io": map[string]any{
			"namespace":      "platform",
			"serviceaccount": map[string]any{"name": "edge-sync", "uid": "1b6d6e2c"},
		},
	}
	if mutate != nil {
		mutate(claims)
	}
	tok := jwt.New()
	for k, v := range claims {
		if v != nil {
			require.NoError(t, tok.Set(k, v))
		}
	}
	if key == nil {
		key = testWorkloadKey
	}
	hdr := jws.NewHeaders()
	require.NoError(t, hdr.Set(jws.KeyIDKey, testWorkloadKeyID))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(hdr)))
	require.NoError(t, err)
	return string(signed)
}

// workloadService seeds (once) a service that authenticates with its
// service-account token: a service identity and a workload_token client.
func workloadService(t *testing.T) *domain.Identity {
	t.Helper()
	svcClientsMu.Lock()
	defer svcClientsMu.Unlock()
	if c, ok := svcClients[testWorkloadClient]; ok {
		return c.identity
	}
	ctx := context.Background()
	identity, err := testZeroIDServer.EnsureServiceIdentity(ctx, zeroid.ServiceIdentityConfig{
		AccountID: testServiceAccount, ProjectID: testServiceProject, ExternalID: testWorkloadClient, OwnerUserID: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, testZeroIDServer.EnsureClient(ctx, zeroid.OAuthClientConfig{
		ClientID:                testWorkloadClient,
		Name:                    testWorkloadClient,
		TokenEndpointAuthMethod: zeroid.ClientAuthMethodWorkloadToken,
		GrantTypes:              []string{assertedGrant, tokenExchangeGrant, "client_credentials"},
		Scopes:                  []string{"svc:call"},
		IdentityID:              identity.ID,
	}))
	svcClients[testWorkloadClient] = svcClient{id: testWorkloadClient, identity: identity}
	return identity
}

// withSAToken authenticates body as the workload client with token.
func withSAToken(body map[string]any, token string) map[string]any {
	body["client_id"] = testWorkloadClient
	body["client_assertion"] = token
	body["client_assertion_type"] = clientAssertionType
	return body
}

func TestWorkloadTokenClient_Grants(t *testing.T) {
	identity := workloadService(t)
	// One token, reused across every mint below, as the kubelet's is.
	token := saToken(t, testWorkloadSubject, nil, nil)

	t.Run("asserted-tenant, once per tenant, with one token", func(t *testing.T) {
		for i := range 3 {
			tn := newTenant(t, "")
			code, got := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
				"grant_type": assertedGrant, "account_id": tn.account, "project_id": tn.project, "resource": receiverResource,
			}, token), nil)
			require.Equal(t, http.StatusOK, code, "mint %d: %v", i+1, got)
			claims := decodeJWTPayload(t, got["access_token"].(string))
			assert.Equal(t, tn.account, claims["account_id"])
			assert.Equal(t, "asserted", claims["tenant_source"])
			assert.Equal(t, testWorkloadClient, claims["client_id"])
			assert.Equal(t, identity.WIMSEURI, claims["sub"])
			act := claims["act"].(map[string]any)
			assert.Equal(t, identity.WIMSEURI, act["sub"])
			assert.Equal(t, testWorkloadClient, act["client_id"])
			assert.LessOrEqual(t, lifetime(t, claims), 5*time.Minute)
		}
	})

	t.Run("client_credentials into the service tenant", func(t *testing.T) {
		code, got := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
			"grant_type": "client_credentials", "resource": receiverResource,
		}, token), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		claims := decodeJWTPayload(t, got["access_token"].(string))
		assert.Equal(t, testServiceAccount, claims["account_id"])
		assert.Equal(t, testWorkloadClient, claims["client_id"])
	})

	t.Run("the token endpoint as audience is accepted too", func(t *testing.T) {
		tok := saToken(t, testWorkloadSubject, func(c map[string]any) { c["aud"] = []string{testIssuer + "/oauth2/token"} }, nil)
		code, got := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
			"grant_type": "client_credentials", "resource": receiverResource,
		}, tok), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
	})

	t.Run("introspection accepts the token as client authentication", func(t *testing.T) {
		code, minted := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
			"grant_type": "client_credentials", "resource": receiverResource,
		}, token), nil)
		require.Equal(t, http.StatusOK, code, "%v", minted)
		code, got := postStatus(t, "/oauth2/token/introspect", withSAToken(map[string]any{
			"token": minted["access_token"],
		}, token), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		assert.Equal(t, true, got["active"])

		code, got = postStatus(t, "/oauth2/token/introspect", withSAToken(map[string]any{
			"token": minted["access_token"],
		}, saToken(t, "system:serviceaccount:platform:firehog", nil, nil)), nil)
		assert.Equal(t, http.StatusUnauthorized, code, "another account's token: %v", got)
	})

	t.Run("the service identity cannot enroll a key of its own", func(t *testing.T) {
		// A workload token is good for minutes; a key enrolled with it would
		// never expire. The service tenant is refused before any proof is read.
		code, minted := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
			"grant_type": "client_credentials", "resource": testIssuer,
		}, token), nil)
		require.Equal(t, http.StatusOK, code, "%v", minted)
		code, got := postStatus(t, "/agents/self/public-key", map[string]any{
			"new_public_key_pem": ecPublicKeyPEM(t, generateKey(t)), "new_key_proof": "x.y.z",
		}, map[string]string{"Authorization": "Bearer " + minted["access_token"].(string)})
		assert.Equal(t, http.StatusForbidden, code, "%v", got)
		assert.Contains(t, got["detail"], "service identities")
	})

	t.Run("the on-behalf exchange", func(t *testing.T) {
		user := uid("wt-person")
		subject := brokerSession(t, testAccountID, testProjectID, user, nil)["access_token"].(string)
		code, got := postStatus(t, "/oauth2/token", withSAToken(onBehalf(subject, receiverResource), token), nil)
		require.Equal(t, http.StatusOK, code, "%v", got)
		claims := decodeJWTPayload(t, got["access_token"].(string))
		assert.Equal(t, user, claims["sub"])
		assert.Equal(t, "on_behalf", claims["token_exchange"])
		assert.Equal(t, testWorkloadClient, claims["client_id"])
		act := claims["act"].(map[string]any)
		assert.Equal(t, identity.WIMSEURI, act["sub"])
	})
}

// Everything that is not the cluster's token for this service's account, for
// ZeroID, short-lived, authenticates as nothing.
func TestWorkloadTokenClient_Refusals(t *testing.T) {
	workloadService(t)
	tn := newTenant(t, "")
	other := generateKey(t)
	asserted := func() map[string]any {
		return map[string]any{"grant_type": assertedGrant, "account_id": tn.account, "project_id": tn.project, "resource": receiverResource}
	}

	for name, token := range map[string]string{
		"another service's account":     saToken(t, "system:serviceaccount:platform:firehog", nil, nil),
		"the name in a tenant's ns":     saToken(t, "system:serviceaccount:tenant:edge-sync", nil, nil),
		"another cluster":               saToken(t, testWorkloadSubject, func(c map[string]any) { c["iss"] = "https://oidc.other.test/id/x" }, nil),
		"a key the cluster lacks":       saToken(t, testWorkloadSubject, nil, other),
		"the API server's audience":     saToken(t, testWorkloadSubject, func(c map[string]any) { c["aud"] = []string{"https://kubernetes.default.svc"} }, nil),
		"two audiences":                 saToken(t, testWorkloadSubject, func(c map[string]any) { c["aud"] = []string{testIssuer, "https://kubernetes.default.svc"} }, nil),
		"a one-hour token":              saToken(t, testWorkloadSubject, func(c map[string]any) { c["exp"] = time.Now().Add(time.Hour) }, nil),
		"an expired token":              saToken(t, testWorkloadSubject, func(c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute) }, nil),
		"a self-signed private_key_jwt": clientAssertionFor(t, other, testWorkloadClient),
	} {
		t.Run(name, func(t *testing.T) {
			code, got := postStatus(t, "/oauth2/token", withSAToken(asserted(), token), nil)
			assert.Equal(t, http.StatusUnauthorized, code, "%v", got)
			assert.Equal(t, "invalid_client", got["error"], "%v", got)
			assert.Empty(t, got["access_token"])
		})
	}

	t.Run("no client authentication", func(t *testing.T) {
		body := asserted()
		body["client_id"] = testWorkloadClient
		code, got := postStatus(t, "/oauth2/token", body, nil)
		assert.Equal(t, http.StatusUnauthorized, code, "%v", got)
		assert.Empty(t, got["access_token"])
	})

	t.Run("client_id omitted: the token's iss names no client", func(t *testing.T) {
		body := asserted()
		body["client_assertion"] = saToken(t, testWorkloadSubject, nil, nil)
		body["client_assertion_type"] = clientAssertionType
		code, got := postStatus(t, "/oauth2/token", body, nil)
		assert.Equal(t, http.StatusUnauthorized, code, "%v", got)
		assert.Empty(t, got["access_token"])
	})
}

// No tenant-facing registration can create a client that authenticates with
// the deployment's own cluster.
func TestWorkloadTokenClient_RegistrationIsSeedOnly(t *testing.T) {
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":                  uid("wt-squat"),
		"name":                       "squat",
		"token_endpoint_auth_method": zeroid.ClientAuthMethodWorkloadToken,
		"grant_types":                []string{"client_credentials"},
	}, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	// Dynamic registration refuses it too (validateDCRSubmittedFields, unit-tested).
}

// A service moving from a key to its cluster's token: the seed drops the key
// set, the old key stops authenticating, and the token starts.
func TestWorkloadTokenClient_SwitchFromAKey(t *testing.T) {
	ctx := context.Background()
	identity, err := testZeroIDServer.EnsureServiceIdentity(ctx, zeroid.ServiceIdentityConfig{
		AccountID: testServiceAccount, ProjectID: testServiceProject, ExternalID: testWorkloadSwitchingClient, OwnerUserID: "operator",
	})
	require.NoError(t, err)
	key := generateKey(t)
	jwks, err := json.Marshal(clientJWKS(t, key))
	require.NoError(t, err)
	seed := zeroid.OAuthClientConfig{
		ClientID: testWorkloadSwitchingClient, Name: testWorkloadSwitchingClient,
		TokenEndpointAuthMethod: "private_key_jwt", JWKS: jwks,
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"svc:call"}, IdentityID: identity.ID,
	}
	require.NoError(t, testZeroIDServer.EnsureClient(ctx, seed))
	mint := func(assertion string) (int, map[string]any) {
		return postStatus(t, "/oauth2/token", map[string]any{
			"grant_type": "client_credentials", "resource": receiverResource,
			"client_id": testWorkloadSwitchingClient, "client_assertion": assertion, "client_assertion_type": clientAssertionType,
		}, nil)
	}
	code, got := mint(clientAssertionFor(t, key, testWorkloadSwitchingClient))
	require.Equal(t, http.StatusOK, code, "the key works before the switch: %v", got)

	seed.TokenEndpointAuthMethod, seed.JWKS = zeroid.ClientAuthMethodWorkloadToken, nil
	require.NoError(t, testZeroIDServer.EnsureClient(ctx, seed))

	var stored struct {
		Method string          `bun:"token_endpoint_auth_method"`
		JWKS   json.RawMessage `bun:"jwks"`
	}
	require.NoError(t, testDB.NewSelect().Table("oauth_clients").Column("token_endpoint_auth_method", "jwks").
		Where("client_id = ?", testWorkloadSwitchingClient).Scan(ctx, &stored))
	assert.Equal(t, zeroid.ClientAuthMethodWorkloadToken, stored.Method)
	assert.True(t, len(stored.JWKS) == 0 || string(stored.JWKS) == "null", "the old key set is gone: %s", stored.JWKS)

	code, got = mint(clientAssertionFor(t, key, testWorkloadSwitchingClient))
	assert.Equal(t, http.StatusUnauthorized, code, "the old key no longer authenticates: %v", got)

	code, got = mint(saToken(t, testWorkloadSwitchingSubject, nil, nil))
	assert.Equal(t, http.StatusOK, code, "the cluster's token does: %v", got)
}

// An account that adds the deployment's own cluster as its workload issuer
// does not capture the deployment's services: a reserved client id is never
// routed to the federated agent path.
func TestWorkloadTokenClient_ATenantRowForTheClusterCapturesNothing(t *testing.T) {
	// The cluster as a discoverable https issuer, signing with the same key,
	// so a tenant can add it as a workload issuer row.
	jwksBody := workloadJWKSBody(t)
	mux := http.NewServeMux()
	cluster := httptest.NewTLSServer(mux)
	t.Cleanup(cluster.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": cluster.URL, "jwks_uri": cluster.URL + "/openid/v1/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/openid/v1/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	})
	issuer := cluster.URL

	f := newDBFederationWith(t, func(cfg *zeroid.Config) {
		cfg.ServiceTokens = zeroid.ServiceTokensConfig{
			AccountID: testServiceAccount, ProjectID: testServiceProject,
			// The platform fetches the same keys over the loopback fixture.
			WorkloadIssuer: zeroid.ServiceWorkloadIssuerConfig{
				Issuer: issuer, JWKSURI: testWorkloadJWKSURL, AllowPrivateEndpoints: true,
			},
			WorkloadClients: map[string]string{testWorkloadClient: testWorkloadSubject},
		}
	})
	ctx := context.Background()
	identity, err := f.srv.EnsureServiceIdentity(ctx, zeroid.ServiceIdentityConfig{
		AccountID: testServiceAccount, ProjectID: testServiceProject, ExternalID: testWorkloadClient, OwnerUserID: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, f.srv.EnsureClient(ctx, zeroid.OAuthClientConfig{
		ClientID: testWorkloadClient, Name: testWorkloadClient,
		TokenEndpointAuthMethod: zeroid.ClientAuthMethodWorkloadToken,
		GrantTypes:              []string{"client_credentials"}, Scopes: []string{"svc:call"}, IdentityID: identity.ID,
	}))

	token := saToken(t, testWorkloadSubject, func(c map[string]any) {
		c["iss"] = issuer
		c["aud"] = []string{federationIssuer + "/oauth2/token"}
	}, nil)
	mint := func() (int, map[string]any) {
		return callJSON(t, f.http.URL, http.MethodPost, "/oauth2/token", withSAToken(map[string]any{
			"grant_type": "client_credentials", "resource": receiverResource,
		}, token), nil)
	}
	code, got := mint()
	require.Equal(t, http.StatusOK, code, "before any tenant row: %v", got)

	tn := newTITenant(t)
	status, body := f.call(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "squat", "issuer": issuer, "audiences": []string{federationIssuer},
	}, tn.headers)
	require.Equal(t, http.StatusCreated, status, "a tenant may add any issuer: %v", body)

	code, got = mint()
	require.Equal(t, http.StatusOK, code, "the service still authenticates as itself: %v", got)
	assert.Equal(t, testWorkloadClient, decodeJWTPayload(t, got["access_token"].(string))["client_id"])
}

// workloadJWKSBody is the cluster's public key set.
func workloadJWKSBody(t *testing.T) []byte {
	t.Helper()
	pub, err := jwk.Import[jwk.Key](&testWorkloadKey.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, testWorkloadKeyID))
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256()))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	body, err := json.Marshal(set)
	require.NoError(t, err)
	return body
}

// A workload_token client linked to an identity outside the service tenant
// mints nothing: its token is only ever a service's.
func TestWorkloadTokenClient_OnlyMintsForAServiceIdentity(t *testing.T) {
	ctx := context.Background()
	tn := newTenant(t, "")
	const id = testWorkloadOutsideClient
	identity, err := testZeroIDServer.EnsureServiceIdentity(ctx, zeroid.ServiceIdentityConfig{
		AccountID: tn.account, ProjectID: tn.project, ExternalID: id, OwnerUserID: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, testZeroIDServer.EnsureClient(ctx, zeroid.OAuthClientConfig{
		ClientID: id, Name: id, TokenEndpointAuthMethod: zeroid.ClientAuthMethodWorkloadToken,
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"svc:call"}, IdentityID: identity.ID,
	}))

	code, got := postStatus(t, "/oauth2/token", map[string]any{
		"grant_type": "client_credentials", "client_id": id,
		"client_assertion": saToken(t, testWorkloadOutsideSubject, nil, nil), "client_assertion_type": clientAssertionType,
	}, nil)
	requireSvcRefused(t, http.StatusBadRequest, "unauthorized_client", got, code)
}

// A token issued to a workload_token client cannot enroll a key even while
// service tokens are reconfigured and its tenant no longer reads as the
// service tenant: the refusal keys on the client.
func TestWorkloadTokenClient_SelfKeyRefusedAcrossReconfiguration(t *testing.T) {
	workloadService(t)
	code, minted := postStatus(t, "/oauth2/token", withSAToken(map[string]any{
		"grant_type": "client_credentials", "resource": testIssuer,
	}, saToken(t, testWorkloadSubject, nil, nil)), nil)
	require.Equal(t, http.StatusOK, code, "%v", minted)

	testZeroIDServer.SetServiceTokens(zeroid.ServiceTokensConfig{})
	t.Cleanup(func() { testZeroIDServer.SetServiceTokens(testServiceTokens) })

	code, got := postStatus(t, "/agents/self/public-key", map[string]any{
		"new_public_key_pem": ecPublicKeyPEM(t, generateKey(t)), "new_key_proof": "x.y.z",
	}, map[string]string{"Authorization": "Bearer " + minted["access_token"].(string)})
	assert.Equal(t, http.StatusForbidden, code, "%v", got)
	assert.Contains(t, got["detail"], "service identities")
}

// A keyless session broker starts a person's session but never mints a
// refresh token, which would outlive its workload token by hours.
func TestWorkloadTokenClient_BrokerGetsNoRefreshToken(t *testing.T) {
	ctx := context.Background()
	identity, err := testZeroIDServer.EnsureServiceIdentity(ctx, zeroid.ServiceIdentityConfig{
		AccountID: testServiceAccount, ProjectID: testServiceProject, ExternalID: testWorkloadBrokerClient, OwnerUserID: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, testZeroIDServer.EnsureClient(ctx, zeroid.OAuthClientConfig{
		ClientID: testWorkloadBrokerClient, Name: testWorkloadBrokerClient,
		TokenEndpointAuthMethod: zeroid.ClientAuthMethodWorkloadToken,
		GrantTypes:              []string{tokenExchangeGrant, "client_credentials"}, Scopes: []string{"svc:call"},
		IdentityID: identity.ID,
	}))
	session := func(refresh bool) (int, map[string]any) {
		body := map[string]any{
			"grant_type": testUserSessionResourceGrant, "account_id": testAccountID, "project_id": testProjectID,
			"user_id": uid("wt-broker"), "client_id": testWorkloadBrokerClient,
			"client_assertion":      saToken(t, testWorkloadBrokerSubject, nil, nil),
			"client_assertion_type": clientAssertionType,
		}
		if refresh {
			body["audience"], body["issue_refresh_token"] = "codeoid", true
		}
		return postStatus(t, "/oauth2/token", body, nil)
	}

	code, got := session(false)
	require.Equal(t, http.StatusOK, code, "a keyless broker starts a session: %v", got)
	assert.Equal(t, testWorkloadBrokerClient, decodeJWTPayload(t, got["access_token"].(string))["trusted_by"])

	code, got = session(true)
	requireSvcRefused(t, http.StatusBadRequest, "invalid_request", got, code)
	assert.Empty(t, got["refresh_token"])
}
