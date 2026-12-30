package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// The deployment's workload issuer and one service bound to it, as an
// operator configures them for a control plane on Kubernetes.
const (
	wtIssuer  = "https://oidc.cluster.test/id/abc"
	wtClient  = "svc-edge"
	wtSubject = "system:serviceaccount:platform:edge-sync"
)

// wtFixture is a workload issuer serving one ES256 key, and a service
// configured to trust it.
type wtFixture struct {
	key *ecdsa.PrivateKey
	svc *OAuthService
}

func newWTFixture(t *testing.T) *wtFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := jwk.Import[jwk.Key](&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, "cluster-1"))
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256()))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	body, err := json.Marshal(set)
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	s := stService()
	s.SetServiceTokens(ServiceTokenSettings{
		AccountID: "platform", ProjectID: "services",
		WorkloadIssuer: &ServiceWorkloadIssuer{
			Issuer: wtIssuer, JWKSURI: srv.URL, AllowPrivateEndpoints: true,
		},
		WorkloadClients: map[string]string{wtClient: wtSubject},
	})
	t.Cleanup(func() { s.SetServiceTokens(ServiceTokenSettings{}) })
	return &wtFixture{key: key, svc: s}
}

// wtClaims are a projected service-account token's claims: ten minutes, one
// audience naming this server's token endpoint.
func wtClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": wtIssuer,
		"sub": wtSubject,
		"aud": []string{stIssuer + "/oauth2/token"},
		"iat": now.Add(-time.Minute),
		"nbf": now.Add(-time.Minute),
		"exp": now.Add(9 * time.Minute),
		"jti": "kubelet-jti-1",
	}
}

func (f *wtFixture) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return signWith(t, f.key, claims, nil)
}

func signWith(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any, hdr jws.Headers) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if v == nil {
			continue
		}
		require.NoError(t, tok.Set(k, v))
	}
	if hdr == nil {
		hdr = jws.NewHeaders()
	}
	require.NoError(t, hdr.Set(jws.KeyIDKey, "cluster-1"))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(hdr)))
	require.NoError(t, err)
	return string(signed)
}

func seededWorkloadClient() *domain.OAuthClient {
	id := "00000000-0000-0000-0000-0000000000aa"
	return &domain.OAuthClient{
		ClientID: wtClient, TokenEndpointAuthMethod: ClientAuthMethodWorkloadToken,
		RegistrationSource: domain.RegistrationSourceSeed, IdentityID: &id, IsActive: true,
		ClientType: "confidential",
	}
}

func (f *wtFixture) verify(t *testing.T, client *domain.OAuthClient, assertion string) error {
	t.Helper()
	return f.svc.verifyWorkloadTokenClient(context.Background(), client, client.ClientID, assertion, clientAssertionTypeJWTBearer)
}

func requireWorkloadRefused(t *testing.T, err error) {
	t.Helper()
	var oe *OAuthError
	require.True(t, errors.As(err, &oe), "%v", err)
	assert.Equal(t, http.StatusUnauthorized, oe.HTTPStatus)
	assert.Equal(t, oautherror.InvalidClient, oe.Code)
	// Every refusal is the generic one: a probe learns nothing about which
	// issuer, subject or audience the deployment trusts.
	assert.Equal(t, "invalid client credentials", oe.Description)
}

func TestWorkloadTokenClient_Accepts(t *testing.T) {
	f := newWTFixture(t)
	t.Run("the token endpoint as aud", func(t *testing.T) {
		require.NoError(t, f.verify(t, seededWorkloadClient(), f.sign(t, wtClaims())))
	})
	t.Run("the issuer as aud", func(t *testing.T) {
		c := wtClaims()
		c["aud"] = []string{stIssuer}
		require.NoError(t, f.verify(t, seededWorkloadClient(), f.sign(t, c)))
	})
	t.Run("a token with no jti", func(t *testing.T) {
		c := wtClaims()
		c["jti"] = nil
		require.NoError(t, f.verify(t, seededWorkloadClient(), f.sign(t, c)))
	})
}

// The kubelet reuses one token for minutes and a service mints many tokens in
// that time (one per tenant, one per caller), so the token is not spent.
func TestWorkloadTokenClient_IsNotSingleUse(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())
	for i := range 5 {
		require.NoError(t, f.verify(t, seededWorkloadClient(), tok), "use %d", i+1)
	}
}

func TestWorkloadTokenClient_RefusesTheToken(t *testing.T) {
	f := newWTFixture(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cases := map[string]func(c map[string]any) string{
		"another service account": func(c map[string]any) string {
			c["sub"] = "system:serviceaccount:platform:firehog"
			return f.sign(t, c)
		},
		"the same name in another namespace": func(c map[string]any) string {
			c["sub"] = "system:serviceaccount:tenant:edge-sync"
			return f.sign(t, c)
		},
		"another issuer": func(c map[string]any) string {
			c["iss"] = "https://oidc.other-cluster.test/id/xyz"
			return f.sign(t, c)
		},
		"a key the issuer does not publish": func(c map[string]any) string {
			return signWith(t, other, c, nil)
		},
		"no aud": func(c map[string]any) string {
			c["aud"] = nil
			return f.sign(t, c)
		},
		"another server's aud": func(c map[string]any) string {
			c["aud"] = []string{"https://kubernetes.default.svc"}
			return f.sign(t, c)
		},
		"two audiences, one of them this server": func(c map[string]any) string {
			c["aud"] = []string{stIssuer, "https://kubernetes.default.svc"}
			return f.sign(t, c)
		},
		"expired": func(c map[string]any) string {
			now := time.Now()
			c["iat"], c["nbf"], c["exp"] = now.Add(-9*time.Minute), now.Add(-9*time.Minute), now.Add(-2*time.Minute)
			return f.sign(t, c)
		},
		"a lifetime over ten minutes": func(c map[string]any) string {
			c["exp"] = time.Now().Add(time.Hour)
			return f.sign(t, c)
		},
		"older than ten minutes": func(c map[string]any) string {
			now := time.Now()
			c["iat"], c["nbf"] = now.Add(-11*time.Minute), now.Add(-11*time.Minute)
			c["exp"] = now.Add(time.Minute)
			return f.sign(t, c)
		},
		"no iat": func(c map[string]any) string {
			c["iat"] = nil
			return f.sign(t, c)
		},
		"no sub": func(c map[string]any) string {
			c["sub"] = nil
			return f.sign(t, c)
		},
		"a workload authorization grant": func(c map[string]any) string {
			hdr := jws.NewHeaders()
			require.NoError(t, hdr.Set(jws.TypeKey, WAGTyp))
			return signWith(t, f.key, c, hdr)
		},
		"unsigned": func(c map[string]any) string {
			tok := jwt.New()
			for k, v := range c {
				require.NoError(t, tok.Set(k, v))
			}
			raw, err := json.Marshal(tok)
			require.NoError(t, err)
			return strings.Join([]string{b64(`{"alg":"none"}`), b64(string(raw)), ""}, ".")
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			requireWorkloadRefused(t, f.verify(t, seededWorkloadClient(), build(wtClaims())))
		})
	}
}

func TestWorkloadTokenClient_RefusesTheClient(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())

	t.Run("not registered by seeding", func(t *testing.T) {
		c := seededWorkloadClient()
		c.RegistrationSource = domain.RegistrationSourceInternal
		requireWorkloadRefused(t, f.verify(t, c, tok))
	})
	t.Run("a client id that is not reserved", func(t *testing.T) {
		f.svc.SetServiceTokens(ServiceTokenSettings{
			AccountID: "platform", ProjectID: "services",
			WorkloadIssuer:  f.svc.serviceTokenCfg().workload.serviceWorkloadIssuer(t),
			WorkloadClients: map[string]string{wtClient: wtSubject, "edge": "system:serviceaccount:platform:other"},
		})
		c := seededWorkloadClient()
		c.ClientID = "edge" // stService reserves the "svc-" prefix only
		requireWorkloadRefused(t, f.svc.verifyWorkloadTokenClient(context.Background(), c, c.ClientID,
			f.sign(t, func() map[string]any { m := wtClaims(); m["sub"] = "system:serviceaccount:platform:other"; return m }()),
			clientAssertionTypeJWTBearer))
	})
	t.Run("a client with no configured subject", func(t *testing.T) {
		c := seededWorkloadClient()
		c.ClientID = "svc-other"
		requireWorkloadRefused(t, f.verify(t, c, tok))
	})
	t.Run("the wrong assertion type", func(t *testing.T) {
		err := f.svc.verifyWorkloadTokenClient(context.Background(), seededWorkloadClient(), wtClient, tok, "urn:other")
		requireWorkloadRefused(t, err)
	})
	t.Run("no workload issuer configured", func(t *testing.T) {
		s := stService() // service tokens on, no workload issuer
		err := s.verifyWorkloadTokenClient(context.Background(), seededWorkloadClient(), wtClient, tok, clientAssertionTypeJWTBearer)
		requireWorkloadRefused(t, err)
	})
	t.Run("service tokens off", func(t *testing.T) {
		s := &OAuthService{issuer: stIssuer}
		err := s.verifyWorkloadTokenClient(context.Background(), seededWorkloadClient(), wtClient, tok, clientAssertionTypeJWTBearer)
		requireWorkloadRefused(t, err)
	})
}

// An unreachable issuer is the server's failure: 5xx so the service retries,
// with a description that does not name the issuer.
func TestWorkloadTokenClient_UnreachableIssuerIsAServerError(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())
	s := stService()
	s.SetServiceTokens(ServiceTokenSettings{
		AccountID: "platform", ProjectID: "services",
		WorkloadIssuer: &ServiceWorkloadIssuer{
			Issuer: wtIssuer, JWKSURI: "http://127.0.0.1:1/keys", AllowPrivateEndpoints: true,
		},
		WorkloadClients: map[string]string{wtClient: wtSubject},
	})
	t.Cleanup(func() { s.SetServiceTokens(ServiceTokenSettings{}) })

	err := s.verifyWorkloadTokenClient(context.Background(), seededWorkloadClient(), wtClient, tok, clientAssertionTypeJWTBearer)
	var oe *OAuthError
	require.True(t, errors.As(err, &oe), "%v", err)
	assert.GreaterOrEqual(t, oe.HTTPStatus, http.StatusInternalServerError)
	assert.Equal(t, federatedAuthUnavailable, oe.Description)
	assert.NotContains(t, oe.Description, "127.0.0.1")
}

// The method binds: a workload_token client authenticates with its token and
// nothing else, and only such a client may present one.
func TestEnforceRegisteredClientAuthMethod_WorkloadToken(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())
	ctx := context.Background()

	t.Run("the token authenticates", func(t *testing.T) {
		require.NoError(t, f.svc.enforceRegisteredClientAuthMethod(ctx, seededWorkloadClient(), wtClient, "", tok, clientAssertionTypeJWTBearer))
	})
	t.Run("nothing does not", func(t *testing.T) {
		err := f.svc.enforceRegisteredClientAuthMethod(ctx, seededWorkloadClient(), wtClient, "", "", "")
		var oe *OAuthError
		require.True(t, errors.As(err, &oe), "%v", err)
		assert.Equal(t, http.StatusUnauthorized, oe.HTTPStatus)
	})
	t.Run("a secret does not", func(t *testing.T) {
		err := f.svc.enforceRegisteredClientAuthMethod(ctx, seededWorkloadClient(), wtClient, "s3cret", "", "")
		var oe *OAuthError
		require.True(t, errors.As(err, &oe), "%v", err)
		assert.Equal(t, http.StatusUnauthorized, oe.HTTPStatus)
	})
	t.Run("a secret beside the token does not", func(t *testing.T) {
		err := f.svc.enforceRegisteredClientAuthMethod(ctx, seededWorkloadClient(), wtClient, "s3cret", tok, clientAssertionTypeJWTBearer)
		var oe *OAuthError
		require.True(t, errors.As(err, &oe), "%v", err)
	})
	t.Run("a private_key_jwt client cannot present the platform's token", func(t *testing.T) {
		c := seededWorkloadClient()
		c.TokenEndpointAuthMethod = clientAuthMethodPrivateKeyJWT
		c.JWKS = json.RawMessage(`{"keys":[]}`)
		err := f.svc.enforceRegisteredClientAuthMethod(ctx, c, wtClient, "", tok, clientAssertionTypeJWTBearer)
		var oe *OAuthError
		require.True(t, errors.As(err, &oe), "%v", err)
	})
}

func TestRequireNonAssertionClientAuth_RefusesWorkloadToken(t *testing.T) {
	err := requireNonAssertionClientAuth(seededWorkloadClient())
	var oe *OAuthError
	require.True(t, errors.As(err, &oe), "%v", err)
	assert.Equal(t, oautherror.InvalidClient, oe.Code)
}

func TestWorkloadToken_IsImplementedAndRequiresAuthentication(t *testing.T) {
	assert.NoError(t, rejectUnimplementedClientAuth(seededWorkloadClient()))
	assert.True(t, seededWorkloadClient().RequiresClientAuthentication())
	assert.False(t, seededWorkloadClient().MayObtainAuthorizationCode())
}

// Only the operator's seeding registers the method, and with no credential
// of the client's own beside it.
func TestRegisterClient_WorkloadTokenIsSeedOnly(t *testing.T) {
	svc := NewOAuthClientService(nil)
	svc.SetReservedClientIDs(nil, []string{"svc-"})
	ctx := context.Background()
	base := RegisterClientRequest{ClientID: "svc-x", Name: "x", TokenEndpointAuthMethod: ClientAuthMethodWorkloadToken}

	cases := map[string]func(r *RegisterClientRequest){
		"not seeding":   func(r *RegisterClientRequest) {},
		"with a secret": func(r *RegisterClientRequest) { r.AllowReservedClientID, r.Confidential = true, true },
		"with jwks": func(r *RegisterClientRequest) {
			r.AllowReservedClientID, r.JWKS = true, json.RawMessage(`{"keys":[{"kty":"EC"}]}`)
		},
		"with a jwks_uri":    func(r *RegisterClientRequest) { r.AllowReservedClientID, r.JWKSURI = true, "https://keys.test/jwks" },
		"with identity key":  func(r *RegisterClientRequest) { r.AllowReservedClientID, r.UsesIdentityKey = true, true },
		"an id not reserved": func(r *RegisterClientRequest) { r.AllowReservedClientID, r.ClientID = true, "edge-sync" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req := base
			mutate(&req)
			_, _, err := svc.RegisterClient(ctx, req)
			require.ErrorIs(t, err, ErrInvalidClientMetadata)
		})
	}

	t.Run("dynamic registration refuses it", func(t *testing.T) {
		_, err := validateDCRSubmittedFields([]string{"client_credentials"}, ClientAuthMethodWorkloadToken, nil, "", keyMaterialRules{})
		require.Error(t, err)
	})
}

func TestValidateClientUpdate_WorkloadToken(t *testing.T) {
	svc := NewOAuthClientService(nil)
	svc.SetReservedClientIDs(nil, []string{"svc-"})
	t.Run("a clean seeded row is confidential", func(t *testing.T) {
		c := seededWorkloadClient()
		c.ClientType = "public"
		require.NoError(t, svc.validateClientUpdate(c))
		assert.Equal(t, "confidential", c.ClientType)
	})
	cases := map[string]func(c *domain.OAuthClient){
		"not seeded":         func(c *domain.OAuthClient) { c.RegistrationSource = domain.RegistrationSourceInternal },
		"an id not reserved": func(c *domain.OAuthClient) { c.ClientID = "edge-sync" },
		"a secret":           func(c *domain.OAuthClient) { c.ClientSecret = "hash" },
		"jwks":               func(c *domain.OAuthClient) { c.JWKS = json.RawMessage(`{"keys":[{"kty":"EC"}]}`) },
		"a jwks_uri":         func(c *domain.OAuthClient) { c.JWKSURI = "https://keys.test/jwks" },
	}
	for name, mutate := range cases {
		t.Run("refuses "+name, func(t *testing.T) {
			c := seededWorkloadClient()
			mutate(c)
			require.ErrorIs(t, svc.validateClientUpdate(c), ErrInvalidClientMetadata)
		})
	}
}

// Replacing the settings replaces the verifier: a removed subject stops
// authenticating at once.
func TestSetServiceTokens_ReplacesTheWorkloadVerifier(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())
	require.NoError(t, f.verify(t, seededWorkloadClient(), tok))

	f.svc.SetServiceTokens(ServiceTokenSettings{AccountID: "platform", ProjectID: "services"})
	requireWorkloadRefused(t, f.verify(t, seededWorkloadClient(), tok))
}

func b64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// serviceWorkloadIssuer rebuilds the settings an entry was made from, so a
// test can reinstall them with other clients.
func (e *ExternalIssuerEntry) serviceWorkloadIssuer(t *testing.T) *ServiceWorkloadIssuer {
	t.Helper()
	return &ServiceWorkloadIssuer{
		Issuer: e.Config.Issuer, JWKSURI: e.Config.JWKSURI,
		AllowPrivateEndpoints: e.Config.AllowPrivateEndpoints, MaxTokenAge: e.Config.MaxTokenAge,
	}
}

// Shutdown stops the workload issuer's refresh and drops the settings: no
// client authenticates with a workload token afterwards.
func TestStopServiceTokens(t *testing.T) {
	f := newWTFixture(t)
	tok := f.sign(t, wtClaims())
	require.NoError(t, f.verify(t, seededWorkloadClient(), tok))

	f.svc.StopServiceTokens()
	assert.Nil(t, f.svc.serviceTokenCfg())
	assert.False(t, f.svc.InServiceTenant("platform"))
	requireWorkloadRefused(t, f.verify(t, seededWorkloadClient(), tok))
	f.svc.StopServiceTokens() // idempotent
}

func TestInServiceTenant(t *testing.T) {
	s := stService()
	assert.True(t, s.InServiceTenant("platform"))
	assert.False(t, s.InServiceTenant("acct-tenant"))
	assert.False(t, (&OAuthService{}).InServiceTenant("platform"), "service tokens off")
}
