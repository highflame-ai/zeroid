package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/authjwt"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// Client key sets exist so this server can VERIFY a client's signatures. Until
// these checks, an inline `jwks` was only required to parse and be non-empty,
// so a set carrying a private exponent or a symmetric secret was stored as-is on
// every registration path (admin RegisterClient/UpdateClient, DCR, operator
// seeding, CIMD), and a set fetched from a jwks_uri was used whatever it held.

// jwkJSON renders a single key (public or private, as given) as JSON members.
func jwkJSON(t *testing.T, raw any, extra map[string]any) map[string]any {
	t.Helper()
	key, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)
	b, err := json.Marshal(key)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func setJSON(t *testing.T, keys ...map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return b
}

func ecKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	require.NoError(t, err)
	return k
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits) //nolint:gosec // undersized keys are the point of some cases
	require.NoError(t, err)
	return k
}

// jwkFixtures builds every shape the checks distinguish. RSA keys are costly to
// generate, so one of each size is shared.
type jwkFixtures struct {
	ecPub, ecPriv, p384Pub, p521Pub map[string]any
	rsaPub, rsaPriv, rsa1024Pub     map[string]any
	oct, okpPub, secp256k1          map[string]any
	ecPrivUpper                     map[string]any
	ecPrivKey                       *ecdsa.PrivateKey
}

var (
	sharedRSA2048 *rsa.PrivateKey
	sharedRSA1024 *rsa.PrivateKey
)

func newJWKFixtures(t *testing.T) jwkFixtures {
	t.Helper()
	if sharedRSA2048 == nil {
		sharedRSA2048 = rsaKey(t, 2048)
		sharedRSA1024 = rsaKey(t, 1024)
	}
	ec := ecKey(t, elliptic.P256())
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ecPriv := jwkJSON(t, ec, nil)
	upper := jwkJSON(t, &ec.PublicKey, nil)
	upper["D"] = ecPriv["d"]

	ecPub := jwkJSON(t, &ec.PublicKey, nil)
	secp := map[string]any{"kty": "EC", "crv": "secp256k1", "x": ecPub["x"], "y": ecPub["y"]}

	return jwkFixtures{
		ecPub:   ecPub,
		ecPriv:  ecPriv,
		p384Pub: jwkJSON(t, &ecKey(t, elliptic.P384()).PublicKey, map[string]any{"alg": "ES384", "use": "sig"}),
		p521Pub: jwkJSON(t, &ecKey(t, elliptic.P521()).PublicKey, map[string]any{"alg": "ES512"}),
		rsaPub:  jwkJSON(t, &sharedRSA2048.PublicKey, map[string]any{"alg": "PS256"}),
		rsaPriv: jwkJSON(t, sharedRSA2048, nil),
		// Built by hand: jwx refuses to import an RSA key under 2048 bits.
		rsa1024Pub: map[string]any{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(sharedRSA1024.N.Bytes()),
			"e":   "AQAB",
		},
		oct:         map[string]any{"kty": "oct", "k": base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))},
		okpPub:      jwkJSON(t, edPub, nil),
		secp256k1:   secp,
		ecPrivUpper: upper,
		ecPrivKey:   ec,
	}
}

// mldsaPub is an ML-DSA public key that is not valid: pub is too short.
var mldsaPub = map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"}

func with(m map[string]any, k string, v any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for kk, vv := range m {
		out[kk] = vv
	}
	out[k] = v
	return out
}

// refusedClientKeySets are inline sets every registration path must refuse,
// each paired with a fragment of the expected error.
func refusedClientKeySets(t *testing.T, f jwkFixtures) map[string]struct {
	jwks json.RawMessage
	want string
} {
	t.Helper()
	bare, err := json.Marshal(f.ecPriv)
	require.NoError(t, err)
	type c = struct {
		jwks json.RawMessage
		want string
	}
	return map[string]c{
		"EC private key (d)":                 {setJSON(t, f.ecPriv), `"d"`},
		"RSA private key (d,p,q,dp,dq,qi)":   {setJSON(t, f.rsaPriv), "private or symmetric"},
		"symmetric oct key (k)":              {setJSON(t, f.oct), `"k"`},
		"private key next to a good key":     {setJSON(t, f.ecPub, f.ecPriv), `"d"`},
		"bare private JWK, not a set":        {bare, `"d"`},
		"private member in another case":     {setJSON(t, f.ecPrivUpper), `"d"`},
		"OKP key type":                       {setJSON(t, f.okpPub), "OKP"},
		"unsupported EC curve":               {setJSON(t, f.secp256k1), "secp256k1"},
		"RSA modulus under 2048 bits":        {setJSON(t, f.rsa1024Pub), "1024 bits"},
		"EC alg not matching the curve":      {setJSON(t, with(f.ecPub, "alg", "ES384")), "must declare alg ES256"},
		"symmetric alg on an EC key":         {setJSON(t, with(f.ecPub, "alg", "HS256")), "must declare alg ES256"},
		"RSA alg the verifier does not take": {setJSON(t, with(f.rsaPub, "alg", "RS1")), "not accepted"},
		"RSA key claiming an EC alg":         {setJSON(t, with(f.rsaPub, "alg", "ES256")), "not accepted"},
		"use other than sig":                 {setJSON(t, with(f.ecPub, "use", "enc")), `use must be "sig"`},
		"kty missing":                        {setJSON(t, map[string]any{"crv": "P-256", "x": f.ecPub["x"], "y": f.ecPub["y"]}), "no kty"},
		"ML-DSA key with a malformed pub":    {setJSON(t, mldsaPub), "no valid pub"},
		"ML-DSA key without alg":             {setJSON(t, map[string]any{"kty": "AKP", "pub": "AAAA"}), "use ML-DSA-65 or ML-DSA-87"},
		"ML-DSA-44":                          {setJSON(t, with(mldsaPub, "alg", "ML-DSA-44")), "use ML-DSA-65 or ML-DSA-87"},
		"ML-DSA private key (priv)":          {setJSON(t, with(mldsaPub, "priv", "AAAA")), `"priv"`},
		"kty not a string":                   {setJSON(t, with(f.ecPub, "kty", 7)), "must be a string"},
	}
}

func TestValidatePublicSigningJWKS(t *testing.T) {
	f := newJWKFixtures(t)

	t.Run("accepts public EC and RSA signing keys the verifier can use", func(t *testing.T) {
		for name, raw := range map[string]json.RawMessage{
			"EC P-256, no alg":    setJSON(t, f.ecPub),
			"EC P-384 ES384 sig":  setJSON(t, f.p384Pub),
			"EC P-521 ES512":      setJSON(t, f.p521Pub),
			"RSA 2048 PS256":      setJSON(t, f.rsaPub),
			"RSA 2048 RS512 sig":  setJSON(t, with(with(f.rsaPub, "alg", "RS512"), "use", "sig")),
			"mixed EC and RSA":    setJSON(t, f.ecPub, f.rsaPub),
			"EC P-256 with ES256": setJSON(t, with(f.ecPub, "alg", "ES256")),
		} {
			assert.NoError(t, validatePublicSigningJWKS(raw), name)
		}
	})

	for name, tc := range refusedClientKeySets(t, f) {
		t.Run("refuses "+name, func(t *testing.T) {
			err := validatePublicSigningJWKS(tc.jwks)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("errors never carry key material", func(t *testing.T) {
		d, _ := f.ecPriv["d"].(string)
		require.NotEmpty(t, d)
		err := validatePublicSigningJWKS(setJSON(t, f.ecPriv))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), d)
	})
}

func TestRefusePrivateJWKSMaterial(t *testing.T) {
	f := newJWKFixtures(t)

	// The narrow check, for sets this server did not vet at registration:
	// private/symmetric material is refused; key type, size, curve, alg and use
	// are left alone.
	for name, raw := range map[string]json.RawMessage{
		"EC public":             setJSON(t, f.ecPub),
		"RSA public":            setJSON(t, f.rsaPub),
		"use=enc is tolerated":  setJSON(t, with(f.ecPub, "use", "enc")),
		"OKP is ignored":        setJSON(t, f.okpPub),
		"X25519 is ignored":     setJSON(t, with(f.okpPub, "crv", "X25519")),
		"ML-DSA is ignored":     setJSON(t, f.ecPub, mldsaPub),
		"a new type is ignored": setJSON(t, f.ecPub, map[string]any{"kty": "NEW", "pub": "AAAA"}),
	} {
		assert.NoError(t, refusePrivateJWKSMaterial(raw), name)
	}
	for name, raw := range map[string]json.RawMessage{
		"EC private":             setJSON(t, f.ecPriv),
		"RSA private":            setJSON(t, f.rsaPriv),
		"oct":                    setJSON(t, f.oct),
		"oct without k":          setJSON(t, map[string]any{"kty": "oct"}),
		"Ed25519 private":        setJSON(t, with(f.okpPub, "d", "AAAA")),
		"ML-DSA private":         setJSON(t, with(mldsaPub, "priv", "AAAA")),
		"no kty":                 setJSON(t, map[string]any{"x": "AAAA"}),
		"good key + private key": setJSON(t, f.rsaPub, f.ecPriv),
		"not JSON":               json.RawMessage(`garbage`),
	} {
		assert.Error(t, refusePrivateJWKSMaterial(raw), name)
	}
}

// Every registration surface reaches the same check. RegisterClient and
// UpdateClient call validateClientAuthMethod; DCR registration and RFC 7592
// update call validateDCRSubmittedFields; CIMD calls validateCIMDKeyMaterial;
// operator seeding (Server.EnsureClient) goes through RegisterClient /
// UpdateClient. The integration suite drives the persisted paths end to end.
func TestPrivateJWKMaterialRefusedOnEveryRegistrationPath(t *testing.T) {
	f := newJWKFixtures(t)

	for name, tc := range refusedClientKeySets(t, f) {
		t.Run(name, func(t *testing.T) {
			// Admin RegisterClient / UpdateClient / EnsureClient.
			for _, method := range []string{clientAuthMethodPrivateKeyJWT, "client_secret_basic", "none"} {
				err := validateClientAuthMethod(method, tc.jwks, "", keyMaterialRules{})
				require.ErrorIs(t, err, ErrInvalidClientMetadata, "admin path, method %s", method)
				assert.Contains(t, err.Error(), tc.want)
			}

			// DCR register and RFC 7592 update, including a request that
			// omits token_endpoint_auth_method: the default used to return
			// before any key-material check ran, while the jwks was stored.
			for _, method := range []string{clientAuthMethodPrivateKeyJWT, "client_secret_post", ""} {
				_, err := validateDCRSubmittedFields([]string{"client_credentials"}, method, tc.jwks, "", keyMaterialRules{})
				require.Error(t, err, "DCR path, method %q", method)
				assert.Contains(t, err.Error(), tc.want)
			}

			// CIMD.
			err := validateCIMDKeyMaterial("https://app.example.com/client.json",
				&cimdMetadataDocument{JWKS: tc.jwks})
			require.ErrorIs(t, err, ErrCIMDInvalidDocument)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("a valid public set still passes every path", func(t *testing.T) {
		good := setJSON(t, f.ecPub)
		require.NoError(t, validateClientAuthMethod(clientAuthMethodPrivateKeyJWT, good, "", keyMaterialRules{}))
		_, err := validateDCRSubmittedFields([]string{"client_credentials"}, "", good, "", keyMaterialRules{})
		require.NoError(t, err)
		require.NoError(t, validateCIMDKeyMaterial("https://app.example.com/client.json", &cimdMetadataDocument{JWKS: good}))
	})
}

// A stored inline set carrying private material — a row written before the
// registration check existed, or directly — is refused at authentication.
func TestStoredInlineJWKSWithPrivateMaterialIsRefusedAtAuthentication(t *testing.T) {
	f := newJWKFixtures(t)
	ctx := context.Background()
	clientID := "legacy-key-client"

	client := &domain.OAuthClient{
		ClientID:                clientID,
		ClientType:              "confidential",
		TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT,
		// The stored set is the PRIVATE half of the very key that signs, so
		// without the check the assertion verifies.
		JWKS:     setJSON(t, with(f.ecPriv, "kid", "test-key")),
		IsActive: true,
	}
	svc := clientAssertionSvc(dpop.NewMemoryStore())
	err := svc.verifyConfidentialClientAuth(ctx, client, clientID, "",
		mintAssertion(t, f.ecPrivKey, clientID, assertionOpts{}), clientAssertionTypeJWTBearer)
	require.Error(t, err)
	var oerr *OAuthError
	require.ErrorAs(t, err, &oerr)
	assert.Equal(t, http.StatusUnauthorized, oerr.HTTPStatus)
}

// A key set fetched from a jwks_uri is checked on its raw bytes: one carrying
// private or symmetric material is refused as a whole, and a set that turns bad drops the keys that were
// cached from that endpoint before.
func TestFetchedClientJWKSWithPrivateMaterialIsRefused(t *testing.T) {
	f := newJWKFixtures(t)
	ctx := context.Background()

	pubSet := setJSON(t, with(f.ecPub, "kid", "test-key"))
	for name, bad := range map[string]json.RawMessage{
		"private EC key":         setJSON(t, with(f.ecPriv, "kid", "test-key")),
		"oct key next to a good": setJSON(t, with(f.ecPub, "kid", "test-key"), f.oct),
		"bare private JWK":       mustJSON(t, with(f.ecPriv, "kid", "test-key")),
	} {
		t.Run(name, func(t *testing.T) {
			var serveBad atomic.Bool
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if serveBad.Load() {
					_, _ = w.Write(bad)
					return
				}
				_, _ = w.Write(pubSet)
			}))
			t.Cleanup(origin.Close)

			for _, source := range []string{"", cimdRegistrationSource} {
				clientID := fmt.Sprintf("uri-client-%s-%s", strings.ReplaceAll(name, " ", "-"), source)
				client := &domain.OAuthClient{
					ClientID:                clientID,
					ClientType:              "confidential",
					TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT,
					JWKSURI:                 origin.URL + "/jwks",
					RegistrationSource:      source,
					IsActive:                true,
				}
				svc := clientAssertionSvc(dpop.NewMemoryStore())
				svc.clientJWKS = NewClientJWKSCache(8, authjwt.WithHTTPClient(origin.Client()))
				t.Cleanup(svc.clientJWKS.Close)

				// Cold cache, bad set: refused, and as the publisher's fault.
				serveBad.Store(true)
				err := svc.verifyConfidentialClientAuth(ctx, client, clientID, "",
					mintAssertion(t, f.ecPrivKey, clientID, assertionOpts{}), clientAssertionTypeJWTBearer)
				require.Error(t, err)
				var oerr *OAuthError
				require.ErrorAs(t, err, &oerr)
				assert.Equal(t, http.StatusUnauthorized, oerr.HTTPStatus, "source %q", source)
			}
		})
	}

	t.Run("a set that turns bad drops the keys cached before", func(t *testing.T) {
		var serveBad atomic.Bool
		origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if serveBad.Load() {
				_, _ = w.Write(setJSON(t, with(f.ecPriv, "kid", "test-key")))
				return
			}
			_, _ = w.Write(pubSet)
		}))
		t.Cleanup(origin.Close)

		cache := NewClientJWKSCache(8, authjwt.WithHTTPClient(origin.Client()))
		t.Cleanup(cache.Close)
		jc, err := cache.Get("rotating", origin.URL+"/jwks")
		require.NoError(t, err)
		require.NoError(t, jc.EnsureLoaded(ctx))
		require.Equal(t, 1, jc.KeySet().Len())

		serveBad.Store(true)
		assert.False(t, jc.RefreshIfMissing(ctx, "unknown-kid"))
		assert.True(t, jc.KeySet() == nil || jc.KeySet().Len() == 0,
			"keys from an endpoint that published private material must not keep authenticating")
	})
}

// A client may publish keys this server does not verify with, such as Ed25519
// or ML-DSA, beside the one it signs with. It keeps signing in, and an
// unsupported key verifies nothing (RFC 7517 §5).
func TestClientJWKSUnsupportedKeysAreIgnored(t *testing.T) {
	f := newJWKFixtures(t)
	ctx := context.Background()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	set := setJSON(t, with(mldsaPub, "kid", "pq"), jwkJSON(t, edPub, map[string]any{"kid": "ed"}), with(f.ecPub, "kid", "test-key"))

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(set)
	}))
	t.Cleanup(origin.Close)

	for name, client := range map[string]*domain.OAuthClient{
		"jwks_uri":    {JWKSURI: origin.URL + "/jwks"},
		"stored jwks": {JWKS: set},
	} {
		t.Run(name, func(t *testing.T) {
			client.ClientID, client.ClientType, client.IsActive = "mixed-keys", "confidential", true
			client.TokenEndpointAuthMethod = clientAuthMethodPrivateKeyJWT
			svc := clientAssertionSvc(dpop.NewMemoryStore())
			svc.clientJWKS = NewClientJWKSCache(8, authjwt.WithHTTPClient(origin.Client()))
			t.Cleanup(svc.clientJWKS.Close)
			signIn := func(assertion string) error {
				return svc.verifyConfidentialClientAuth(ctx, client, client.ClientID, "", assertion, clientAssertionTypeJWTBearer)
			}

			// Without a kid, so every key in the set is tried.
			require.NoError(t, signIn(mintAssertion(t, f.ecPrivKey, client.ClientID, assertionOpts{jti: "no-kid"})))

			tok, err := jwt.ParseInsecure([]byte(mintAssertion(t, f.ecPrivKey, client.ClientID, assertionOpts{jti: "kid"})))
			require.NoError(t, err)
			hdrs := jws.NewHeaders()
			require.NoError(t, hdrs.Set(jws.KeyIDKey, "test-key"))
			withKid, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), f.ecPrivKey, jws.WithProtectedHeaders(hdrs)))
			require.NoError(t, err)
			require.NoError(t, signIn(string(withKid)))

			ed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSA(), edPriv))
			require.NoError(t, err)
			require.ErrorContains(t, signIn(string(ed)), "unsupported algorithm")
		})
	}
}

// A fetched body that is not a key set at all exposes no key material: it is
// a failed refresh like an unreachable endpoint, so the keys cached before
// keep working rather than being dropped, and the parser (not the private
// material check) refuses it.
func TestFetchedClientJWKSThatIsNotAKeySetKeepsCachedKeys(t *testing.T) {
	f := newJWKFixtures(t)
	ctx := context.Background()
	pubSet := setJSON(t, with(f.ecPub, "kid", "test-key"))

	for name, body := range map[string]string{
		"HTML error page": "<html>bad gateway</html>",
		"truncated":       string(pubSet[:len(pubSet)/2]),
		"keys not array":  `{"keys":"nope"}`,
		"top-level array": `[` + string(mustJSON(t, f.oct)) + `]`,
	} {
		t.Run(name, func(t *testing.T) {
			var serveBad atomic.Bool
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if serveBad.Load() {
					_, _ = w.Write([]byte(body))
					return
				}
				_, _ = w.Write(pubSet)
			}))
			t.Cleanup(origin.Close)

			cache := NewClientJWKSCache(8, authjwt.WithHTTPClient(origin.Client()))
			t.Cleanup(cache.Close)
			jc, err := cache.Get("flaky", origin.URL+"/jwks")
			require.NoError(t, err)
			require.NoError(t, jc.EnsureLoaded(ctx))

			serveBad.Store(true)
			assert.False(t, jc.RefreshIfMissing(ctx, "unknown-kid"))
			require.NotNil(t, jc.KeySet())
			assert.Equal(t, 1, jc.KeySet().Len(), "a failed refresh must not drop the cached keys")
		})
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}
