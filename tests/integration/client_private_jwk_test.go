package integration_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// A client key set exists so this server can VERIFY the client's signatures.
// Before the key-material check, an inline jwks only had to parse and be
// non-empty, so a set carrying the client's PRIVATE key, or a symmetric secret,
// was persisted on every registration path. These drive each persisted path
// end to end and assert both the refusal and that nothing was stored.

// privateClientJWKS renders key's PRIVATE half as a one-key JWK Set — the
// mistake of pasting the signing key where the public key belongs.
func privateClientJWKS(t *testing.T, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	priv, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	require.NoError(t, priv.Set(jwk.KeyIDKey, "itest-key"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(priv))
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// symmetricClientJWKS is a set holding one shared secret (kty=oct).
func symmetricClientJWKS() map[string]any {
	return map[string]any{"keys": []any{map[string]any{
		"kty": "oct", "kid": "itest-key",
		"k": base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
	}}}
}

func refusedJWKSCases(t *testing.T) map[string]map[string]any {
	t.Helper()
	return map[string]map[string]any{
		"private EC key": privateClientJWKS(t, generateKey(t)),
		"symmetric key":  symmetricClientJWKS(),
	}
}

func jwksBytes(t *testing.T, m map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return b
}

func TestPrivateJWKMaterial_AdminRegisterClient(t *testing.T) {
	for name, jwks := range refusedJWKSCases(t) {
		t.Run(name, func(t *testing.T) {
			clientID := uid("pkjwt-private")
			resp := post(t, adminPath("/oauth/clients"), map[string]any{
				"client_id":                  clientID,
				"name":                       "private-key-material",
				"confidential":               false,
				"token_endpoint_auth_method": "private_key_jwt",
				"jwks":                       jwks,
			}, nil)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a key set carrying private key material must not be stored")

			n, err := testDB.NewSelect().Table("oauth_clients").Where("client_id = ?", clientID).Count(context.Background())
			require.NoError(t, err)
			assert.Zero(t, n, "nothing is persisted for a refused registration")
		})
	}
}

func TestPrivateJWKMaterial_UpdateClient(t *testing.T) {
	ctx := context.Background()
	svc := service.NewOAuthClientService(postgres.NewOAuthClientRepository(testDB))
	key := generateKey(t)

	for name, jwks := range refusedJWKSCases(t) {
		t.Run(name, func(t *testing.T) {
			clientID := uid("pkjwt-update")
			_, _, err := svc.RegisterClient(ctx, service.RegisterClientRequest{
				ClientID:                clientID,
				Name:                    "update-target",
				TokenEndpointAuthMethod: "private_key_jwt",
				JWKS:                    jwksBytes(t, clientJWKS(t, key)),
				GrantTypes:              []string{"client_credentials"},
			})
			require.NoError(t, err)

			row := clientRowByClientID(t, clientID)
			stored := append(json.RawMessage(nil), row.JWKS...)
			row.JWKS = jwksBytes(t, jwks)
			err = svc.UpdateClient(ctx, row)
			require.ErrorIs(t, err, service.ErrInvalidClientMetadata)

			assert.JSONEq(t, string(stored), string(clientRowByClientID(t, clientID).JWKS),
				"the refused update must leave the stored public key set in place")
		})
	}
}

func TestPrivateJWKMaterial_DynamicClientRegistration(t *testing.T) {
	iat := issueClientRegisterToken(t)
	auth := map[string]string{"Authorization": "Bearer " + iat}

	for name, jwks := range refusedJWKSCases(t) {
		t.Run(name, func(t *testing.T) {
			// Omitting token_endpoint_auth_method takes the RFC 7591 default.
			// That branch used to return before any key-material check while
			// the submitted jwks was stored anyway.
			for _, method := range []string{"private_key_jwt", "client_secret_post", ""} {
				body := map[string]any{
					"client_name": "dcr-private-key-material",
					"grant_types": []string{"client_credentials"},
					"scope":       "data:read",
					"jwks":        jwks,
				}
				if method != "" {
					body["token_endpoint_auth_method"] = method
				}
				resp := post(t, "/oauth2/register", body, auth)
				require.Equal(t, http.StatusBadRequest, resp.StatusCode, "method %q", method)
				assert.Equal(t, "invalid_client_metadata", decode(t, resp)["error"], "method %q", method)
				_ = resp.Body.Close()
			}
		})
	}

	t.Run("RFC 7592 update", func(t *testing.T) {
		key := generateKey(t)
		reg := post(t, "/oauth2/register", map[string]any{
			"client_name":                "dcr-key-client",
			"grant_types":                []string{"client_credentials"},
			"scope":                      "data:read",
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       clientJWKS(t, key),
		}, auth)
		require.Equal(t, http.StatusCreated, reg.StatusCode)
		body := decode(t, reg)
		_ = reg.Body.Close()
		clientID, _ := body["client_id"].(string)
		regToken, _ := body["registration_access_token"].(string)
		mgmt := map[string]string{"Authorization": "Bearer " + regToken}

		for name, jwks := range refusedJWKSCases(t) {
			resp := doRequest(t, http.MethodPut, "/oauth2/register/"+clientID, map[string]any{
				"client_name":                "dcr-key-client",
				"grant_types":                []string{"client_credentials"},
				"scope":                      "data:read",
				"token_endpoint_auth_method": "private_key_jwt",
				"jwks":                       jwks,
			}, mgmt)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
			_ = resp.Body.Close()
		}

		// The refused updates left the public key in place: the client still
		// authenticates with it.
		resp := post(t, "/oauth2/token/introspect", map[string]any{
			"token":                 "zid_at_whatever",
			"client_id":             clientID,
			"client_assertion":      clientAssertionFor(t, key, clientID),
			"client_assertion_type": clientAssertionType,
		}, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})
}

func TestPrivateJWKMaterial_EnsureClient(t *testing.T) {
	ctx := context.Background()
	acct, proj := uid("seed-pk-acct"), uid("seed-pk-proj")
	svc := seedServiceIdentity(t, acct, proj)
	key := generateKey(t)

	for name, jwks := range refusedJWKSCases(t) {
		t.Run(name+": create", func(t *testing.T) {
			clientID := uid("svc-private")
			err := testZeroIDServer.EnsureClient(ctx, zeroid.OAuthClientConfig{
				ClientID: clientID, Name: "seed", IdentityID: svc.ID,
				TokenEndpointAuthMethod: "private_key_jwt", JWKS: jwksBytes(t, jwks),
				GrantTypes: []string{"client_credentials"},
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, service.ErrInvalidClientMetadata), "got %v", err)

			n, err := testDB.NewSelect().Table("oauth_clients").Where("client_id = ?", clientID).Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, n)
		})

		t.Run(name+": reconcile", func(t *testing.T) {
			clientID := uid("svc-reconcile")
			good := zeroid.OAuthClientConfig{
				ClientID: clientID, Name: "seed", IdentityID: svc.ID,
				TokenEndpointAuthMethod: "private_key_jwt", JWKS: jwksBytes(t, clientJWKS(t, key)),
				GrantTypes: []string{"client_credentials"},
			}
			require.NoError(t, testZeroIDServer.EnsureClient(ctx, good))
			stored := clientRowByClientID(t, clientID).JWKS

			bad := good
			bad.JWKS = jwksBytes(t, jwks)
			require.Error(t, testZeroIDServer.EnsureClient(ctx, bad),
				"a restart with private key material in config must fail, not persist it")
			assert.JSONEq(t, string(stored), string(clientRowByClientID(t, clientID).JWKS))
		})
	}
}
