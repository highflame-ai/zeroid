// Server.SetIdentityClientKeys: a workload enrolls its own public key on the
// client linked to its identity, and the client stops having a secret.
package integration_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http"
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

// keySet is a JWK Set of the public halves of keys, kid = name.
func keySet(t *testing.T, keys map[string]*ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	set := jwk.NewSet()
	for kid, k := range keys {
		pub, err := jwk.Import[jwk.Key](&k.PublicKey)
		require.NoError(t, err)
		require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
		require.NoError(t, set.AddKey(pub))
	}
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	return raw
}

// assertionWithKid is an RFC 7523 client assertion signed by key, naming kid.
func assertionWithKid(t *testing.T, key *ecdsa.PrivateKey, kid, clientID string) string {
	t.Helper()
	now := time.Now()
	tok, err := jwt.NewBuilder().Issuer(clientID).Subject(clientID).Audience([]string{testIssuer}).
		IssuedAt(now).Expiration(now.Add(time.Minute)).JwtID(uid("cla")).Build()
	require.NoError(t, err)
	hdrs := jws.NewHeaders()
	require.NoError(t, hdrs.Set(jws.KeyIDKey, kid))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)
	return string(signed)
}

type edgeClient struct {
	clientID, secret string
	identity         *domain.Identity
	acct, proj       string
}

// newEdgeClient registers a service identity and a linked secret client in a
// fresh tenant, the way Admin creates an edge's credential.
func newEdgeClient(t *testing.T) edgeClient {
	t.Helper()
	acct, proj := uid("ck-acct"), uid("ck-proj")
	headers := tenantHeaders(acct, proj)
	ident := registerIdentityIn(t, headers, uid("edge"), []string{"data:read"})
	clientID := uid("edge-client")
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id": clientID, "name": clientID, "confidential": true,
		"token_endpoint_auth_method": "client_secret_post",
		"grant_types":                []string{"client_credentials"}, "scopes": []string{"data:read"},
		"identity_id": ident.ID,
	}, headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	secret := decode(t, resp)["client_secret"].(string)
	full, err := testZeroIDServer.GetIdentity(context.Background(), ident.ID, acct, proj)
	require.NoError(t, err)
	return edgeClient{clientID: clientID, secret: secret, identity: full, acct: acct, proj: proj}
}

// rekey enrolls keys (kid -> key) on ec's client.
func (ec edgeClient) rekey(t *testing.T, keys map[string]*ecdsa.PrivateKey) (*domain.OAuthClient, error) {
	t.Helper()
	return testZeroIDServer.SetIdentityClientKeys(context.Background(), zeroid.IdentityClientKeys{
		AccountID: ec.acct, WIMSEURI: ec.identity.WIMSEURI, JWKS: keySet(t, keys),
	})
}

// assertionToken asks for a client_credentials token authenticating with a
// client assertion signed by key and naming kid; scope may be empty.
func (ec edgeClient) assertionToken(t *testing.T, key *ecdsa.PrivateKey, kid, scope string) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"grant_type": "client_credentials", "client_id": ec.clientID,
		"client_assertion": assertionWithKid(t, key, kid, ec.clientID), "client_assertion_type": clientAssertionType,
	}
	if scope != "" {
		body["scope"] = scope
	}
	return ccToken(t, body)
}

func TestSetIdentityClientKeys(t *testing.T) {
	ctx := context.Background()

	t.Run("re-keys the client, deletes its secret, and the token carries the same claims", func(t *testing.T) {
		ec := newEdgeClient(t)

		status, before := ccToken(t, map[string]any{
			"grant_type": "client_credentials", "client_id": ec.clientID, "client_secret": ec.secret, "scope": "data:read",
		})
		require.Equal(t, http.StatusOK, status, "%v", before)

		k1 := generateKey(t)
		client, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": k1})
		require.NoError(t, err)
		assert.Equal(t, "private_key_jwt", client.TokenEndpointAuthMethod)

		row := clientRowByClientID(t, ec.clientID)
		assert.Empty(t, row.ClientSecret, "the secret must be gone from the row")
		assert.Equal(t, "private_key_jwt", row.TokenEndpointAuthMethod)

		status, body := ccToken(t, map[string]any{
			"grant_type": "client_credentials", "client_id": ec.clientID, "client_secret": ec.secret,
		})
		assert.Equal(t, http.StatusUnauthorized, status, "the old secret must stop working: %v", body)

		status, after := ec.assertionToken(t, k1, "k1", "data:read")
		require.Equal(t, http.StatusOK, status, "%v", after)

		b := decodeIssuedTokenClaims(t, before["access_token"].(string))
		a := decodeIssuedTokenClaims(t, after["access_token"].(string))
		for _, c := range []string{"sub", "scope", "aud", "account_id", "project_id", "client_id", "identity_type"} {
			assert.Equal(t, b[c], a[c], "claim %s must not change with the auth method", c)
		}
		assert.Equal(t, ec.identity.WIMSEURI, a["sub"])

		t.Run("an assertion from an unregistered key is refused", func(t *testing.T) {
			status, body := ec.assertionToken(t, generateKey(t), "k1", "")
			assert.Equal(t, http.StatusUnauthorized, status, "%v", body)
		})

		t.Run("rotation: current and next both work, then only next", func(t *testing.T) {
			k2 := generateKey(t)
			_, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": k1, "k2": k2})
			require.NoError(t, err)

			for kid, k := range map[string]*ecdsa.PrivateKey{"k1": k1, "k2": k2} {
				status, body := ec.assertionToken(t, k, kid, "")
				assert.Equal(t, http.StatusOK, status, "%s: %v", kid, body)
			}

			_, err = ec.rekey(t, map[string]*ecdsa.PrivateKey{"k2": k2})
			require.NoError(t, err)

			status, body := ec.assertionToken(t, k1, "k1", "")
			assert.Equal(t, http.StatusUnauthorized, status, "the retired key must stop working: %v", body)
		})
	})

	t.Run("another account's WIMSE URI is not found", func(t *testing.T) {
		ec := newEdgeClient(t)
		_, err := testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: uid("other-acct"), WIMSEURI: ec.identity.WIMSEURI,
			JWKS: keySet(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)}),
		})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysNotFound), "got %v", err)
		assert.NotEmpty(t, clientRowByClientID(t, ec.clientID).ClientSecret, "nothing may change")
	})

	t.Run("the deployer's check refuses before anything is written", func(t *testing.T) {
		ec := newEdgeClient(t)
		_, err := testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: ec.acct, WIMSEURI: ec.identity.WIMSEURI,
			JWKS:  keySet(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)}),
			Check: func(*domain.Identity, *domain.OAuthClient) error { return errors.New("not an edge") },
		})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysRefused), "got %v", err)
		row := clientRowByClientID(t, ec.clientID)
		assert.NotEmpty(t, row.ClientSecret)
		assert.Equal(t, "client_secret_post", row.TokenEndpointAuthMethod)
	})

	t.Run("an identity with two linked clients is refused", func(t *testing.T) {
		ec := newEdgeClient(t)
		second := uid("edge-client-2")
		resp := post(t, adminPath("/oauth/clients"), map[string]any{
			"client_id": second, "name": second, "confidential": true,
			"grant_types": []string{"client_credentials"}, "scopes": []string{"data:read"}, "identity_id": ec.identity.ID,
		}, tenantHeaders(ec.acct, ec.proj))
		require.Equal(t, http.StatusCreated, resp.StatusCode)

		_, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysRefused), "got %v", err)
	})

	t.Run("a seeded client is refused", func(t *testing.T) {
		acct, proj := uid("ck-seed-acct"), uid("ck-seed-proj")
		svc := seedServiceIdentity(t, acct, proj)
		key := generateKey(t)
		require.NoError(t, testZeroIDServer.EnsureClient(ctx, zeroid.OAuthClientConfig{
			ClientID: uid("ck-seed"), Name: "seed", IdentityID: svc.ID,
			TokenEndpointAuthMethod: "private_key_jwt", JWKS: keySet(t, map[string]*ecdsa.PrivateKey{"s": key}),
			GrantTypes: []string{"client_credentials"}, Scopes: []string{"svc:ping"},
		}))
		_, err := testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: acct, WIMSEURI: svc.WIMSEURI, JWKS: keySet(t, map[string]*ecdsa.PrivateKey{"x": generateKey(t)}),
		})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysRefused), "got %v", err)
	})

	t.Run("a client that authenticates with its identity's key is refused", func(t *testing.T) {
		ec := newEdgeClient(t)
		_, err := testDB.NewUpdate().TableExpr("oauth_clients").
			Set("token_endpoint_auth_method = 'private_key_jwt'").Set("client_secret = ''").
			Set("jwks = ?::jsonb", string(keySet(t, map[string]*ecdsa.PrivateKey{ec.identity.ID: generateKey(t)}))).
			Set("uses_identity_key = true").
			Where("client_id = ?", ec.clientID).Exec(ctx)
		require.NoError(t, err)

		_, err = ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysRefused), "got %v", err)
		marked, _, err := storedClient(ec.clientID)
		require.NoError(t, err)
		assert.True(t, marked, "nothing may change")
	})

	t.Run("a kid equal to the identity's id is refused", func(t *testing.T) {
		// One P-256 key under the identity's id is the shape of a credential
		// binding's client: the identity key sync would adopt the client and
		// overwrite its keys.
		ec := newEdgeClient(t)
		_, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{ec.identity.ID: generateKey(t)})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysInvalid), "got %v", err)
		assert.NotEmpty(t, clientRowByClientID(t, ec.clientID).ClientSecret, "nothing may change")
	})

	t.Run("private key material is refused", func(t *testing.T) {
		ec := newEdgeClient(t)
		priv, err := jwk.Import[jwk.Key](generateKey(t))
		require.NoError(t, err)
		require.NoError(t, priv.Set(jwk.KeyIDKey, "p"))
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(priv))
		raw, err := json.Marshal(set)
		require.NoError(t, err)

		_, err = testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: ec.acct, WIMSEURI: ec.identity.WIMSEURI, JWKS: raw,
		})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysInvalid), "got %v", err)
		assert.NotEmpty(t, clientRowByClientID(t, ec.clientID).ClientSecret)
	})
}

// Light slice 3b review (L1, ZeroID token revocation): a re-key is atomic
// against a concurrent credential write, and tokens issued with the previous
// credential stop working at once.
func TestSetIdentityClientKeys_ConcurrencyAndRevocation(t *testing.T) {
	ctx := context.Background()

	t.Run("tokens issued with the previous credential are revoked", func(t *testing.T) {
		ec := newEdgeClient(t)
		status, before := ccToken(t, map[string]any{
			"grant_type": "client_credentials", "client_id": ec.clientID, "client_secret": ec.secret, "scope": "data:read",
		})
		require.Equal(t, http.StatusOK, status, "%v", before)
		old := before["access_token"].(string)
		require.True(t, introspect(t, old)["active"].(bool), "precondition: the secret's token is active")

		_, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)})
		require.NoError(t, err)

		assert.False(t, introspect(t, old)["active"].(bool), "a token minted with the deleted secret must be revoked")
	})

	t.Run("a secret rotation between the read and the write wins; the re-key is refused, not merged", func(t *testing.T) {
		ec := newEdgeClient(t)
		row := clientRowByClientID(t, ec.clientID)

		var rotated string
		_, err := testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: ec.acct, WIMSEURI: ec.identity.WIMSEURI, JWKS: keySet(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)}),
			// Check runs after the client is read and before it is written:
			// the one window a concurrent rotation can land in.
			Check: func(*domain.Identity, *domain.OAuthClient) error {
				resp := post(t, adminPath("/oauth/clients/"+row.ID+"/rotate-secret"), nil, tenantHeaders(ec.acct, ec.proj))
				require.Equal(t, http.StatusOK, resp.StatusCode)
				rotated = decode(t, resp)["client_secret"].(string)
				return nil
			},
		})
		require.True(t, errors.Is(err, zeroid.ErrClientKeysConflict), "got %v", err)

		after := clientRowByClientID(t, ec.clientID)
		assert.Equal(t, "client_secret_post", after.TokenEndpointAuthMethod, "the re-key must not have been written over the rotation")
		status, body := ccToken(t, map[string]any{
			"grant_type": "client_credentials", "client_id": ec.clientID, "client_secret": rotated, "scope": "data:read",
		})
		assert.Equal(t, http.StatusOK, status, "the rotated secret is the client's credential: %v", body)

		// A retry, now that nothing races it, re-keys.
		_, err = ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)})
		require.NoError(t, err)
		assert.Empty(t, clientRowByClientID(t, ec.clientID).ClientSecret)
	})

	t.Run("a client deleted between the read and the write is not found, not a conflict", func(t *testing.T) {
		ec := newEdgeClient(t)
		row := clientRowByClientID(t, ec.clientID)

		_, err := testZeroIDServer.SetIdentityClientKeys(ctx, zeroid.IdentityClientKeys{
			AccountID: ec.acct, WIMSEURI: ec.identity.WIMSEURI, JWKS: keySet(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)}),
			Check: func(*domain.Identity, *domain.OAuthClient) error {
				resp, err := doRaw(t, http.MethodDelete, adminPath("/oauth/clients/"+row.ID), nil, tenantHeaders(ec.acct, ec.proj))
				require.NoError(t, err)
				_ = resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				return nil
			},
		})
		assert.True(t, errors.Is(err, zeroid.ErrClientKeysNotFound), "got %v", err)
	})

	t.Run("a secret rotation of a client re-keyed since it was read is refused, not resurrected", func(t *testing.T) {
		ec := newEdgeClient(t)
		row := clientRowByClientID(t, ec.clientID)

		_, err := ec.rekey(t, map[string]*ecdsa.PrivateKey{"k1": generateKey(t)})
		require.NoError(t, err)

		// The route reads the client again, sees private_key_jwt and refuses;
		// what matters is that no secret is ever written back.
		resp := post(t, adminPath("/oauth/clients/"+row.ID+"/rotate-secret"), nil, tenantHeaders(ec.acct, ec.proj))
		_ = resp.Body.Close()
		assert.NotEqual(t, http.StatusOK, resp.StatusCode)
		after := clientRowByClientID(t, ec.clientID)
		assert.Empty(t, after.ClientSecret)
		assert.Equal(t, "private_key_jwt", after.TokenEndpointAuthMethod)
	})
}
