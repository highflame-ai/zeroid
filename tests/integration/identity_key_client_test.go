package integration_test

// The OAuth client a credential binding creates has no key of its own: it
// authenticates with its identity's key. These tests pin that it is the
// identity's CURRENT key, on both person grants and through every way a key
// changes: the new key authenticates at once and the replaced key is
// invalid_client at once. A client whose copy of the key is already out of
// date heals without a manual step, linking the binding again leaves no stale
// copy, a client registered with keys of its own keeps them, and an identity
// with no usable key authenticates no client.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/mockidp"
	"github.com/highflame-ai/zeroid/migrations"
)

// boundGrant is a person grant on which an agent presents the OAuth client
// its credential binding created.
type boundGrant struct {
	f        *dbFederation
	tn       tiTenant
	rowID    string
	agent    tiAgent
	clientID string
	// present runs the grant once, authenticating the client with key.
	present func(t *testing.T, key *ecdsa.PrivateKey) tokenResponse
}

// personIDToken is a person's ID token from the fixture's external IdP, for
// the app aud (the client the agent presents).
func personIDToken(t *testing.T, p *p1cFixture, aud string) string {
	t.Helper()
	return p.idToken(t, mockidp.ProfileEntraIDToken, map[string]any{"aud": aud})
}

// idTokenGrant is the token exchange of a person's ID token.
func idTokenGrant(t *testing.T) boundGrant {
	t.Helper()
	p := newP1C(t)
	return boundGrant{
		f: p.f, tn: p.tn, rowID: p.rowID, agent: p.agent, clientID: p.appID,
		present: func(t *testing.T, key *ecdsa.PrivateKey) tokenResponse {
			t.Helper()
			return postFederation(t, p.f.http.URL, merged(
				idTokenExchangeBody(personIDToken(t, p, p.appID)), clientCreds(t, p.appID, key)))
		},
	}
}

// idJAGGrant is the jwt-bearer redemption of an ID-JAG.
func idJAGGrant(t *testing.T) boundGrant {
	t.Helper()
	p := newP1B(t)
	return boundGrant{
		f: p.f, tn: p.tn, rowID: p.rowID, agent: p.agent, clientID: p.clientID,
		present: func(t *testing.T, key *ecdsa.PrivateKey) tokenResponse {
			t.Helper()
			return postFederation(t, p.f.http.URL, merged(map[string]any{
				"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
				"assertion":  p.idJAG(t, nil),
			}, clientCreds(t, p.clientID, key)))
		},
	}
}

// keyChange replaces the agent's key, current, with next.
type keyChange func(t *testing.T, g boundGrant, current, next *ecdsa.PrivateKey)

// selfRotation: the agent rotates its own key with its own token and a proof
// of each key (POST /agents/self/public-key).
func selfRotation(t *testing.T, g boundGrant, current, next *ecdsa.PrivateKey) {
	t.Helper()
	resp := jwtBearerScope(t, buildAssertion(t, current, g.agent.wimse), "")
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "the agent's own token: %v", body)
	token, _ := body["access_token"].(string)
	resp = enrollOwnKey(t, token, map[string]any{
		"new_public_key_pem": ecPublicKeyPEM(t, next),
		"new_key_proof":      selfKeyProof(t, next, g.agent.wimse, nil),
		"current_key_proof":  selfKeyProof(t, current, g.agent.wimse, next),
	})
	body = decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "rotation: %v", body)
}

// adminForceSet: an admin force-sets the agent's key (PATCH /agents/registry/{id}).
func adminForceSet(t *testing.T, g boundGrant, _, next *ecdsa.PrivateKey) {
	t.Helper()
	status, body := g.f.call(t, http.MethodPatch, "/agents/registry/"+g.agent.id,
		map[string]any{"public_key_pem": ecPublicKeyPEM(t, next)}, g.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
}

// identityUpdate: an identity update names a new key (PATCH /identities/{id}).
func identityUpdate(t *testing.T, g boundGrant, _, next *ecdsa.PrivateKey) {
	t.Helper()
	status, body := g.f.call(t, http.MethodPatch, "/identities/"+g.agent.id,
		map[string]any{"public_key_pem": ecPublicKeyPEM(t, next)}, g.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
}

// assertAuthenticates: key authenticates the client and the grant mints.
func assertAuthenticates(t *testing.T, g boundGrant, key *ecdsa.PrivateKey, msg string) {
	t.Helper()
	resp := g.present(t, key)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", msg, resp.RawBody)
	assert.NotEmpty(t, resp.AccessToken, msg)
}

// assertClientRefused: key does not authenticate the client.
func assertClientRefused(t *testing.T, g boundGrant, key *ecdsa.PrivateKey, msg string) {
	t.Helper()
	resp := g.present(t, key)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%s: %s", msg, resp.RawBody)
	assert.Equal(t, "invalid_client", resp.Error, "%s: %s", msg, resp.RawBody)
	assert.Empty(t, resp.AccessToken, msg)
}

// storedClient reads what the store holds for a client: its mark and its jwks.
func storedClient(clientID string) (marked bool, jwks string, err error) {
	err = testDB.NewSelect().TableExpr("oauth_clients").
		ColumnExpr("uses_identity_key").ColumnExpr("jwks::text").
		Where("client_id = ?", clientID).
		Scan(context.Background(), &marked, &jwks)
	return marked, jwks, err
}

// assertKeyCopy: the client is marked as using its identity's key, and the
// copy it stores is key, under the identity's id.
func assertKeyCopy(t *testing.T, clientID, identityID string, key *ecdsa.PrivateKey) {
	t.Helper()
	marked, raw, err := storedClient(clientID)
	if !assert.NoError(t, err, "read the client row") {
		return
	}
	assert.True(t, marked, "the client uses its identity's key")
	set, err := jwk.Parse([]byte(raw))
	if !assert.NoError(t, err, "the stored jwks parses") || !assert.Equal(t, 1, set.Len(), "one key") {
		return
	}
	stored, _ := set.Key(0)
	kid, _ := stored.KeyID()
	assert.Equal(t, identityID, kid, "the copy carries the identity's id as kid")
	assert.Equal(t, thumbprint(t, &key.PublicKey), keyThumbprint(t, stored), "the copy is the identity's current key")
}

func thumbprint(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	key, err := jwk.Import[jwk.Key](pub)
	require.NoError(t, err)
	return keyThumbprint(t, key)
}

func keyThumbprint(t *testing.T, key jwk.Key) string {
	t.Helper()
	sum, err := key.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return string(sum)
}

// setKeyInStore writes the identity's key past every path that changes a key,
// which leaves the copies its clients hold out of date.
func setKeyInStore(t *testing.T, identityID, publicKeyPEM string) {
	t.Helper()
	_, err := testDB.NewUpdate().TableExpr("identities").
		Set("public_key_pem = ?", publicKeyPEM).
		Where("id = ?", identityID).
		Exec(context.Background())
	require.NoError(t, err)
}

// makeLegacyStale puts g's client in the state a client a binding created
// before uses_identity_key existed is in once its identity's key was
// replaced: not marked, holding a copy of the replaced key, while the
// identity holds next. The replaced key authenticates it and next does not.
func makeLegacyStale(t *testing.T, g boundGrant, next *ecdsa.PrivateKey) {
	t.Helper()
	setKeyInStore(t, g.agent.id, ecPublicKeyPEM(t, next))
	_, err := testDB.NewUpdate().TableExpr("oauth_clients").
		Set("uses_identity_key = false").
		Where("client_id = ?", g.clientID).
		Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, g.present(t, g.agent.key).StatusCode, "the stale client accepts the replaced key")
	require.Equal(t, http.StatusUnauthorized, g.present(t, next).StatusCode, "and refuses the identity's key")
}

// applyMigration088 runs migration 088 again, as an upgrade does. It is
// idempotent.
func applyMigration088(t *testing.T) {
	t.Helper()
	up, err := migrations.FS.ReadFile("088_oauth_client_uses_identity_key.up.sql")
	require.NoError(t, err)
	_, err = testDB.ExecContext(context.Background(), string(up))
	require.NoError(t, err)
}

// relink deletes the binding that created g's client and binds the client
// again: the client exists, so it is confirmed rather than created.
func relink(t *testing.T, g boundGrant) {
	t.Helper()
	status, list := g.f.call(t, http.MethodGet, "/external-issuers/"+g.rowID+"/bindings", nil, g.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", list)
	var bindingID string
	for _, it := range list["items"].([]any) {
		if b := it.(map[string]any); b["subject_key"] == g.clientID {
			bindingID, _ = b["id"].(string)
		}
	}
	require.NotEmpty(t, bindingID, "the binding that created the client")
	status, body := g.f.call(t, http.MethodDelete, "/external-issuers/"+g.rowID+"/bindings/"+bindingID, nil, g.tn.headers)
	require.Equal(t, http.StatusNoContent, status, "%v", body)
	status, body = g.f.bind(t, g.tn, g.rowID, g.clientID, g.agent.id, true)
	require.Equal(t, http.StatusCreated, status, "%v", body)
	assert.Equal(t, map[string]any{"client_id": g.clientID, "created": false}, body["oauth_client"],
		"the existing client is confirmed, not created")
}

var boundGrants = []struct {
	name  string
	build func(*testing.T) boundGrant
}{
	{"token exchange of an ID token", idTokenGrant},
	{"jwt-bearer redemption of an ID-JAG", idJAGGrant},
}

// TestBindingClient_KeyChangeTakesEffectAtOnce: on both person grants and
// through every way an identity's key changes, the new key authenticates the
// client at once and the replaced key stops at once. Before the fix the
// client kept the key it was created with, so the new key was invalid_client.
func TestBindingClient_KeyChangeTakesEffectAtOnce(t *testing.T) {
	changes := []struct {
		name   string
		change keyChange
	}{
		{"self-service rotation", selfRotation},
		{"admin force-set", adminForceSet},
		{"identity update", identityUpdate},
	}
	for _, gr := range boundGrants {
		for _, ch := range changes {
			t.Run(gr.name+"/"+ch.name, func(t *testing.T) {
				g := gr.build(t)
				old := g.agent.key
				assertAuthenticates(t, g, old, "the client authenticates with the identity's key")
				assertKeyCopy(t, g.clientID, g.agent.id, old)

				next := generateKey(t)
				ch.change(t, g, old, next)

				assertAuthenticates(t, g, next, "the new key authenticates the client at once")
				assertClientRefused(t, g, old, "the replaced key no longer authenticates the client")
				assertKeyCopy(t, g.clientID, g.agent.id, next)
			})
		}
	}
}

// TestBindingClient_RelinkLeavesNoStaleCopy: linking the binding again when
// the client's copy of the key is out of date gives it the identity's key.
func TestBindingClient_RelinkLeavesNoStaleCopy(t *testing.T) {
	g := idJAGGrant(t)
	old, next := g.agent.key, generateKey(t)
	setKeyInStore(t, g.agent.id, ecPublicKeyPEM(t, next))

	relink(t, g)

	assertAuthenticates(t, g, next, "the identity's key authenticates the client")
	assertClientRefused(t, g, old, "the replaced key does not")
	assertKeyCopy(t, g.clientID, g.agent.id, next)
}

// TestBindingClient_StaleCopyHeals: a client a binding created before
// uses_identity_key existed, whose copy of the key is already out of date,
// heals with no manual step: at the upgrade, at the identity's next key
// change, or when its binding is linked again.
func TestBindingClient_StaleCopyHeals(t *testing.T) {
	t.Run("at the upgrade", func(t *testing.T) {
		g := idTokenGrant(t)
		old, next := g.agent.key, generateKey(t)
		makeLegacyStale(t, g, next)

		applyMigration088(t)

		assertAuthenticates(t, g, next, "the identity's key authenticates the client")
		assertClientRefused(t, g, old, "the replaced key does not")
		marked, _, err := storedClient(g.clientID)
		require.NoError(t, err)
		assert.True(t, marked, "the upgrade marks the client")
	})

	t.Run("at the identity's next key change", func(t *testing.T) {
		g := idJAGGrant(t)
		old, next := g.agent.key, generateKey(t)
		makeLegacyStale(t, g, next)

		third := generateKey(t)
		identityUpdate(t, g, next, third)

		assertAuthenticates(t, g, third, "the new key authenticates the client")
		assertClientRefused(t, g, old, "the key the copy held does not")
		assertClientRefused(t, g, next, "nor the key it replaced")
		assertKeyCopy(t, g.clientID, g.agent.id, third)
	})

	t.Run("when its binding is linked again", func(t *testing.T) {
		g := idJAGGrant(t)
		old, next := g.agent.key, generateKey(t)
		makeLegacyStale(t, g, next)

		relink(t, g)

		assertAuthenticates(t, g, next, "the identity's key authenticates the client")
		assertClientRefused(t, g, old, "the replaced key does not")
		assertKeyCopy(t, g.clientID, g.agent.id, next)
	})
}

// TestBindingClient_OwnKeysAreKept: a client linked to the identity but
// registered with keys of its own keeps verifying against them, whatever
// happens to the identity's key. It is named and shaped like the client a
// binding creates, so only its kid tells it apart: the strictest case for
// the upgrade, the key-change and the relink paths, none of which may take
// it for a binding's client.
func TestBindingClient_OwnKeysAreKept(t *testing.T) {
	p := newP1C(t)
	app := uid("app-own-keys")
	status, body := p.f.bind(t, p.tn, p.rowID, app, p.agent.id, false)
	require.Equal(t, http.StatusCreated, status, "%v", body)
	ownKey := generateKey(t)
	resp := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":                  app,
		"name":                       "IdP client for " + p.agent.extID,
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks":                       clientJWKS(t, ownKey),
		"grant_types":                []string{"urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"identity_id":                p.agent.id,
	}, p.tn.headers)
	created := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)

	g := boundGrant{
		f: p.f, tn: p.tn, rowID: p.rowID, agent: p.agent, clientID: app,
		present: func(t *testing.T, key *ecdsa.PrivateKey) tokenResponse {
			t.Helper()
			return postFederation(t, p.f.http.URL, merged(idTokenExchangeBody(personIDToken(t, p, app)), clientCreds(t, app, key)))
		},
	}
	assertAuthenticates(t, g, ownKey, "the client's own key authenticates it")
	assertClientRefused(t, g, p.agent.key, "the identity's key does not")
	_, before, err := storedClient(app)
	require.NoError(t, err)

	unchanged := func(t *testing.T, step string) {
		t.Helper()
		marked, now, err := storedClient(app)
		require.NoError(t, err)
		assert.False(t, marked, "%s: the client is not taken for one that uses its identity's key", step)
		assert.JSONEq(t, before, now, "%s: its keys are not touched", step)
		assertAuthenticates(t, g, ownKey, step+": its own key still authenticates it")
	}

	next := generateKey(t)
	identityUpdate(t, g, p.agent.key, next)
	unchanged(t, "after the identity's key changed")
	assertClientRefused(t, g, next, "the identity's new key does not authenticate it")

	applyMigration088(t)
	unchanged(t, "after the upgrade")

	status, body = p.f.call(t, http.MethodPost, "/external-issuers/"+p.rowID+"/bindings", map[string]any{
		"subject_key": uid("own-keys-subject"), "identity_id": p.agent.id,
		"oauth_client": map[string]any{"client_id": app},
	}, p.tn.headers)
	require.Equal(t, http.StatusCreated, status, "%v", body)
	assert.Equal(t, map[string]any{"client_id": app, "created": false}, body["oauth_client"])
	unchanged(t, "after the binding confirmed it")
}

// TestBindingClient_FailsClosed: an identity with no usable key authenticates
// no client, with any key, and an identity that is not active is refused as
// before, even with its current key.
func TestBindingClient_FailsClosed(t *testing.T) {
	t.Run("the identity has no key", func(t *testing.T) {
		g := idJAGGrant(t)
		setKeyInStore(t, g.agent.id, "")
		assertClientRefused(t, g, g.agent.key, "a key the identity no longer has does not authenticate the client")
	})

	t.Run("the identity's key does not parse", func(t *testing.T) {
		g := idTokenGrant(t)
		setKeyInStore(t, g.agent.id, "-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n")
		assertClientRefused(t, g, g.agent.key, "no key authenticates the client")
	})

	t.Run("the identity is suspended", func(t *testing.T) {
		g := idJAGGrant(t)
		status, body := g.f.call(t, http.MethodPatch, "/identities/"+g.agent.id,
			map[string]any{"status": "suspended"}, g.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		requireRefused(t, g.present(t, g.agent.key), "invalid_grant")
	})
}

// TestBindingClient_CopyShape: the copy a binding writes is the shape it has
// always written, one ES256 signing key whose kid is the identity's id, which
// is the shape migration 088 recognises.
func TestBindingClient_CopyShape(t *testing.T) {
	g := idJAGGrant(t)
	var raw string
	require.NoError(t, testDB.NewSelect().TableExpr("oauth_clients").ColumnExpr("jwks::text").
		Where("client_id = ?", g.clientID).Scan(context.Background(), &raw))
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &doc))
	require.Len(t, doc.Keys, 1)
	assert.Equal(t, g.agent.id, doc.Keys[0]["kid"])
	assert.Equal(t, "EC", doc.Keys[0]["kty"])
	assert.Equal(t, "P-256", doc.Keys[0]["crv"])
	assert.Equal(t, "ES256", doc.Keys[0]["alg"])
	assert.Equal(t, "sig", doc.Keys[0]["use"])
}
