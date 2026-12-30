package service

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// Unit tests for clients that use their identity's key
// (domain.OAuthClient.UsesIdentityKey). The integration suite drives the same
// properties end to end, through every key-change path and both person grants.

const identityKeyTestID = "6b0f3c1e-8f1a-4f2b-9a51-3d6c2e1f0a77"

// identityKeyClient is a client that uses identity identityKeyTestID's key,
// holding stale as its copy of it.
func identityKeyClient(t *testing.T, clientID string, stale *ecdsa.PrivateKey) *domain.OAuthClient {
	t.Helper()
	id := identityKeyTestID
	c := privateKeyJWTClient(t, clientID, stale)
	c.IdentityID = &id
	c.UsesIdentityKey = true
	return c
}

// identityWithKey stands in for the identity store: the identity's current
// key is publicKeyPEM.
func identityWithKey(publicKeyPEM string) func(context.Context, string) (*domain.Identity, error) {
	return func(_ context.Context, id string) (*domain.Identity, error) {
		if id != identityKeyTestID {
			return nil, fmt.Errorf("failed to get linked identity: %w", sql.ErrNoRows)
		}
		return &domain.Identity{ID: id, PublicKeyPEM: publicKeyPEM, Status: domain.IdentityStatusActive}, nil
	}
}

func pemOf(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// The fix itself: the client verifies against the key the identity has now,
// not against the copy stored when the client was created. The replaced key
// is refused and the current one accepted, with the copy still holding the
// replaced key.
func TestIdentityKeyClient_VerifiesAgainstTheIdentitysCurrentKey(t *testing.T) {
	t.Parallel()
	replaced, current := newECKey(t), newECKey(t)
	svc := clientAssertionSvc(newFakeReplay())
	svc.identityKeyLookup = identityWithKey(spkiPEM(t, current))
	client := identityKeyClient(t, "bound-client", replaced)

	err := svc.verifyClientAssertion(context.Background(), client, "bound-client",
		mintAssertion(t, replaced, "bound-client", assertionOpts{jti: "replaced"}), clientAssertionTypeJWTBearer)
	requireInvalidClient(t, err)

	require.NoError(t, svc.verifyClientAssertion(context.Background(), client, "bound-client",
		mintAssertion(t, current, "bound-client", assertionOpts{jti: "current"}), clientAssertionTypeJWTBearer))
}

// Each assertion is verified against the identity's key as it is at that
// moment: a key change between two requests applies to the second.
func TestIdentityKeyClient_FollowsAKeyChangeBetweenRequests(t *testing.T) {
	t.Parallel()
	first, second := newECKey(t), newECKey(t)
	svc := clientAssertionSvc(newFakeReplay())
	key := spkiPEM(t, first)
	svc.identityKeyLookup = func(ctx context.Context, id string) (*domain.Identity, error) {
		return identityWithKey(key)(ctx, id)
	}
	client := identityKeyClient(t, "bound-client", first)

	require.NoError(t, svc.verifyClientAssertion(context.Background(), client, "bound-client",
		mintAssertion(t, first, "bound-client", assertionOpts{jti: "one"}), clientAssertionTypeJWTBearer))

	key = spkiPEM(t, second)
	requireInvalidClient(t, svc.verifyClientAssertion(context.Background(), client, "bound-client",
		mintAssertion(t, first, "bound-client", assertionOpts{jti: "two"}), clientAssertionTypeJWTBearer))
	require.NoError(t, svc.verifyClientAssertion(context.Background(), client, "bound-client",
		mintAssertion(t, second, "bound-client", assertionOpts{jti: "three"}), clientAssertionTypeJWTBearer))
}

// A client signs with whatever kind of key its identity has.
func TestIdentityKeyClient_StrongerKeys(t *testing.T) {
	t.Parallel()
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, domain.MinAgentRSAKeyBits)
	require.NoError(t, err)

	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	for alg, key := range map[jwa.SignatureAlgorithm]crypto.Signer{jwa.ES384(): p384, jwa.RS256(): rsaKey, jwa.MLDSA65(): mldsa65} {
		svc := clientAssertionSvc(newFakeReplay())
		svc.identityKeyLookup = identityWithKey(pemOf(t, key.Public()))
		tok, err := jwt.ParseInsecure([]byte(mintAssertion(t, newECKey(t), "bound-client", assertionOpts{})))
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
		require.NoError(t, err)
		require.NoError(t, svc.verifyClientAssertion(context.Background(), identityKeyClient(t, "bound-client", newECKey(t)),
			"bound-client", string(signed), clientAssertionTypeJWTBearer), alg)

		// The copy stored on the client must pass the registration checks too.
		jwks, err := identityJWKS(&domain.Identity{ID: identityKeyTestID, PublicKeyPEM: pemOf(t, key.Public())})
		require.NoError(t, err)
		require.NoError(t, validatePublicSigningJWKS(jwks))
	}
}

// Every way the identity's key can be unusable refuses the client: the copy
// it holds is never a fallback.
func TestIdentityKeyClient_FailsClosed(t *testing.T) {
	t.Parallel()
	copyKey := newECKey(t)
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name   string
		lookup func(context.Context, string) (*domain.Identity, error)
		client func(*domain.OAuthClient)
		code   string
		status int
	}{
		{
			name: "the identity does not exist",
			lookup: func(context.Context, string) (*domain.Identity, error) {
				return nil, fmt.Errorf("wrapped: %w", sql.ErrNoRows)
			},
			code: oautherror.InvalidClient, status: http.StatusUnauthorized,
		},
		{
			name:   "the identity cannot be loaded",
			lookup: func(context.Context, string) (*domain.Identity, error) { return nil, errors.New("connection refused") },
			code:   oautherror.ServerError, status: http.StatusInternalServerError,
		},
		{name: "the identity has no key", lookup: identityWithKey(""), code: oautherror.InvalidClient, status: http.StatusUnauthorized},
		{name: "the identity's key is not PEM", lookup: identityWithKey("not a key"), code: oautherror.InvalidClient, status: http.StatusUnauthorized},
		{name: "the identity's key is P-521", lookup: identityWithKey(pemOf(t, &p521.PublicKey)), code: oautherror.InvalidClient, status: http.StatusUnauthorized},
		{name: "the identity's key is Ed25519", lookup: identityWithKey(pemOf(t, edPub)), code: oautherror.InvalidClient, status: http.StatusUnauthorized},
		{
			name:   "the client is linked to no identity",
			lookup: identityWithKey(spkiPEM(t, copyKey)),
			client: func(c *domain.OAuthClient) { c.IdentityID = nil },
			code:   oautherror.InvalidClient, status: http.StatusUnauthorized,
		},
		{
			name:   "the client also names a jwks_uri",
			lookup: identityWithKey(spkiPEM(t, copyKey)),
			client: func(c *domain.OAuthClient) { c.JWKSURI = "https://keys.example/jwks.json" },
			code:   oautherror.InvalidClient, status: http.StatusUnauthorized,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := clientAssertionSvc(newFakeReplay())
			svc.identityKeyLookup = tc.lookup
			client := identityKeyClient(t, "bound-client", copyKey)
			if tc.client != nil {
				tc.client(client)
			}
			// Signed with the key the client's copy holds: it must not
			// authenticate when the identity's own key cannot be used.
			err := svc.verifyClientAssertion(context.Background(), client, "bound-client",
				mintAssertion(t, copyKey, "bound-client", assertionOpts{}), clientAssertionTypeJWTBearer)
			requireOAuthError(t, err, tc.code, tc.status)
		})
	}
}

// A client linked to an identity but registered with keys of its own is
// verified against those keys: the identity store is not even read.
func TestIdentityKeyClient_OwnKeysWhenNotMarked(t *testing.T) {
	t.Parallel()
	own, identityKey := newECKey(t), newECKey(t)
	svc := clientAssertionSvc(newFakeReplay())
	svc.identityKeyLookup = func(context.Context, string) (*domain.Identity, error) {
		t.Error("the identity store is read for a client with keys of its own")
		return &domain.Identity{ID: identityKeyTestID, PublicKeyPEM: spkiPEM(t, identityKey)}, nil
	}
	client := identityKeyClient(t, "own-keys", own)
	client.UsesIdentityKey = false

	require.NoError(t, svc.verifyClientAssertion(context.Background(), client, "own-keys",
		mintAssertion(t, own, "own-keys", assertionOpts{jti: "own"}), clientAssertionTypeJWTBearer))
	requireInvalidClient(t, svc.verifyClientAssertion(context.Background(), client, "own-keys",
		mintAssertion(t, identityKey, "own-keys", assertionOpts{jti: "identity"}), clientAssertionTypeJWTBearer))
}

// The key set a binding stores and the key set authentication builds are one
// shape: one ES256 signing key, its kid the identity's id.
func TestIdentityKeySetOf_Shape(t *testing.T) {
	t.Parallel()
	key := newECKey(t)
	identity := &domain.Identity{ID: identityKeyTestID, PublicKeyPEM: spkiPEM(t, key)}

	raw, err := identityJWKS(identity)
	require.NoError(t, err)
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Keys, 1)
	for member, want := range map[string]string{"kid": identityKeyTestID, "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig"} {
		require.Equal(t, want, doc.Keys[0][member], member)
	}

	set, err := identityKeySetOf(identity)
	require.NoError(t, err)
	require.Equal(t, 1, set.Len())
	got, _ := set.Key(0)
	want, err := jwk.Import[jwk.Key](&key.PublicKey)
	require.NoError(t, err)
	gotSum, err := got.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	wantSum, err := want.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, wantSum, gotSum, "the identity's key")

	_, err = identityKeySetOf(&domain.Identity{ID: identityKeyTestID})
	require.ErrorIs(t, err, errIdentityHasNoKey)
}

// A client cannot be registered, or rewritten, as using its identity's key
// unless it can: linked to an identity, private_key_jwt, no jwks_uri.
func TestValidateUsesIdentityKey(t *testing.T) {
	t.Parallel()
	require.NoError(t, validateUsesIdentityKey(true, clientAuthMethodPrivateKeyJWT, ""))
	for name, err := range map[string]error{
		"no identity":   validateUsesIdentityKey(false, clientAuthMethodPrivateKeyJWT, ""),
		"a secret":      validateUsesIdentityKey(true, "client_secret_basic", ""),
		"no credential": validateUsesIdentityKey(true, "none", ""),
		"a jwks_uri":    validateUsesIdentityKey(true, clientAuthMethodPrivateKeyJWT, "https://keys.example/jwks.json"),
	} {
		require.ErrorIs(t, err, ErrInvalidClientMetadata, name)
	}

	key := newECKey(t)
	svc := NewOAuthClientService(nil)
	_, _, err := svc.RegisterClient(context.Background(), RegisterClientRequest{
		ClientID: "no-identity", Name: "no identity", TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT,
		JWKS: inlineJWKS(t, key), UsesIdentityKey: true,
	})
	require.ErrorIs(t, err, ErrInvalidClientMetadata, "registration refuses it before any write")

	client := identityKeyClient(t, "update", key)
	client.IdentityID = nil
	require.ErrorIs(t, svc.UpdateClient(context.Background(), client), ErrInvalidClientMetadata,
		"an update refuses it before any write")
}

// Linking a binding again re-reads the identity under a lock in the binding's
// transaction; an identity gone by then is the binding's own 422.
func TestIdentityForClient(t *testing.T) {
	t.Parallel()
	identity := &domain.Identity{ID: identityKeyTestID, AccountID: "acct"}

	unlocked := &ExternalIssuerService{}
	got, err := unlocked.identityForClient(context.Background(), identity)
	require.NoError(t, err)
	require.Same(t, identity, got, "without the lock wired, the identity as read")

	fresh := &domain.Identity{ID: identityKeyTestID, AccountID: "acct", PublicKeyPEM: "current"}
	locked := &ExternalIssuerService{cfg: ExternalIssuerServiceConfig{
		IdentityForShare: func(_ context.Context, id, accountID string) (*domain.Identity, error) {
			require.Equal(t, identityKeyTestID, id)
			require.Equal(t, "acct", accountID)
			return fresh, nil
		},
	}}
	got, err = locked.identityForClient(context.Background(), identity)
	require.NoError(t, err)
	require.Same(t, fresh, got, "the identity as the lock read it")

	gone := &ExternalIssuerService{cfg: ExternalIssuerServiceConfig{
		IdentityForShare: func(context.Context, string, string) (*domain.Identity, error) {
			return nil, fmt.Errorf("failed to get identity: %w", sql.ErrNoRows)
		},
	}}
	_, err = gone.identityForClient(context.Background(), identity)
	var apiErr *IssuerAPIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusUnprocessableEntity, apiErr.Status)
	require.Equal(t, "identity_not_found", apiErr.Code)
}

// An identity with no usable key has no copy to write: confirming its client
// writes nothing (no store is wired here, so a write would panic).
func TestSyncIdentityKeyCopies_NothingToWriteWithoutAKey(t *testing.T) {
	t.Parallel()
	svc := &ExternalIssuerService{}
	require.NoError(t, svc.syncIdentityKeyCopies(context.Background(), &domain.Identity{ID: identityKeyTestID}))
	require.NoError(t, svc.syncIdentityKeyCopies(context.Background(), &domain.Identity{ID: identityKeyTestID, PublicKeyPEM: "not a key"}))
}
