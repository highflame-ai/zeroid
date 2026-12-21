package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/domain"
)

// A client that uses its identity's key (domain.OAuthClient.UsesIdentityKey)
// has no key of its own. A credential binding creates one for the agent it
// binds: private_key_jwt, linked to the agent's identity, verified with the
// identity's registered public key. That key can change (self-service
// rotation, an admin force-set, an identity update), so the client is verified
// against the key the identity has when the client authenticates, never
// against a copy.
//
// The client row still carries a copy in its jwks column, because the column
// is what the client API shows and what a private_key_jwt registration must
// hold. Every key change rewrites the copy in the transaction that changes the
// key (postgres.OAuthClientRepository.SyncIdentityKeyCopies), and linking a
// binding again rewrites it too, so the copy shows the key in force. Client
// authentication does not read it.

// errIdentityHasNoKey: the identity has no registered public key.
var errIdentityHasNoKey = errors.New("the identity has no registered public key")

// identityKeySetOf renders an identity's registered public key as the JWK Set
// a client that uses the identity's key is verified against: one ES256
// signing key, its kid the identity's id.
func identityKeySetOf(identity *domain.Identity) (jwk.Set, error) {
	if identity.PublicKeyPEM == "" {
		return nil, errIdentityHasNoKey
	}
	pub, err := parseECPublicKeyPEM(identity.PublicKeyPEM)
	if err != nil {
		return nil, err
	}
	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyIDKey, identity.ID); err != nil {
		return nil, fmt.Errorf("set the kid of the identity's key: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.ES256()); err != nil {
		return nil, fmt.Errorf("set the alg of the identity's key: %w", err)
	}
	if err := key.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		return nil, fmt.Errorf("set the use of the identity's key: %w", err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		return nil, err
	}
	return set, nil
}

// identityJWKS is identityKeySetOf as a client's jwks column stores it.
func identityJWKS(identity *domain.Identity) (json.RawMessage, error) {
	set, err := identityKeySetOf(identity)
	if err != nil {
		return nil, err
	}
	return json.Marshal(set)
}

// validateUsesIdentityKey refuses a client that is to use its identity's key
// but could not: one with no identity, one that does not authenticate with a
// key (private_key_jwt), or one that also names a jwks_uri, which would leave
// two key sets claiming the client.
func validateUsesIdentityKey(hasIdentity bool, authMethod, jwksURI string) error {
	switch {
	case !hasIdentity:
		return fmt.Errorf("%w: a client that uses its identity's key must be linked to an identity", ErrInvalidClientMetadata)
	case authMethod != clientAuthMethodPrivateKeyJWT:
		return fmt.Errorf("%w: a client that uses its identity's key authenticates with private_key_jwt", ErrInvalidClientMetadata)
	case jwksURI != "":
		return fmt.Errorf("%w: a client that uses its identity's key registers no jwks_uri", ErrInvalidClientMetadata)
	}
	return nil
}

// SyncIdentityKeyCopies rewrites the copy of identityID's key, to jwks, on the
// clients that authenticate with that key, and marks the clients a credential
// binding created before clients were marked. A client with keys of its own is
// not touched. See postgres.OAuthClientRepository.SyncIdentityKeyCopies.
func (s *OAuthClientService) SyncIdentityKeyCopies(ctx context.Context, identityID string, jwks json.RawMessage) (int64, error) {
	return s.repo.SyncIdentityKeyCopies(ctx, identityID, jwks)
}

// identityKeySet resolves the verification key of a client that uses its
// identity's key: the public key its linked identity has now. The copy in the
// client's jwks column is not read, so a key that was replaced stops verifying
// the moment the replacement is written.
//
// It fails closed. An identity that is gone, has no key, or has one that is
// not EC P-256 authenticates no client (invalid_client); a lookup that fails
// for any other reason is a server error, as an unreachable jwks_uri is. The
// identity's status is not checked here: each grant checks the status of the
// identity it acts for, and refuses an identity that is not active with its
// own error.
func (s *OAuthService) identityKeySet(ctx context.Context, client *domain.OAuthClient) (jwk.Set, error) {
	if client.IdentityID == nil || *client.IdentityID == "" {
		return nil, oauthUnauthorized("client authenticates with its identity's key but is linked to no identity", nil)
	}
	if client.JWKSURI != "" {
		// Registration refuses this combination, so the row was written
		// directly. Which key set the operator meant is unknowable.
		return nil, oauthUnauthorized(
			"client authenticates with its identity's key but also registers a jwks_uri; it cannot be both", nil)
	}
	lookup := s.identityKeyLookup
	if lookup == nil {
		if s.identitySvc == nil || s.identitySvc.repo == nil {
			return nil, oauthServerError("identity lookup is not configured", nil)
		}
		lookup = s.identitySvc.repo.GetLinkedByID
	}
	identity, err := lookup(ctx, *client.IdentityID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, oauthUnauthorized("the identity this client authenticates with does not exist", err)
		}
		return nil, oauthServerError("failed to load the identity this client authenticates with", err)
	}
	set, err := identityKeySetOf(identity)
	if err != nil {
		if errors.Is(err, errIdentityHasNoKey) {
			return nil, oauthUnauthorized("the identity this client authenticates with has no registered public key", nil)
		}
		return nil, oauthUnauthorized("the public key of the identity this client authenticates with is not a valid EC P-256 key", err)
	}
	return set, nil
}
