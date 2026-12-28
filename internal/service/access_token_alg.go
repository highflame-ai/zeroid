package service

import (
	"context"
	"crypto"
	"errors"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/signing"
)

type accessTokenKeyKey struct{}

// withAccessTokenKey carries the key a token request asked for to
// IssueCredential, so that no grant, a custom one included, can drop it and
// issue a token signed with the default instead.
func withAccessTokenKey(ctx context.Context, key signing.SigningKey) context.Context {
	return context.WithValue(ctx, accessTokenKeyKey{}, key)
}

// accessTokenKey is the key to sign an access token with: the one the request
// asked for, else the server's default.
func (s *CredentialService) accessTokenKey(ctx context.Context) signing.SigningKey {
	if key, ok := ctx.Value(accessTokenKeyKey{}).(signing.SigningKey); ok {
		return key
	}
	return s.jwksSvc.SigningKey()
}

// requestedAccessTokenAlg is the algorithm the request asked for, or "".
func requestedAccessTokenAlg(ctx context.Context) string {
	if key, ok := ctx.Value(accessTokenKeyKey{}).(signing.SigningKey); ok {
		return key.Alg.String()
	}
	return ""
}

// assertionKey parses the public key an agent signs its assertions with. It
// refuses a classical key when the server requires post-quantum signatures:
// validateAssertionAlg judges what the signer wrote in the header, this judges
// the key that verifies it.
func (s *OAuthService) assertionKey(publicKeyPEM string) (crypto.PublicKey, jwa.SignatureAlgorithm, error) {
	key, alg, err := parseAgentPublicKeyPEM(publicKeyPEM)
	if err == nil && s.jwksSvc.PostQuantumOnly() && !isMLDSA(alg) {
		return nil, alg, errMLDSAKeysOnly
	}
	return key, alg, err
}

// assertionKeys is assertionKey for the key set of an OAuth client: the keys of
// set the server accepts signatures by.
func (s *OAuthService) assertionKeys(set jwk.Set) (jwk.Set, error) {
	if !s.jwksSvc.PostQuantumOnly() {
		return set, nil
	}
	out := jwk.NewSet()
	for _, key := range set.All() {
		if key.KeyType() != jwa.AKP() {
			continue
		}
		if err := out.AddKey(key); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func hasMLDSAKey(set jwk.Set) bool {
	for _, key := range set.All() {
		if key.KeyType() == jwa.AKP() {
			return true
		}
	}
	return false
}

// errMLDSAKeysOnly refuses a classical key under keys.require_post_quantum.
var errMLDSAKeysOnly = errors.New("this server accepts ML-DSA keys only")

// validateAssertionAlg gates the alg of a JWT an agent or a client signed with
// its registered key, before any parsing: ML-DSA only when the server requires
// post-quantum signatures.
func (s *OAuthService) validateAssertionAlg(assertion string) error {
	return jwtalg.ValidateAssertion(assertion, s.jwksSvc.PostQuantumOnly())
}
