package service

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"strings"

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

// assertionKey parses the public key an agent signs its assertions with, and
// refuses one the server's crypto profile does not accept: validateAssertionAlg
// judges what the signer wrote in the header, this judges the key that verifies it.
func (s *OAuthService) assertionKey(publicKeyPEM string) (crypto.PublicKey, jwa.SignatureAlgorithm, error) {
	key, alg, err := parseAgentPublicKeyPEM(publicKeyPEM)
	if err == nil {
		err = checkKeyAlg(s.jwksSvc.Profile(), alg)
	}
	return key, alg, err
}

// errKeyNotInProfile is the cause of a refusal of a key whose algorithm
// keys.crypto_profile leaves out.
var errKeyNotInProfile = errors.New("this server's crypto profile does not accept the key")

func checkKeyAlg(p jwtalg.Profile, alg jwa.SignatureAlgorithm) error {
	if p.Accepts(alg.String()) {
		return nil
	}
	return fmt.Errorf("%w: use %s", errKeyNotInProfile, strings.Join(p.Algs(), " or "))
}

// profileKeys returns the keys of an OAuth client's set that p accepts
// signatures by. Only a post-quantum-only profile leaves any out.
func profileKeys(p jwtalg.Profile, set jwk.Set) (jwk.Set, error) {
	if !p.PostQuantumOnly() {
		return set, nil
	}
	out := jwk.NewSet()
	for _, key := range set.All() {
		// An ML-DSA key must name its alg (RFC 9964).
		if alg, ok := key.Algorithm(); !ok || key.KeyType() != jwa.AKP() || !p.Accepts(alg.String()) {
			continue
		}
		if err := out.AddKey(key); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// validateAssertionAlg gates the alg of a JWT an agent or a client signed with
// its registered key, before any parsing: ML-DSA only when the server requires
// post-quantum signatures.
func (s *OAuthService) validateAssertionAlg(assertion string) error {
	return jwtalg.ValidateAssertion(assertion, s.jwksSvc.Profile())
}
