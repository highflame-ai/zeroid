package service

import (
	"context"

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

// validateAssertionAlg gates the alg of a JWT an agent or a client signed with
// its registered key, before any parsing: ML-DSA only when the server requires
// post-quantum signatures.
func (s *OAuthService) validateAssertionAlg(assertion string) error {
	return jwtalg.ValidateAssertion(assertion, s.jwksSvc.PostQuantumOnly())
}
