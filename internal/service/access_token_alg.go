package service

import (
	"context"

	"github.com/highflame-ai/zeroid/internal/jwtalg"
)

type accessTokenAlgKey struct{}

// withAccessTokenAlg carries the algorithm a token request asked for to
// IssueCredential, so that no grant, a custom one included, can drop it and
// issue a token signed with the default instead.
func withAccessTokenAlg(ctx context.Context, alg string) context.Context {
	return context.WithValue(ctx, accessTokenAlgKey{}, alg)
}

func accessTokenAlgFrom(ctx context.Context) string {
	alg, _ := ctx.Value(accessTokenAlgKey{}).(string)
	return alg
}

// validateAssertionAlg gates the alg of a JWT an agent or a client signed with
// its registered key, before any parsing: ML-DSA only when the server requires
// post-quantum signatures.
func (s *OAuthService) validateAssertionAlg(assertion string) error {
	if s.jwksSvc.PostQuantumOnly() {
		return jwtalg.ValidateMLDSAOnly(assertion)
	}
	return jwtalg.ValidateWithMLDSA(assertion)
}
