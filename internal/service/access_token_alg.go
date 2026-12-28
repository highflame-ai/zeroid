package service

import "context"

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
