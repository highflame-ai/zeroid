package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassifyVerifiedClient(t *testing.T) {
	const jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	cases := []struct {
		name                     string
		id, secret, assert, kind string
		want                     ClientAuthResult
	}{
		{"nothing presented", "", "", "", "", ClientAuthResult{Class: CallerAnonymous}},
		{"client_id alone", "cli", "", "", "", ClientAuthResult{Class: CallerPublic, ClientID: "cli"}},
		{"client_id and secret", "svc", "s3cret", "", "", ClientAuthResult{Class: CallerConfidential, ClientID: "svc"}},
		{"assertion with client_id", "svc", "", "a.b.c", jwtBearer, ClientAuthResult{Class: CallerConfidential, ClientID: "svc"}},
		{"assertion without client_id", "", "", "not-a-jwt", jwtBearer, ClientAuthResult{Class: CallerConfidential}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, classifyVerifiedClient(tc.id, tc.secret, tc.assert, tc.kind))
		})
	}
}

func TestRevocationScopeCheckProof(t *testing.T) {
	ctx := context.Background()
	unread := func(context.Context) (string, error) { t.Error("the proof must not be read"); return "", nil }
	proofOf := func(jkt string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return jkt, nil }
	}
	assert.NoError(t, revocationScope{requireDPoP: true, proofThumbprint: unread}.checkProof(ctx, ""), "an unbound token needs no proof")
	assert.NoError(t, revocationScope{proofThumbprint: unread}.checkProof(ctx, "jkt-a"), "the caller is not held to the rule")
	assert.NoError(t, revocationScope{requireDPoP: true, proofThumbprint: proofOf("jkt-a")}.checkProof(ctx, "jkt-a"))
	assert.Error(t, revocationScope{requireDPoP: true}.checkProof(ctx, "jkt-a"), "a bound token needs a proof")
	assert.Error(t, revocationScope{requireDPoP: true, proofThumbprint: proofOf("")}.checkProof(ctx, "jkt-a"))
	assert.Error(t, revocationScope{requireDPoP: true, proofThumbprint: proofOf("jkt-b")}.checkProof(ctx, "jkt-a"), "a proof for another key does not do")
}

func TestCnfThumbprint(t *testing.T) {
	assert.Equal(t, "jkt-a", cnfThumbprint(map[string]any{"jkt": "jkt-a"}))
	assert.Empty(t, cnfThumbprint(nil))
	assert.Empty(t, cnfThumbprint("jkt-a"))
	assert.Empty(t, cnfThumbprint(map[string]any{"jkt": 7}))
}

func TestInspectionTrustedService(t *testing.T) {
	s := &OAuthService{}
	vouch := func(name string) trustedServiceValidatorFunc {
		return func(context.Context) (string, error) { return name, nil }
	}

	_, ok := s.inspectionTrustedService(context.Background())
	assert.False(t, ok, "no validator, no allowlist")

	s.SetTrustedServiceValidator(vouch("svc-a"))
	_, ok = s.inspectionTrustedService(context.Background())
	assert.False(t, ok, "a validator without an allowlist admits nobody")

	s.SetInspectionTrustedServices([]string{"svc-a"})
	name, ok := s.inspectionTrustedService(context.Background())
	assert.True(t, ok)
	assert.Equal(t, "svc-a", name)

	s.SetTrustedServiceValidator(vouch("svc-b"))
	_, ok = s.inspectionTrustedService(context.Background())
	assert.False(t, ok, "a vouched-for service off the allowlist is refused")

	s.SetTrustedServiceValidator(func(context.Context) (string, error) { return "svc-a", errors.New("not trusted") })
	_, ok = s.inspectionTrustedService(context.Background())
	assert.False(t, ok, "a validator error is a refusal")
}
