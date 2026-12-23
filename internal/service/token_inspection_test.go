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

func TestDPoPBindingSatisfied(t *testing.T) {
	assert.True(t, dpopBindingSatisfied("", ""), "an unbound token needs no proof")
	assert.True(t, dpopBindingSatisfied("", "jkt-a"))
	assert.True(t, dpopBindingSatisfied("jkt-a", "jkt-a"))
	assert.False(t, dpopBindingSatisfied("jkt-a", ""), "a bound token needs a proof")
	assert.False(t, dpopBindingSatisfied("jkt-a", "jkt-b"), "a proof for another key does not do")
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
