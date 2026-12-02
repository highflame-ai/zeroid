package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// TestAAuthGrantTypesStayAtTheirEndpoints pins the issuance chokepoint: the
// AAuth grant types are minted only by their own endpoints, so an admin issue
// or a rotation can never produce an OAuth token labelled as an agent token,
// or an agent token under another grant type.
func TestAAuthGrantTypesStayAtTheirEndpoints(t *testing.T) {
	svc := NewCredentialService(nil, nil, nil, nil, "https://issuer.example.test", 900, 3600, 30)
	identity := &domain.Identity{IdentityType: domain.IdentityTypeAgent, Status: domain.IdentityStatusActive}
	signer := func(string, time.Time, time.Time) (string, error) { return "agent-token", nil }

	cases := []struct {
		name string
		req  IssueRequest
	}{
		{"agent grant without the agent token signer", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthAgent}},
		{"agent token signer under another grant", IssueRequest{Identity: identity, GrantType: domain.GrantTypeClientCredentials, AAuthTokenSigner: signer}},
		{"agent token signer under the default grant", IssueRequest{Identity: identity, AAuthTokenSigner: signer}},
		{"bridge grant without its parent agent token", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthBridge}},
		{"bridge grant by its URN, without its parent", IssueRequest{Identity: identity, GrantType: domain.GrantType(domain.GrantTypeAAuthBridgeURN)}},
		{"sub-agent grant without the agent token signer", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthSubagent}},
		{"the refresh opt-in is never issued", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthRefresh}},
		{"sub-agent grant without its parent agent token", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthSubagent, AAuthTokenSigner: signer}},
		{"person grant without the AAuth token signer", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthPerson}},
		{"person grant without its parent agent token", IssueRequest{Identity: identity, GrantType: domain.GrantTypeAAuthPerson, AAuthTokenSigner: signer}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := svc.IssueCredential(context.Background(), tc.req)
			if !errors.Is(err, ErrGrantTypeNotIssuable) {
				t.Fatalf("expected ErrGrantTypeNotIssuable, got %v", err)
			}
		})
	}
}

func TestAAuthGrantTypesAreOptIn(t *testing.T) {
	for _, g := range []domain.GrantType{domain.GrantTypeAAuthAgent, domain.GrantTypeAAuthBridge, domain.GrantTypeAAuthSubagent, domain.GrantTypeAAuthPerson, domain.GrantTypeAAuthRefresh} {
		if !domain.IsValidGrantType(string(g)) {
			t.Errorf("%s must be a valid grant type, so a credential policy can list it", g)
		}
		if slices.Contains(domain.DefaultAllowedGrantTypes(), string(g)) {
			t.Errorf("%s must not be in the default policy: a tenant opts in by listing it", g)
		}
		if !g.IsAAuth() {
			t.Errorf("%s must report IsAAuth", g)
		}
	}
	if got := domain.NormalizeGrantType(domain.GrantTypeAAuthBridgeURN); got != domain.GrantTypeAAuthBridge {
		t.Errorf("the bridge URN normalizes to %q, want %q", got, domain.GrantTypeAAuthBridge)
	}
	if !domain.GrantType(domain.GrantTypeAAuthBridgeURN).IsAAuth() {
		t.Error("the bridge URN must report IsAAuth, so a row stored under it cannot be rotated")
	}
	if domain.GrantTypeClientCredentials.IsAAuth() {
		t.Error("client_credentials is not an AAuth grant type")
	}
}

type failingTree struct{}

func (failingTree) AncestorChain(context.Context, string, string, string) ([]postgres.Ancestor, error) {
	return nil, errors.New("connection reset")
}
func (failingTree) CredentialLineage(context.Context, string) ([]postgres.LineageIdentity, error) {
	return nil, errors.New("connection reset")
}

// TestTreeReadFailureIsDistinguishable: a tree that could not be read still
// refuses as not usable, and says it was a read failure, so the Agent
// Provider can treat it as a passing server failure rather than a stopped
// identity.
func TestTreeReadFailureIsDistinguishable(t *testing.T) {
	svc := NewCredentialService(nil, nil, nil, nil, "https://issuer.example.test", 900, 3600, 30)
	svc.SetIdentityTree(failingTree{})
	child := &domain.Identity{ID: "c", ParentIdentityID: "p", AccountID: "a", ProjectID: "p1", Status: domain.IdentityStatusActive}
	for name, err := range map[string]error{
		"ancestors": svc.checkAncestorsUsable(context.Background(), child),
		"lineage":   svc.checkLineageUsable(context.Background(), "parent-jti"),
	} {
		if !errors.Is(err, domain.ErrIdentityNotUsable) || !errors.Is(err, ErrIdentityTreeUnavailable) {
			t.Fatalf("%s: got %v, want both ErrIdentityNotUsable and ErrIdentityTreeUnavailable", name, err)
		}
	}
}
