package service

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

const (
	ticketsMCP = "https://tickets.example.com/mcp"
	hrMCP      = "https://hr.example.com/mcp"
)

// TestEnforcePolicy_AllowedResources: a policy that lists resources admits a
// token bound only to resources from the list, and refuses an unbound one,
// since an unbound token is accepted by every resource server.
func TestEnforcePolicy_AllowedResources(t *testing.T) {
	svc := &CredentialPolicyService{}
	policy := &domain.CredentialPolicy{
		Name: "tickets-only", IsActive: true, MaxTTLSeconds: 3600,
		AllowedGrantTypes: []string{string(domain.GrantTypeJWTBearer)},
		AllowedResources:  []string{ticketsMCP},
	}
	req := func(resources ...string) EnforcePolicyRequest {
		return EnforcePolicyRequest{TTL: 60, GrantType: domain.GrantTypeJWTBearer, Resources: resources}
	}

	require.NoError(t, svc.EnforcePolicy(t.Context(), policy, req(ticketsMCP)))

	for name, r := range map[string]EnforcePolicyRequest{
		"another resource":         req(hrMCP),
		"one of two not listed":    req(ticketsMCP, hrMCP),
		"no resource":              req(),
		"differs only by a slash":  req(ticketsMCP + "/"),
		"differs only by its case": req(strings.ToUpper(ticketsMCP)),
	} {
		t.Run(name, func(t *testing.T) {
			err := svc.EnforcePolicy(t.Context(), policy, r)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrPolicyViolation), "still a policy violation: %v", err)
			var oe *OAuthError
			require.ErrorAs(t, err, &oe)
			assert.Equal(t, oautherror.InvalidTarget, oe.Code)
			assert.False(t, isPolicyScopeViolation(err))
		})
	}

	open := *policy
	open.AllowedResources = nil
	assert.NoError(t, svc.EnforcePolicy(t.Context(), &open, req()), "no list places no restriction")
	assert.NoError(t, svc.EnforcePolicy(t.Context(), &open, req(hrMCP)))

	// Other refusals are not resource refusals.
	ttl := req(ticketsMCP)
	ttl.TTL = 7200
	err := svc.EnforcePolicy(t.Context(), policy, ttl)
	require.True(t, errors.Is(err, ErrPolicyViolation))
	var oe *OAuthError
	assert.False(t, errors.As(err, &oe), "not an invalid_target refusal")
}

// EnforceSubset: an API key's policy may allow only resources its identity's
// policy allows, when that one lists any.
func TestEnforceSubset_AllowedResources(t *testing.T) {
	svc := &CredentialPolicyService{}
	pol := func(resources ...string) *domain.CredentialPolicy {
		return &domain.CredentialPolicy{MaxTTLSeconds: 3600, AllowedResources: resources}
	}
	assert.NoError(t, svc.EnforceSubset(pol(ticketsMCP), pol(ticketsMCP, hrMCP)))
	assert.NoError(t, svc.EnforceSubset(pol(ticketsMCP), pol()), "an unrestricted identity admits any list")
	assert.NoError(t, svc.EnforceSubset(pol(), pol(ticketsMCP)), "an empty key list adds no restriction; the identity's still applies")
	err := svc.EnforceSubset(pol(hrMCP), pol(ticketsMCP))
	assert.True(t, errors.Is(err, ErrPolicySubsetViolation), "%v", err)
}

func TestValidateAllowedResources(t *testing.T) {
	got, err := validateAllowedResources([]string{ticketsMCP, hrMCP, ticketsMCP})
	require.NoError(t, err)
	assert.Equal(t, []string{ticketsMCP, hrMCP}, got, "de-duplicated, order kept")

	got, err = validateAllowedResources([]string{})
	require.NoError(t, err)
	assert.NotNil(t, got, "an empty list clears the restriction on update")
	assert.Empty(t, got)

	got, err = validateAllowedResources(nil)
	require.NoError(t, err)
	assert.Nil(t, got)

	many := make([]string, maxAllowedResources+1)
	for i := range many {
		many[i] = "https://r.example.com/" + strings.Repeat("a", i+1)
	}
	_, err = validateAllowedResources(many[:maxResourceIndicators+1])
	assert.NoError(t, err, "a list may be longer than one request's resource limit")
	_, err = validateAllowedResources(many)
	assert.True(t, errors.Is(err, ErrInvalidPolicyField))

	for _, bad := range []string{"", "/mcp", "https://", "https://x.example.com/mcp#frag", "https://x.example.com/a b"} {
		_, err := validateAllowedResources([]string{bad})
		assert.True(t, errors.Is(err, ErrInvalidPolicyField), "%q must be refused: %v", bad, err)
	}
}

func TestBoundResources(t *testing.T) {
	assert.Nil(t, boundResources(nil))
	assert.Nil(t, boundResources(map[string]any{"other": "x"}))
	assert.Equal(t, []string{ticketsMCP}, boundResources(map[string]any{"resource": []string{ticketsMCP}}))
}

// EnforceSubset on the AAuth axes: the Person Server reads the agent's own
// policy alone, so a child's may grant nothing its bound's does not.
func TestEnforceSubset_AAuth(t *testing.T) {
	svc := &CredentialPolicyService{}
	const ps, other, res, res2 = "https://ps.example", "https://evil.example", "https://api.example", "https://hr.example"
	wider := &domain.CredentialPolicy{MaxTTLSeconds: 3600, AAuthPersonServer: ps, AAuthConsentTTLSeconds: 600,
		AAuthPreapprovedScopes: []string{"read"}, AAuthAllowedResources: []string{res, res2}}
	ok := func() *domain.CredentialPolicy {
		return &domain.CredentialPolicy{MaxTTLSeconds: 3600, AAuthPersonServer: ps, AAuthConsentTTLSeconds: 300,
			AAuthPreapprovedScopes: []string{"read"}, AAuthAllowedResources: []string{res}}
	}
	require.NoError(t, svc.EnforceSubset(ok(), wider))
	n := ok()
	n.AAuthPersonServer, n.AAuthPreapprovedScopes = "", nil
	assert.NoError(t, svc.EnforceSubset(n, wider), "no person server and nothing pre-approved is narrower")

	for name, edit := range map[string]func(*domain.CredentialPolicy){
		"another person server":      func(p *domain.CredentialPolicy) { p.AAuthPersonServer = other },
		"a longer consent":           func(p *domain.CredentialPolicy) { p.AAuthConsentTTLSeconds = 601 },
		"the default consent":        func(p *domain.CredentialPolicy) { p.AAuthConsentTTLSeconds = 0 },
		"a scope pre-approved":       func(p *domain.CredentialPolicy) { p.AAuthPreapprovedScopes = []string{"read", "write"} },
		"any resource":               func(p *domain.CredentialPolicy) { p.AAuthAllowedResources = nil },
		"a resource the wider lacks": func(p *domain.CredentialPolicy) { p.AAuthAllowedResources = []string{other} },
	} {
		n := ok()
		edit(n)
		err := svc.EnforceSubset(n, wider)
		assert.True(t, errors.Is(err, ErrPolicySubsetViolation), "%s: %v", name, err)
	}
	none := &domain.CredentialPolicy{MaxTTLSeconds: 3600}
	n = ok()
	n.AAuthPersonServer = ""
	n.AAuthPreapprovedScopes = nil
	assert.NoError(t, svc.EnforceSubset(n, none), "an unrestricted wider admits a resource list and a consent time")
	n.AAuthPreapprovedScopes = []string{"read"}
	assert.True(t, errors.Is(svc.EnforceSubset(n, none), ErrPolicySubsetViolation), "nothing pre-approved above means nothing below")
}
