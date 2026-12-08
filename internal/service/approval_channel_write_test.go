package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
)

// cibaApproveScope is the scope string ZeroID once treated specially. It is
// written out rather than taken from domain.ScopeCIBAApprove, which is
// deprecated.
const cibaApproveScope = "ciba:approve"

func TestApprovalChannelSubTypeValidOnlyForService(t *testing.T) {
	if !domain.SubTypeApprovalChannel.ValidForIdentityType(domain.IdentityTypeService) {
		t.Fatal("approval_channel must be valid for service identities")
	}
	for _, typ := range []domain.IdentityType{domain.IdentityTypeAgent, domain.IdentityTypeApplication, domain.IdentityTypeMCPServer} {
		if domain.SubTypeApprovalChannel.ValidForIdentityType(typ) {
			t.Fatalf("approval_channel must not be valid for %s", typ)
		}
	}
}

// Setting sub_type approval_channel needs the trusted mark; no other sub-type
// does.
func TestRequireTrustedApprovalChannelWrite(t *testing.T) {
	ctx := context.Background()
	trusted := WithTrustedApprovalChannelWrite(ctx)
	if TrustedApprovalChannelWrite(ctx) || !TrustedApprovalChannelWrite(trusted) {
		t.Fatal("the trusted mark is off by default and on once set")
	}
	if err := requireTrustedApprovalChannelWrite(ctx, domain.SubTypeApprovalChannel); !errors.Is(err, ErrApprovalChannelWriteNotTrusted) {
		t.Fatalf("sub_type approval_channel without the mark: expected refusal, got %v", err)
	}
	if err := requireTrustedApprovalChannelWrite(trusted, domain.SubTypeApprovalChannel); err != nil {
		t.Fatalf("sub_type approval_channel with the mark refused: %v", err)
	}
	for _, sub := range []domain.SubType{"", domain.SubTypeLLMProvider, domain.SubTypeAPIService} {
		if err := requireTrustedApprovalChannelWrite(ctx, sub); err != nil {
			t.Fatalf("sub_type %q refused: %v", sub, err)
		}
	}
}

// Only sub_type approval_channel makes an identity an approval channel.
// Listing ciba:approve, the scope ZeroID once read as the mark of one, does
// not.
func TestIsApprovalChannelBySubTypeOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		identity *domain.Identity
		want     bool
	}{
		"sub_type approval_channel": {&domain.Identity{IdentityType: domain.IdentityTypeService, SubType: domain.SubTypeApprovalChannel}, true},
		"sub_type approval_channel listing no scope": {
			&domain.Identity{IdentityType: domain.IdentityTypeService, SubType: domain.SubTypeApprovalChannel, AllowedScopes: []string{}}, true,
		},
		"a service listing ciba:approve": {
			&domain.Identity{IdentityType: domain.IdentityTypeService, AllowedScopes: []string{"a", cibaApproveScope}}, false,
		},
		"an agent listing ciba:approve": {
			&domain.Identity{IdentityType: domain.IdentityTypeAgent, AllowedScopes: []string{cibaApproveScope}}, false,
		},
		"a service with a policy named": {
			&domain.Identity{IdentityType: domain.IdentityTypeService, CredentialPolicyID: "11111111-1111-4111-8111-111111111111"}, false,
		},
		"no identity": {nil, false},
	} {
		if got := IsApprovalChannel(tc.identity); got != tc.want {
			t.Errorf("%s: IsApprovalChannel = %v, want %v", name, got, tc.want)
		}
	}
}

// A credential for an approval channel needs the trusted mark. A credential
// for an identity that only lists ciba:approve does not: it is no channel.
// RequireTrustedCredentialWrite reads only the row, so it needs no policy
// service.
func TestRequireTrustedCredentialWrite(t *testing.T) {
	svc := &IdentityService{}
	ctx := context.Background()
	trusted := WithTrustedApprovalChannelWrite(ctx)
	channel := &domain.Identity{IdentityType: domain.IdentityTypeService, SubType: domain.SubTypeApprovalChannel}
	lister := &domain.Identity{IdentityType: domain.IdentityTypeService, AllowedScopes: []string{cibaApproveScope}}

	if err := svc.RequireTrustedCredentialWrite(ctx, channel); !errors.Is(err, ErrApprovalChannelWriteNotTrusted) {
		t.Fatalf("channel without the mark: expected refusal, got %v", err)
	}
	if err := svc.RequireTrustedCredentialWrite(trusted, channel); err != nil {
		t.Fatalf("channel with the mark refused: %v", err)
	}
	if err := svc.RequireTrustedCredentialWrite(ctx, lister); err != nil {
		t.Fatalf("an identity listing ciba:approve is no channel, so needs no mark: %v", err)
	}
}

// ciba:approve is issued and refused like any other scope: an agent or MCP
// server identity is not refused it for its type, and an identity whose
// ceiling leaves it out is refused it by that ceiling, exactly as it is
// refused any other scope the ceiling leaves out.
func TestCIBAApproveIsAnOrdinaryScope(t *testing.T) {
	svc := NewCredentialService(nil, nil, nil, nil, "https://issuer.example.test", 900, 3600, 30)
	for _, typ := range []domain.IdentityType{domain.IdentityTypeAgent, domain.IdentityTypeMCPServer, domain.IdentityTypeService} {
		identity := &domain.Identity{
			IdentityType:  typ,
			Status:        domain.IdentityStatusActive,
			AllowedScopes: []string{"tools:read"},
		}
		refusal := func(scope string) string {
			_, _, err := svc.IssueCredential(context.Background(), IssueRequest{Identity: identity, Scopes: []string{scope}})
			if !errors.Is(err, ErrScopesNotAllowed) {
				t.Fatalf("%s, %s: expected the ceiling's refusal, got %v", typ, scope, err)
			}
			return err.Error()
		}
		got, other := refusal(cibaApproveScope), refusal("other:scope")
		if want := strings.ReplaceAll(other, "other:scope", cibaApproveScope); got != want {
			t.Fatalf("%s: ciba:approve refused as %q, want the refusal any unlisted scope gets: %q", typ, got, want)
		}
	}
}
