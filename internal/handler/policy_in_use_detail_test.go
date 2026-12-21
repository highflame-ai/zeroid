package handler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/highflame-ai/zeroid/internal/service"
)

// A refused policy delete names what still references the policy: an issuer
// row's first-contact mapping is cleared on the issuer, an identity's policy
// on the identity, and an active key, expired or not, is revoked.
func TestPolicyInUseDetail(t *testing.T) {
	byMapping := policyInUseDetail(fmt.Errorf("%w: %w", service.ErrPolicyInUse, service.ErrPolicyInUseByFirstContact))
	if !strings.Contains(byMapping, "first-contact mapping") || !strings.Contains(byMapping, "first_contact_credential_policy_id") {
		t.Fatalf("detail = %q, want it to name the first-contact mapping", byMapping)
	}
	byIdentity := policyInUseDetail(fmt.Errorf("%w: %w", service.ErrPolicyInUse, service.ErrPolicyInUseByIdentity))
	if byIdentity != "credential policy is still in use by one or more identities (credential_policy_id); assign them another policy first" {
		t.Fatalf("detail = %q, want it to name the identities", byIdentity)
	}
	byKeys := policyInUseDetail(fmt.Errorf("%w: referenced by 1 active service key(s)", service.ErrPolicyInUse))
	if byKeys != "credential policy is still in use by one or more active service keys (credential_policy_id), "+
		"expired ones included; revoke them first" {
		t.Fatalf("detail = %q, want it to name the active keys and how to free the policy", byKeys)
	}
}
