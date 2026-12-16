package service

import (
	"errors"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
)

// These tests pin the owner-attribution contract on the discovered
// reconcile path. The stakes: owner_user_id on a discovered row is the link
// into the tenant's stable user-id space — the id the offboarding
// cascade keys on — and trust_level=verified_third_party must be EARNED by
// directory verification, never left behind stale or asserted by a connector.

func discoveredIdentity(status domain.IdentityStatus, owner string, trust domain.TrustLevel) *domain.Identity {
	return &domain.Identity{
		Status:      status,
		OwnerUserID: owner,
		TrustLevel:  trust,
	}
}

func TestApplyDiscoveredOwnerAttribution_VerifiedLink(t *testing.T) {
	t.Parallel()

	id := discoveredIdentity(domain.IdentityStatusDiscovered, "", domain.TrustLevelUnverified)
	applyDiscoveredOwnerAttribution(id, DiscoveredIdentityRequest{
		OwnerResolved: true,
		OwnerUserID:   "user_alice",
		TrustLevel:    domain.TrustLevelVerifiedThirdParty,
	})

	if id.OwnerUserID != "user_alice" || id.TrustLevel != domain.TrustLevelVerifiedThirdParty {
		t.Fatalf("verified attribution not applied: owner=%q trust=%q", id.OwnerUserID, id.TrustLevel)
	}
}

func TestApplyDiscoveredOwnerAttribution_ClearsStaleVerification(t *testing.T) {
	t.Parallel()
	// The owner left the tenant (SCIM offboarding): the next definitive sync
	// clears the link AND the earned trust — an empty trust level normalizes
	// to unverified so verified_third_party can never survive its own
	// justification.
	id := discoveredIdentity(domain.IdentityStatusDiscovered, "user_alice", domain.TrustLevelVerifiedThirdParty)
	applyDiscoveredOwnerAttribution(id, DiscoveredIdentityRequest{
		OwnerResolved: true,
		OwnerUserID:   "",
		TrustLevel:    "",
	})

	if id.OwnerUserID != "" {
		t.Fatalf("stale owner link survived a definitive clear: %q", id.OwnerUserID)
	}

	if id.TrustLevel != domain.TrustLevelUnverified {
		t.Fatalf("stale trust survived: %q, want unverified", id.TrustLevel)
	}
}

func TestApplyDiscoveredOwnerAttribution_NoAttestationPreserves(t *testing.T) {
	t.Parallel()
	// A sync whose directory resolve failed sends NO attestation — the prior
	// verification state must be preserved, never flapped by an outage.
	id := discoveredIdentity(domain.IdentityStatusDiscovered, "user_alice", domain.TrustLevelVerifiedThirdParty)
	applyDiscoveredOwnerAttribution(id, DiscoveredIdentityRequest{
		OwnerResolved: false,
		OwnerUserID:   "",
		TrustLevel:    "",
	})

	if id.OwnerUserID != "user_alice" || id.TrustLevel != domain.TrustLevelVerifiedThirdParty {
		t.Fatalf("attribution changed without attestation: owner=%q trust=%q", id.OwnerUserID, id.TrustLevel)
	}
}

func TestApplyDiscoveredOwnerAttribution_AdoptedRowsUntouched(t *testing.T) {
	t.Parallel()
	// Adoption assigns the accountable human; from then on connector syncs
	// must never rewrite ownership or trust — even with the attestation.
	for _, status := range []domain.IdentityStatus{
		domain.IdentityStatusPending,
		domain.IdentityStatusActive,
		domain.IdentityStatusSuspended,
		domain.IdentityStatusDeactivated,
	} {
		id := discoveredIdentity(status, "user_owner", domain.TrustLevelVerifiedThirdParty)
		applyDiscoveredOwnerAttribution(id, DiscoveredIdentityRequest{
			OwnerResolved: true,
			OwnerUserID:   "user_hijacker",
			TrustLevel:    domain.TrustLevelUnverified,
		})

		if id.OwnerUserID != "user_owner" || id.TrustLevel != domain.TrustLevelVerifiedThirdParty {
			t.Fatalf("status %s: connector rewrote a human-assigned owner: owner=%q trust=%q",
				status, id.OwnerUserID, id.TrustLevel)
		}
	}
}

func TestUpsertDiscoveredIdentity_RejectsFirstPartyAndUnknownTrust(t *testing.T) {
	t.Parallel()
	// Connector-sourced trust tops out at verified_third_party,
	// and an unknown value is a caller bug that must never be written. The
	// guard must fire before any repository access (nil deps would panic).
	svc := &IdentityService{}

	for _, trust := range []domain.TrustLevel{
		domain.TrustLevelFirstParty,
		domain.TrustLevel("trusted"), // not a real enum value
	} {
		_, _, err := svc.UpsertDiscoveredIdentity(t.Context(), DiscoveredIdentityRequest{
			AccountID:  "acct",
			ProjectID:  "proj",
			ExternalID: "ext-1",
			Origin:     domain.Origin("entra"),
			TrustLevel: trust,
		})
		if err == nil {
			t.Fatalf("trust_level %q from the discovery path must be rejected", trust)
		}
	}
}

// OwnerOverridesAdoption: a connector whose platform records the agent's
// creator keeps that verified person as the owner after adoption. Owner only,
// never cleared, only on pending or active rows its source holds.
func TestApplyAdoptedOwnerOverride(t *testing.T) {
	t.Parallel()
	req := DiscoveredIdentityRequest{OwnerResolved: true, OwnerOverridesAdoption: true, OwnerUserID: "user_creator",
		SourceID: "src-a", TrustLevel: domain.TrustLevelUnverified}
	adopted := func(status domain.IdentityStatus) *domain.Identity {
		id := discoveredIdentity(status, "user_adopter", domain.TrustLevelVerifiedThirdParty)
		id.SourceID = "src-a"
		return id
	}

	for _, status := range []domain.IdentityStatus{domain.IdentityStatusPending, domain.IdentityStatusActive} {
		id := adopted(status)
		applyAdoptedOwnerOverride(id, req)
		if id.OwnerUserID != "user_creator" || id.TrustLevel != domain.TrustLevelVerifiedThirdParty {
			t.Fatalf("status %s: owner=%q trust=%q, want the creator and unchanged trust", status, id.OwnerUserID, id.TrustLevel)
		}
	}
	for _, status := range []domain.IdentityStatus{domain.IdentityStatusDiscovered, domain.IdentityStatusSuspended,
		domain.IdentityStatusDeactivated, domain.IdentityStatusExpired} {
		id := adopted(status)
		applyAdoptedOwnerOverride(id, req)
		if id.OwnerUserID != "user_adopter" {
			t.Fatalf("status %s: owner rewritten to %q", status, id.OwnerUserID)
		}
	}

	unchanged := map[string]func(*DiscoveredIdentityRequest){
		"an empty owner never clears one":   func(r *DiscoveredIdentityRequest) { r.OwnerUserID = "" },
		"without the attestation":           func(r *DiscoveredIdentityRequest) { r.OwnerResolved = false },
		"without the flag":                  func(r *DiscoveredIdentityRequest) { r.OwnerOverridesAdoption = false },
		"another connector's row":           func(r *DiscoveredIdentityRequest) { r.SourceID = "src-b" },
		"a request that names no connector": func(r *DiscoveredIdentityRequest) { r.SourceID = "" },
	}
	t.Run("a row no connector holds yet", func(t *testing.T) {
		id := adopted(domain.IdentityStatusActive)
		id.SourceID = ""
		applyAdoptedOwnerOverride(id, req)
		if id.OwnerUserID != "user_adopter" {
			t.Fatalf("owner rewritten to %q", id.OwnerUserID)
		}
	})
	for name, mutate := range unchanged {
		t.Run(name, func(t *testing.T) {
			id := adopted(domain.IdentityStatusActive)
			r := req
			mutate(&r)
			applyAdoptedOwnerOverride(id, r)
			if id.OwnerUserID != "user_adopter" {
				t.Fatalf("owner rewritten to %q", id.OwnerUserID)
			}
		})
	}
}

// The flag needs the deployer's trusted owner path, checked before any row
// is read (nil deps would panic).
func TestUpsertDiscoveredIdentity_OwnerOverridesAdoptionNeedsTrustedPath(t *testing.T) {
	t.Parallel()
	svc := &IdentityService{}
	_, _, err := svc.UpsertDiscoveredIdentity(t.Context(), DiscoveredIdentityRequest{
		AccountID: "acct", ProjectID: "proj", ExternalID: "ext-1", Origin: domain.Origin("databricks"),
		OwnerResolved: true, OwnerOverridesAdoption: true, OwnerUserID: "user_creator",
	})
	if !errors.Is(err, ErrOwnerWriteNotTrusted) {
		t.Fatalf("err = %v, want ErrOwnerWriteNotTrusted", err)
	}
	// Not even on the trusted path for a request made as an identity.
	ctx := WithCallerIdentity(WithTrustedOwnerWrite(t.Context()), CallerIdentity{})
	_, _, err = svc.UpsertDiscoveredIdentity(ctx, DiscoveredIdentityRequest{
		AccountID: "acct", ProjectID: "proj", ExternalID: "ext-1", Origin: domain.Origin("databricks"),
		OwnerResolved: true, OwnerOverridesAdoption: true, OwnerUserID: "user_creator",
	})
	if !errors.Is(err, ErrOwnerWriteNotTrusted) {
		t.Fatalf("identity caller: err = %v, want ErrOwnerWriteNotTrusted", err)
	}
}
