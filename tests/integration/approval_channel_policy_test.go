package integration_test

import (
	"context"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// A credential policy that a live approval channel depends on changes only
// from a trusted approval-channel write. "Depends on" follows token issuance:
// the policy the channel names, a policy an active API key of the channel
// names, or the tenant default when the channel names none. ZeroID stores the
// default's id on a channel created without a policy, so the last case clears
// it in the row, as an older row may have it. Each case runs in its own
// tenant, so a channel never holds another test's default policy.

func trusted(h map[string]string) map[string]string {
	out := maps.Clone(h)
	out[testApprovalChannelWriteHeader] = "1"
	return out
}

func channelPolicyTenant(t *testing.T) map[string]string {
	t.Helper()
	return tenantHeaders(uid("acct-chanpol"), uid("proj-chanpol"))
}

// createPolicyIn creates a policy named name in the tenant of h, untrusted.
func createPolicyIn(t *testing.T, name string, h map[string]string) string {
	t.Helper()
	resp := post(t, adminPath("/credential-policies"), map[string]any{
		"name":                name,
		"max_ttl_seconds":     3600,
		"allowed_grant_types": []string{"api_key", "client_credentials"},
	}, h)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id, _ := decode(t, resp)["id"].(string)
	require.NotEmpty(t, id)
	return id
}

// createChannel creates an approval channel in the tenant of h, by a trusted
// write, naming policyID ("" names none), and returns its id.
func createChannel(t *testing.T, policyID string, h map[string]string) string {
	t.Helper()
	ext := uid("chanpol")
	body := map[string]any{
		"external_id": ext, "name": ext, "identity_type": "service",
		"sub_type": "approval_channel", "owner_user_id": "test-user",
	}
	if policyID != "" {
		body["credential_policy_id"] = policyID
	}
	resp := post(t, adminPath("/identities"), body, trusted(h))
	got := requireCreatedOrOK(t, resp, "create channel")
	id, _ := got["id"].(string)
	require.NotEmpty(t, id)
	return id
}

// clearChannelPolicy stores NULL as the channel's credential policy, the shape
// of a row written before ZeroID stored the resolved default on every identity.
func clearChannelPolicy(t *testing.T, channelID string) {
	t.Helper()
	_, err := testDB.NewUpdate().Table("identities").
		Set("credential_policy_id = NULL").
		Where("id = ?", channelID).
		Exec(context.Background())
	require.NoError(t, err)
}

func patchPolicy(t *testing.T, id string, body map[string]any, h map[string]string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPatch, adminPath("/credential-policies/"+id), body, h)
}

func policyTTL(t *testing.T, id string, h map[string]string) float64 {
	t.Helper()
	resp := get(t, adminPath("/credential-policies/"+id), h)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	ttl, _ := decode(t, resp)["max_ttl_seconds"].(float64)
	return ttl
}

func requireStatus(t *testing.T, resp *http.Response, want int, what string) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, want, resp.StatusCode, what)
}

func TestApprovalChannelPolicyNeedsTrustedWrite(t *testing.T) {
	t.Run("the policy a channel names", func(t *testing.T) {
		h := channelPolicyTenant(t)
		pol := createPolicyIn(t, uid("chan-own"), h)
		createChannel(t, pol, h)

		requireForbidden(t, patchPolicy(t, pol, map[string]any{"max_ttl_seconds": 60}, h), "untrusted update")
		require.Equal(t, float64(3600), policyTTL(t, pol, h), "a refused update writes nothing")
		status, _ := deletePolicy(t, pol, h)
		require.Equal(t, http.StatusForbidden, status, "untrusted delete is the channel's 403, not the generic 409")

		requireStatus(t, patchPolicy(t, pol, map[string]any{"max_ttl_seconds": 60}, trusted(h)), http.StatusOK, "trusted update")
		require.Equal(t, float64(60), policyTTL(t, pol, h))
	})

	t.Run("a policy the channel's active key names", func(t *testing.T) {
		h := channelPolicyTenant(t)
		own := createPolicyIn(t, uid("chan-own"), h)
		keyPol := createPolicyIn(t, uid("chan-key"), h)
		ch := createChannel(t, own, h)
		keyID := createPolicyKey(t, keyPol, ch, trusted(h))

		requireForbidden(t, patchPolicy(t, keyPol, map[string]any{"max_ttl_seconds": 60}, h), "untrusted update")

		// A revoked key holds nothing.
		revokeAPIKey(t, keyID, trusted(h))
		requireStatus(t, patchPolicy(t, keyPol, map[string]any{"max_ttl_seconds": 60}, h), http.StatusOK, "after the key is revoked")
	})

	t.Run("the default policy of a channel that names none", func(t *testing.T) {
		h := channelPolicyTenant(t)
		ch := createChannel(t, "", h)
		def := defaultPolicyID(t, h["X-Account-ID"], h["X-Project-ID"])
		clearChannelPolicy(t, ch)
		other := createPolicyIn(t, uid("unrelated"), h)

		requireForbidden(t, patchPolicy(t, def, map[string]any{"max_ttl_seconds": 60}, h), "untrusted update")
		requireForbidden(t, patchPolicy(t, def, map[string]any{"is_active": false}, h), "untrusted deactivation")
		requireForbidden(t, patchPolicy(t, def, map[string]any{"name": uid("renamed")}, h), "untrusted rename away")
		status, _ := deletePolicy(t, def, h)
		require.Equal(t, http.StatusForbidden, status, "untrusted delete")

		// A policy no channel depends on stays the tenant's to change.
		requireStatus(t, patchPolicy(t, other, map[string]any{"max_ttl_seconds": 60}, h), http.StatusOK, "unrelated policy")
		status, _ = deletePolicy(t, other, h)
		require.Equal(t, http.StatusNoContent, status, "unrelated delete")

		// With the default gone, a rename that makes a policy the default
		// binds the channel too.
		status, _ = deletePolicy(t, def, trusted(h))
		require.Equal(t, http.StatusNoContent, status, "trusted delete of the default")
		pol := createPolicyIn(t, uid("future-default"), h)
		requireForbidden(t, patchPolicy(t, pol, map[string]any{"name": "default"}, h), "untrusted rename to default")
		requireStatus(t, patchPolicy(t, pol, map[string]any{"name": "default"}, trusted(h)), http.StatusOK, "trusted rename")
	})

	t.Run("a deactivated channel holds nothing", func(t *testing.T) {
		h := channelPolicyTenant(t)
		pol := createPolicyIn(t, uid("chan-gone"), h)
		ch := createChannel(t, pol, h)

		requireForbidden(t, patchPolicy(t, pol, map[string]any{"max_ttl_seconds": 60}, h), "while live")
		requireStatus(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+ch),
			map[string]any{"status": "deactivated"}, trusted(h)), http.StatusOK, "deactivate the channel")
		requireStatus(t, patchPolicy(t, pol, map[string]any{"max_ttl_seconds": 60}, h), http.StatusOK, "after deactivation")
	})
}

// TestChannelReactivationWaitsForAPolicyWrite pins the lock order: a write
// that makes an identity a live approval channel without changing its policy
// (a reactivation here; a promotion is the same write) waits for a policy
// write that holds the policy row, so that policy write's channel check
// cannot miss it.
func TestChannelReactivationWaitsForAPolicyWrite(t *testing.T) {
	ctx := context.Background()
	h := channelPolicyTenant(t)
	pol := createPolicyIn(t, uid("chan-lock"), h)
	ch := createChannel(t, pol, h)
	requireStatus(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+ch),
		map[string]any{"status": "deactivated"}, trusted(h)), http.StatusOK, "deactivate the channel")

	repo := postgres.NewIdentityRepository(testDB)
	channel, err := repo.GetByID(ctx, ch, h["X-Account-ID"], h["X-Project-ID"])
	require.NoError(t, err)

	// A policy write holds the policy row, as UpdateGuarded does.
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "SELECT id FROM credential_policies WHERE id = ? FOR UPDATE", pol)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		prior := channel.Status
		channel.Status = domain.IdentityStatusActive
		done <- repo.Update(ctx, channel, postgres.IdentityUpdate{PriorStatus: prior, PriorSubType: channel.SubType})
	}()
	select {
	case err := <-done:
		t.Fatalf("the reactivation did not wait for the policy write (err %v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, tx.Commit())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the reactivation did not finish after the policy write committed")
	}
}
