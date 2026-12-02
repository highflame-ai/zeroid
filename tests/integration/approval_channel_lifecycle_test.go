package integration_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// Issuing, rotating or removing credentials of an approval channel (an
// identity with sub_type approval_channel) requires a request marked with
// zeroid.WithTrustedApprovalChannelWrite, and discovery ingest leaves
// approval channels unchanged. A scope, ciba:approve included, makes no
// identity an approval channel.

func issueChannelCredential(t *testing.T, identityID string, scopes []string, headers map[string]string) *http.Response {
	t.Helper()
	return post(t, adminPath("/credentials/issue"), map[string]any{
		"identity_id": identityID, "scopes": scopes, "grant_type": "client_credentials",
	}, headers)
}

func TestApprovalChannelCredentialIssue(t *testing.T) {
	t.Run("untrusted issue for an approval channel is refused", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, issueChannelCredential(t, ch.ID, []string{channelScope}, adminHeaders()), "with a scope")
		requireForbidden(t, issueChannelCredential(t, ch.ID, nil, adminHeaders()), "without scopes")
	})

	t.Run("a scope refusal is a client error", func(t *testing.T) {
		plain := registerPlainServiceIdentity(t)
		up := doRequest(t, http.MethodPatch, adminPath("/identities/"+plain.ID),
			map[string]any{"allowed_scopes": []string{"tools:read"}}, adminHeaders())
		require.Equal(t, http.StatusOK, up.StatusCode)
		_ = up.Body.Close()
		resp := issueChannelCredential(t, plain.ID, []string{"tools:write"}, adminHeaders())
		body := decode(t, resp)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
	})

	t.Run("trusted issue for an approval channel succeeds", func(t *testing.T) {
		ch := registerChannel(t)
		resp := issueChannelCredential(t, ch.ID, []string{channelScope}, channelWriteHeaders())
		body := decode(t, resp)
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	})
}

func TestApprovalChannelCredentialRotate(t *testing.T) {
	ch := registerChannel(t)
	resp := issueChannelCredential(t, ch.ID, []string{channelScope}, channelWriteHeaders())
	body := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	credID, _ := body["credential"].(map[string]any)["id"].(string)
	token, _ := body["token"].(map[string]any)["access_token"].(string)
	require.NotEmpty(t, credID)
	require.NotEmpty(t, token)

	requireForbidden(t, post(t, adminPath("/credentials/"+credID+"/rotate"), nil, adminHeaders()), "untrusted rotate")
	require.Equal(t, true, introspect(t, token)["active"], "a refused rotation leaves the credential active")

	rot := post(t, adminPath("/credentials/"+credID+"/rotate"), nil, channelWriteHeaders())
	require.Equal(t, http.StatusCreated, rot.StatusCode, "%v", decode(t, rot))
	require.Equal(t, false, introspect(t, token)["active"], "a trusted rotation revokes the old credential")
}

// TestCIBAApproveCredentialIssueAndRotate pins that a credential carrying
// ciba:approve, for an identity that is no approval channel, is issued and
// rotated by an ordinary admin call, like a credential carrying any other
// scope.
func TestCIBAApproveCredentialIssueAndRotate(t *testing.T) {
	plain := registerPlainServiceIdentity(t)
	up := doRequest(t, http.MethodPatch, adminPath("/identities/"+plain.ID),
		map[string]any{"allowed_scopes": []string{"ciba:approve"}}, adminHeaders())
	require.Equal(t, http.StatusOK, up.StatusCode)
	_ = up.Body.Close()

	resp := issueChannelCredential(t, plain.ID, []string{"ciba:approve"}, adminHeaders())
	body := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	credID, _ := body["credential"].(map[string]any)["id"].(string)
	token, _ := body["token"].(map[string]any)["access_token"].(string)
	require.NotEmpty(t, credID)
	require.Contains(t, decodeJWTPayload(t, token)["scopes"], "ciba:approve")

	rot := post(t, adminPath("/credentials/"+credID+"/rotate"), nil, adminHeaders())
	rotBody := decode(t, rot)
	require.Equal(t, http.StatusCreated, rot.StatusCode, "%v", rotBody)
	require.Equal(t, false, introspect(t, token)["active"], "the rotation revokes the old credential")
	newToken, _ := rotBody["token"].(map[string]any)["access_token"].(string)
	require.Contains(t, decodeJWTPayload(t, newToken)["scopes"], "ciba:approve", "and carries the scope forward")
}

func TestApprovalChannelCredentialRemovalRequiresTrustedContext(t *testing.T) {
	t.Run("OAuth client", func(t *testing.T) {
		ch := registerChannel(t)
		resp := registerClient(t, ch.ExternalID, "", channelWriteHeaders())
		body := decode(t, resp)
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
		id, _ := body["client"].(map[string]any)["id"].(string)
		require.NotEmpty(t, id)

		// The client is unlinked, so it is the operator's to manage: delete it
		// with no tenant in context.
		requireForbidden(t, doRequest(t, http.MethodDelete, adminPath("/oauth/clients/"+id), nil, nil), "untrusted delete")
		del := doRequest(t, http.MethodDelete, adminPath("/oauth/clients/"+id), nil, operatorChannelWriteHeaders())
		_ = del.Body.Close()
		require.Less(t, del.StatusCode, 300)
	})

	t.Run("API key", func(t *testing.T) {
		ch := registerChannel(t)
		resp := createKeyFor(t, ch.ID, trustedKeyHeaders())
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		body := decode(t, resp)
		id, _ := body["id"].(string)
		key, _ := body["key"].(string)
		require.NotEmpty(t, id)

		revoke := map[string]any{"reason": "test"}
		requireForbidden(t, post(t, adminPath("/api-keys/"+id+"/revoke"), revoke, untrustedKeyHeaders()), "untrusted revoke")
		requireScopeMinted(t, mintAPIKeyScope(t, key, channelScope), channelScope)

		ok := post(t, adminPath("/api-keys/"+id+"/revoke"), revoke, trustedKeyHeaders())
		_ = ok.Body.Close()
		require.Equal(t, http.StatusOK, ok.StatusCode)
	})
}

// ingestDiscoveredChannel ingests a discovered approval channel (a service
// with sub_type approval_channel) in the given tenant and returns its ID. No
// admin route ingests one, so it goes through the Go API, which refuses it
// without the trusted mark.
func ingestDiscoveredChannel(t *testing.T, accountID, projectID, externalID, origin, sourceID string) string {
	t.Helper()
	svc := service.NewIdentityService(postgres.NewIdentityRepository(testDB),
		service.NewCredentialPolicyService(postgres.NewCredentialPolicyRepository(testDB)), nil, nil, nil, testWIMSE)
	req := service.DiscoveredIdentityRequest{
		AccountID: accountID, ProjectID: projectID, ExternalID: externalID,
		Origin: domain.Origin(origin), SourceID: sourceID, Name: "bridge",
		IdentityType: domain.IdentityTypeService, SubType: domain.SubTypeApprovalChannel,
	}
	_, _, err := svc.UpsertDiscoveredIdentity(context.Background(), req)
	require.ErrorIs(t, err, service.ErrApprovalChannelWriteNotTrusted)
	identity, created, err := svc.UpsertDiscoveredIdentity(service.WithTrustedApprovalChannelWrite(context.Background()), req)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, domain.IdentityStatusDiscovered, identity.Status)
	return identity.ID
}

// TestDiscoveryLeavesApprovalChannelsUnchanged pins that discovery ingest,
// single or batch, and the source prune/release/purge sweeps do not modify an
// approval channel.
func TestDiscoveryLeavesApprovalChannelsUnchanged(t *testing.T) {
	ext := uid("okta-channel")
	source := uid("src")
	id := ingestDiscoveredChannel(t, testAccountID, testProjectID, ext, "okta", source)

	meta := map[string]any{"attestation_issuers": []string{"https://issuer.example.test"}}
	up := doRequest(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{"metadata": meta}, channelWriteHeaders())
	require.Equal(t, http.StatusOK, up.StatusCode, "%v", decode(t, up))

	readIdentity := func() map[string]any {
		r := get(t, adminPath("/identities/"+id), adminHeaders())
		require.Equal(t, http.StatusOK, r.StatusCode)
		return decode(t, r)
	}
	before := readIdentity()
	require.Equal(t, "approval_channel", before["sub_type"])

	change := map[string]any{
		"external_id": ext, "origin": "okta", "name": "renamed", "description": "changed",
		"metadata": map[string]any{"attestation_issuers": []string{"https://other.example.test"}},
	}
	single := post(t, adminPath("/identities/discovered"), change, adminHeaders())
	_ = single.Body.Close()
	require.Equal(t, http.StatusOK, single.StatusCode)
	ingestBatch(t, []map[string]any{change})

	require.Equal(t, 0, pruneStale(t, "okta", source, time.Now().UTC().Format(time.RFC3339Nano)))
	for _, path := range []string{"/identities/discovered/release-source", "/identities/discovered/purge-source"} {
		r := post(t, adminPath(path), map[string]any{"origin": "okta", "source_id": source}, adminHeaders())
		_ = r.Body.Close()
		require.Equal(t, http.StatusOK, r.StatusCode, path)
	}

	after := readIdentity()
	for _, k := range []string{"name", "description", "metadata", "status", "source_id", "sub_type", "identity_type", "allowed_scopes"} {
		require.Equal(t, before[k], after[k], "field %s", k)
	}
}

// TestDiscoveryTreatsCIBAApproveAsOrdinary pins that listing ciba:approve, on
// a discovered identity or on its credential policy, does not make it an
// approval channel: discovery ingest updates it, and the source prune sweep
// deactivates it, like any other discovered identity.
func TestDiscoveryTreatsCIBAApproveAsOrdinary(t *testing.T) {
	source := uid("src")
	policy := post(t, adminPath("/credential-policies"), map[string]any{
		"name": uid("ciba-approve-pol"), "max_ttl_seconds": 3600, "allowed_scopes": []string{"ciba:approve"},
	}, adminHeaders())
	policyBody := decode(t, policy)
	require.Equal(t, http.StatusCreated, policy.StatusCode, "an ordinary write may list it: %v", policyBody)
	policyID, _ := policyBody["id"].(string)
	require.NotEmpty(t, policyID)

	for name, patch := range map[string]map[string]any{
		"on the identity":          {"allowed_scopes": []string{"ciba:approve"}},
		"on its credential policy": {"credential_policy_id": policyID},
	} {
		t.Run(name, func(t *testing.T) {
			ext := uid("okta-lister")
			created := ingestDiscovered(t, map[string]any{
				"external_id": ext, "origin": "okta", "name": "lister", "source_id": source,
				"identity_type": "service",
			})
			id, _ := created["identity"].(map[string]any)["id"].(string)
			require.NotEmpty(t, id)
			up := doRequest(t, http.MethodPatch, adminPath("/identities/"+id), patch, adminHeaders())
			require.Equal(t, http.StatusOK, up.StatusCode, "an ordinary write: %v", decode(t, up))

			ingestDiscovered(t, map[string]any{"external_id": ext, "origin": "okta", "name": "renamed", "identity_type": "service"})
			r := get(t, adminPath("/identities/"+id), adminHeaders())
			require.Equal(t, http.StatusOK, r.StatusCode)
			got := decode(t, r)
			require.Equal(t, "renamed", got["name"], "discovery updates it")
			require.NotEqual(t, "approval_channel", got["sub_type"])
		})
	}

	require.Equal(t, 2, pruneStale(t, "okta", source, time.Now().UTC().Format(time.RFC3339Nano)),
		"the prune sweep deactivates both")
}
