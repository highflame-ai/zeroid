package integration_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// Setting sub_type approval_channel requires a request marked with
// zeroid.WithTrustedApprovalChannelWrite. The check runs on the decoded
// values, so it holds however the request body was spelled. No scope needs
// the mark: ciba:approve goes onto an identity, a credential policy or an API
// key by an ordinary write, like any other scope.

func channelWriteHeaders() map[string]string {
	h := adminHeaders()
	h[testApprovalChannelWriteHeader] = "1"
	return h
}

// operatorChannelWriteHeaders is the trusted approval-channel context with no
// tenant, the operator's context for managing unlinked clients.
func operatorChannelWriteHeaders() map[string]string {
	return map[string]string{testApprovalChannelWriteHeader: "1"}
}

func requireForbidden(t *testing.T, resp *http.Response, what string) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusForbidden, resp.StatusCode, what)
}

// createCIBAApprovePolicy creates, by an ordinary (untrusted) write, a
// credential policy listing ciba:approve, and returns its ID.
func createCIBAApprovePolicy(t *testing.T) string {
	t.Helper()
	resp := post(t, adminPath("/credential-policies"), map[string]any{
		"name":                uid("ciba-approve-pol"),
		"max_ttl_seconds":     3600,
		"allowed_grant_types": []string{"api_key", "client_credentials"},
		"allowed_scopes":      []string{"ciba:approve"},
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id, _ := decode(t, resp)["id"].(string)
	require.NotEmpty(t, id)
	return id
}

// requireCreatedOrOK checks an ordinary write was accepted.
func requireCreatedOrOK(t *testing.T, resp *http.Response, what string) map[string]any {
	t.Helper()
	body := decode(t, resp)
	require.Contains(t, []int{http.StatusOK, http.StatusCreated}, resp.StatusCode, "%s: %v", what, body)
	return body
}

func TestApprovalChannelWritesRequireTrustedContext(t *testing.T) {
	t.Run("register with the marker is refused", func(t *testing.T) {
		ext := uid("chan-marker")
		requireForbidden(t, post(t, adminPath("/agents/register"), map[string]any{
			"name": ext, "external_id": ext, "identity_type": "service",
			"sub_type": "approval_channel", "created_by": "test-user",
		}, adminHeaders()), "marker")
	})

	// Request bodies with non-canonical field spellings or duplicate keys are
	// refused rather than registering an identity.
	for name, tmpl := range map[string]string{
		"folded duplicate keys": `{"name":"%[1]s","external_id":"%[1]s","identity_type":"service","created_by":"test-user",` +
			`"sub_type":"approval_channel","ſub_type":"api_service"}`,
		"upper-case duplicate key": `{"name":"%[1]s","external_id":"%[1]s","identity_type":"service","created_by":"test-user",` +
			`"sub_type":"approval_channel","SUB_TYPE":"approval_channel"}`,
		"repeated key": `{"name":"%[1]s","external_id":"%[1]s","identity_type":"service","created_by":"test-user",` +
			`"sub_type":"api_service","sub_type":"approval_channel"}`,
	} {
		t.Run(name, func(t *testing.T) {
			ext := uid("chan-variant")
			body := json.RawMessage(fmt.Sprintf(tmpl, ext))
			resp := post(t, adminPath("/agents/register"), body, adminHeaders())
			defer func() { _ = resp.Body.Close() }()
			require.NotEqual(t, http.StatusCreated, resp.StatusCode, "a variant body must never create the identity")
			if resp.StatusCode < 400 || resp.StatusCode >= 500 {
				t.Fatalf("expected a 4xx refusal, got %d", resp.StatusCode)
			}
		})
	}

	t.Run("identity create with the marker is refused", func(t *testing.T) {
		ext := uid("ident-chan")
		requireForbidden(t, post(t, adminPath("/identities"), map[string]any{
			"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
			"sub_type": "approval_channel",
		}, adminHeaders()), "identity create")
	})

	t.Run("identity update cannot set the marker", func(t *testing.T) {
		ext := uid("ident-plain")
		resp := post(t, adminPath("/identities"), map[string]any{
			"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
		}, adminHeaders())
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		id, _ := decode(t, resp)["id"].(string)
		require.NotEmpty(t, id)

		// The update schema does not accept the sub-type at all: an identity
		// becomes an approval channel only when it is registered as one.
		requireClientError(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"sub_type": "approval_channel"}, adminHeaders()))
		got := get(t, adminPath("/identities/"+id), adminHeaders())
		require.Equal(t, http.StatusOK, got.StatusCode)
		require.NotEqual(t, "approval_channel", decode(t, got)["sub_type"])
	})

	t.Run("identity update changes an approval channel's sub_type only from a trusted context", func(t *testing.T) {
		ext := uid("chan-unmark")
		resp := post(t, adminPath("/agents/register"), map[string]any{
			"name": ext, "external_id": ext, "identity_type": "service",
			"sub_type": "approval_channel", "created_by": "test-user",
		}, channelWriteHeaders())
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		ident, _ := decode(t, resp)["identity"].(map[string]any)
		id, _ := ident["id"].(string)
		require.NotEmpty(t, id)

		requireForbidden(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"identity_type": "agent", "sub_type": "tool_agent"}, adminHeaders()), "clearing the sub_type untrusted")
		got := get(t, adminPath("/identities/"+id), adminHeaders())
		require.Equal(t, http.StatusOK, got.StatusCode)
		require.Equal(t, "approval_channel", decode(t, got)["sub_type"], "it is still an approval channel")

		// An unrelated update needs no mark.
		requireCreatedOrOK(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"description": "renamed"}, adminHeaders()), "an ordinary update")

		body := requireCreatedOrOK(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"identity_type": "agent", "sub_type": "tool_agent"}, channelWriteHeaders()), "clearing the sub_type trusted")
		require.Equal(t, "tool_agent", body["sub_type"])
	})

	t.Run("trusted context registers an approval channel", func(t *testing.T) {
		ext := uid("chan-trusted")
		resp := post(t, adminPath("/agents/register"), map[string]any{
			"name": ext, "external_id": ext, "identity_type": "service",
			"sub_type": "approval_channel", "allowed_scopes": []string{channelScope}, "created_by": "test-user",
		}, channelWriteHeaders())
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		ident, _ := decode(t, resp)["identity"].(map[string]any)
		require.Equal(t, "approval_channel", ident["sub_type"])
	})
}

// TestCIBAApproveNeedsNoTrustedWrite pins that ciba:approve is an ordinary
// scope: an untrusted write puts it on an identity, a credential policy or an
// API key, directly or by attaching a policy that lists it, and none of those
// makes the identity an approval channel.
func TestCIBAApproveNeedsNoTrustedWrite(t *testing.T) {
	notChannel := func(t *testing.T, identity map[string]any) {
		t.Helper()
		require.NotEqual(t, "approval_channel", identity["sub_type"])
	}

	t.Run("register listing it", func(t *testing.T) {
		ext := uid("lister")
		body := requireCreatedOrOK(t, post(t, adminPath("/agents/register"), map[string]any{
			"name": ext, "external_id": ext, "identity_type": "service",
			"allowed_scopes": []string{"ciba:approve"}, "created_by": "test-user",
		}, adminHeaders()), "register")
		ident, _ := body["identity"].(map[string]any)
		notChannel(t, ident)
		key, _ := body["api_key"].(string)
		requireScopeMinted(t, mintAPIKeyScope(t, key, "ciba:approve"), "ciba:approve")
	})

	t.Run("register an agent or MCP server listing it", func(t *testing.T) {
		for _, typ := range []string{"agent", "mcp_server"} {
			ext := uid("lister-" + typ)
			body := requireCreatedOrOK(t, post(t, adminPath("/agents/register"), map[string]any{
				"name": ext, "external_id": ext, "identity_type": typ,
				"allowed_scopes": []string{"tools:read", "ciba:approve"}, "created_by": "test-user",
			}, adminHeaders()), "register "+typ)
			key, _ := body["api_key"].(string)
			// No identity type is refused it.
			requireScopeMinted(t, mintAPIKeyScope(t, key, "ciba:approve"), "ciba:approve")
		}
	})

	t.Run("identity create and update listing it", func(t *testing.T) {
		ext := uid("ident-lister")
		created := requireCreatedOrOK(t, post(t, adminPath("/identities"), map[string]any{
			"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
			"allowed_scopes": []string{"ciba:approve"},
		}, adminHeaders()), "identity create")
		notChannel(t, created)

		ext = uid("ident-plain")
		plain := requireCreatedOrOK(t, post(t, adminPath("/identities"), map[string]any{
			"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
		}, adminHeaders()), "identity create")
		id, _ := plain["id"].(string)
		updated := requireCreatedOrOK(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"allowed_scopes": []string{"ciba:approve"}}, adminHeaders()), "update scopes")
		notChannel(t, updated)
		updated = requireCreatedOrOK(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+id),
			map[string]any{"credential_policy_id": createCIBAApprovePolicy(t)}, adminHeaders()), "attach policy")
		notChannel(t, updated)
	})

	t.Run("credential policy create and update listing it", func(t *testing.T) {
		createCIBAApprovePolicy(t)
		body := requireCreatedOrOK(t, post(t, adminPath("/credential-policies"), map[string]any{
			"name": uid("pol-plain"), "max_ttl_seconds": 3600, "allowed_scopes": []string{"tools:read"},
		}, adminHeaders()), "policy create")
		id, _ := body["id"].(string)
		requireCreatedOrOK(t, doRequest(t, http.MethodPatch, adminPath("/credential-policies/"+id),
			map[string]any{"allowed_scopes": []string{"tools:read", "ciba:approve"}}, adminHeaders()), "policy update")
	})

	t.Run("register with a policy listing it", func(t *testing.T) {
		ext := uid("lister-policy")
		body := requireCreatedOrOK(t, post(t, adminPath("/agents/register"), map[string]any{
			"name": ext, "external_id": ext, "identity_type": "service",
			"credential_policy_id": createCIBAApprovePolicy(t), "created_by": "test-user",
		}, adminHeaders()), "register with policy")
		ident, _ := body["identity"].(map[string]any)
		notChannel(t, ident)
		id, _ := ident["id"].(string)
		// Its credentials need no trusted mark either.
		key := apiKeyFrom(t, createKeyFor(t, id, untrustedKeyHeaders()))
		requireScopeMinted(t, mintAPIKeyScope(t, key, "ciba:approve"), "ciba:approve")
	})

	t.Run("API key with it, or with a policy listing it", func(t *testing.T) {
		ext := uid("key-owner")
		created := requireCreatedOrOK(t, post(t, adminPath("/identities"), map[string]any{
			"external_id": ext, "name": ext, "identity_type": "service", "owner_user_id": "test-user",
		}, adminHeaders()), "identity create")
		id, _ := created["id"].(string)

		h := untrustedKeyHeaders()
		requireCreatedOrOK(t, post(t, adminPath("/api-keys"), map[string]any{
			"name": uid("k"), "identity_id": id, "scopes": []string{"ciba:approve"},
		}, h), "api key scopes")
		requireCreatedOrOK(t, post(t, adminPath("/api-keys"), map[string]any{
			"name": uid("k"), "identity_id": id, "credential_policy_id": createCIBAApprovePolicy(t),
		}, h), "api key policy")
	})
}
