package integration_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// While the RSA key is being replaced, every place ZeroID verifies its own
// tokens must accept one signed by a key in keys.rsa_verify_only_keys, whether
// that is the previous key or, on a replica not yet updated, the next one.
func TestVerifyOnlyRSAKeyIsTrusted(t *testing.T) {
	agentKey := generateKey(t)
	agent := registerIdentity(t, uid("rotation-agent"), []string{"data:read"}, ecPublicKeyPEM(t, agentKey))
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  buildAssertion(t, agentKey, agent.WIMSEURI),
		"scope":      "data:read",
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	token := resignVerifyOnly(t, decode(t, resp)["access_token"].(string), "at+jwt")

	assert.Equal(t, true, introspect(t, token)["active"], "introspection")

	const audience = "https://target.example.com"
	resp = post(t, adminPath("/proof/generate"), map[string]any{
		"identity_id": agent.ID, "audience": audience, "nonce": uid("rotation"),
	}, map[string]string{"Authorization": "Bearer " + token})
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "agent authentication: %v", body)

	proof := resignVerifyOnly(t, body["proof_token"].(string), "JWT")
	resp = post(t, adminPath("/proof/verify"), map[string]any{"proof_token": proof, "audience": audience}, adminHeaders())
	body = decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "proof verification: %v", body)
	assert.Equal(t, true, body["valid"], "proof verification: %v", body)

	subKey := generateKey(t)
	sub := registerIdentity(t, uid("rotation-sub"), []string{"data:read"}, ecPublicKeyPEM(t, subKey))
	resp = post(t, "/oauth2/token", map[string]any{
		"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token": token,
		"actor_token":   buildAssertion(t, subKey, sub.WIMSEURI),
		"scope":         "data:read",
	}, nil)
	body = decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "token exchange: %v", body)
	assert.Equal(t, "test-rsa-1", joseHeader(t, body["access_token"].(string))["kid"], "a verify-only key must not sign")
}
