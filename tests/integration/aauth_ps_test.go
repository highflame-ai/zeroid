package integration_test

// AAuth Person Server (internal/aauth/personserver), co-hosted with the
// Agent Provider: it publishes its own metadata and keys under the shared
// issuer, and authenticates agent requests to its token endpoints. It issues
// no tokens yet, so an authenticated request is answered 501.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid"
)

// withPersonServer turns the Person Server on with its own key.
func withPersonServer(t *testing.T, issuer string) (func(*zeroid.Config), ed25519.PrivateKey) {
	path, priv := writeAAuthKey(t)
	return func(c *zeroid.Config) {
		c.AAuth.PersonServer = zeroid.AAuthPersonServerConfig{Enabled: true, Issuer: issuer, SigningKeyPath: path}
	}, priv
}

// psRequest signs a POST to a Person Server path under the jwt scheme.
func (a *aauthFed) psRequest(t *testing.T, k agentKey, path, agentToken, authority string) apResponse {
	t.Helper()
	return a.do(t, a.signedAP(t, k, path, `sig=jwt;jwt="`+agentToken+`"`, `{"resource":"https://api.example"}`, authority, time.Now()))
}

func TestAAuthPersonServerCoHosted(t *testing.T) {
	mutate, psPriv := withPersonServer(t, "")
	a := newAAuthFedWith(t, mutate, "aauth_agent", "aauth_subagent")
	enroll := func(t *testing.T) (agentKey, string) {
		t.Helper()
		k := newAgentKey(t)
		res := a.bootstrap(t, k, a.assertion(t, nil))
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		return k, res.body["agent_token"].(string)
	}

	t.Run("one issuer, two metadata documents, two keys", func(t *testing.T) {
		ps := a.getJSON(t, "/.well-known/aauth-person.json")
		ap := a.getJSON(t, "/.well-known/aauth-agent.json")
		assert.Equal(t, federationIssuer, ps["issuer"])
		assert.Equal(t, ap["issuer"], ps["issuer"], "co-hosted roles share the issuer")
		assert.Equal(t, federationIssuer+"/ps/jwks.json", ps["jwks_uri"])

		var psKeys, apKeys struct{ Keys []map[string]any }
		require.NoError(t, json.Unmarshal(a.getRaw(t, "/ps/jwks.json"), &psKeys))
		require.NoError(t, json.Unmarshal(a.getRaw(t, "/ap/jwks.json"), &apKeys))
		require.Len(t, psKeys.Keys, 1)
		assert.Equal(t, "Ed25519", psKeys.Keys[0]["alg"])
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(psPriv.Public().(ed25519.PublicKey)), psKeys.Keys[0]["x"])
		assert.NotEqual(t, apKeys.Keys[0]["x"], psKeys.Keys[0]["x"], "each role has its own key")
	})

	t.Run("an agent from the Agent Provider reaches the token endpoints", func(t *testing.T) {
		k, token := enroll(t)
		for _, path := range []string{"/ps/person", "/ps/token"} {
			res := a.psRequest(t, k, path, token, aauthHost)
			assert.Equal(t, http.StatusNotImplemented, res.status, "%s: %v", path, res.body)
			assert.Equal(t, "server_error", res.body["error"])
		}
	})

	t.Run("an agent token signed with the Person Server's key is refused", func(t *testing.T) {
		k, token := enroll(t)
		forged := resign(t, token, psPriv)
		res := a.psRequest(t, k, "/ps/person", forged, aauthHost)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "invalid_jwt")
	})

	t.Run("a sub-agent is refused: its parent requests for it", func(t *testing.T) {
		pk, parent := enroll(t)
		child := newAgentKey(t)
		res := a.subagent(t, pk, parent, child, "ps1")
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		got := a.psRequest(t, child, "/ps/person", res.body["agent_token"].(string), aauthHost)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_request", got.body["error"])
	})

	t.Run("a revoked agent token is refused", func(t *testing.T) {
		k, token := enroll(t)
		row := a.credential(t, decodeJWTPayload(t, token)["jti"].(string))
		status, body := a.f.call(t, http.MethodPost, "/credentials/"+row["id"].(string)+"/revoke",
			map[string]any{"reason": "test"}, a.tn.headers)
		require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "revoke: %v", body)
		res := a.psRequest(t, k, "/ps/person", token, aauthHost)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "revoked_jwt")
	})
}

// resign returns token with its signature replaced by one from priv: the
// same header and claims, so only the key differs.
func resign(t *testing.T, token string, priv ed25519.PrivateKey) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	input := parts[0] + "." + parts[1]
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// TestAAuthPersonServerOwnIssuer: with aauth.person_server.issuer, requests
// must be signed for the Person Server's host, not the Agent Provider's.
func TestAAuthPersonServerOwnIssuer(t *testing.T) {
	const psHost = "people.zeroid.test"
	mutate, _ := withPersonServer(t, "https://"+psHost)
	a := newAAuthFedWith(t, mutate, "aauth_agent")
	assert.Equal(t, "https://"+psHost, a.getJSON(t, "/.well-known/aauth-person.json")["issuer"])

	k := newAgentKey(t)
	res := a.bootstrap(t, k, a.assertion(t, nil))
	require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
	token := res.body["agent_token"].(string)

	wrong := a.psRequest(t, k, "/ps/person", token, aauthHost)
	assert.Equal(t, http.StatusUnauthorized, wrong.status)
	assert.Contains(t, wrong.headers.Get("Signature-Error"), "invalid_signature")

	right := a.psRequest(t, k, "/ps/person", token, psHost)
	assert.Equal(t, http.StatusNotImplemented, right.status, "body=%v", right.body)
}
