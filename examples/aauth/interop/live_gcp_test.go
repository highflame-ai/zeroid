package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/examples/aauth/demo"
)

// TestAAuthLiveGCP enrolls an agent from a real Google Cloud service
// account's ID token, through the gcp issuer preset. It is skipped unless
// AAUTH_LIVE_GCP_TOKEN_FILE names a fresh token for audience
// https://zeroid.test, with the service account's email:
//
//	gcloud auth print-identity-token --impersonate-service-account=SA_EMAIL \
//	  --audiences=https://zeroid.test --include-email > /tmp/gcp-token
//	AAUTH_LIVE_GCP_TOKEN_FILE=/tmp/gcp-token GOWORK=off go test ./interop -run TestAAuthLiveGCP -v
//
// It reaches Google for its discovery document and keys, and nothing else
// outside the machine.
func TestAAuthLiveGCP(t *testing.T) {
	path := os.Getenv("AAUTH_LIVE_GCP_TOKEN_FILE")
	if path == "" {
		t.Skip("set AAUTH_LIVE_GCP_TOKEN_FILE to a fresh Google service account ID token for audience " + issuer)
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	gcpToken := strings.TrimSpace(string(raw))
	claims := decodePayload(t, gcpToken)
	email, _ := claims["email"].(string)
	sub, _ := claims["sub"].(string)
	require.Equal(t, "https://accounts.google.com", claims["iss"])
	require.True(t, strings.HasSuffix(email, ".gserviceaccount.com"), "a service account's token, with --include-email")
	_, hasJTI := claims["jti"]
	t.Logf("[1] Google ID token: sub %s, email %s, jti present: %v, lifetime %ds",
		sub, email, hasJTI, int64(claims["exp"].(float64)-claims["iat"].(float64)))

	e := newEnv(t)
	ctx := context.Background()
	row := e.admin(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "preset": "gcp", "issuer": "https://accounts.google.com", "display_name": "GCP", "audiences": []string{issuer},
		"claim_constraints": map[string]any{"email": []string{email}},
	}, http.StatusCreated)
	assert.EqualValues(t, 3600, row["max_token_age_seconds"], "the gcp preset")
	e.admin(t, http.MethodPost, "/external-issuers/"+row["id"].(string)+"/bindings",
		map[string]any{"subject_key": sub, "identity_id": e.agentID}, http.StatusCreated)
	t.Logf("[2] gcp preset row pinning %s; binding %s -> agent", email, sub)

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": gcpToken})
	require.NoError(t, err, "enroll with the Google ID token")
	assert.Equal(t, "aauth:"+e.agentID+"@"+zeroidHost, agent.ID.String())
	t.Logf("[3] enrolled: %s", agent.ID)

	_, err = ap.Issue(ctx, key, map[string]string{"attestation": gcpToken})
	require.NoError(t, err, "the same key may redeem it again")
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ap.Issue(ctx, thief, map[string]string{"attestation": gcpToken})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already redeemed by another key")
	t.Logf("[4] the same token, no jti: the same key again ok, another key refused")

	tr := aauth.NewTransport(agent, nil)
	tr.Base = e.client.Transport
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(resource + "/whoami")
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	agentToken, err := agent.MintToken()
	require.NoError(t, err)
	access, err := demo.Bridge(ctx, e.client, issuer, agentToken, key, resource, "tools:read")
	require.NoError(t, err)
	out, err := demo.CallMCP(ctx, e.client, resource+"/mcp", access, key, "search")
	require.NoError(t, err)
	t.Logf("[5] aauth-go guard accepted it; bridged MCP call: %v", out["result"])
}
