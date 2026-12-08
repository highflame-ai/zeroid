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
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/examples/aauth/demo"
)

// TestAAuthLiveAWS runs every Agent Provider feature from one real AWS STS
// web identity token, against aauth-go's client, resource guard and person
// server. It is skipped unless AAUTH_LIVE_AWS_TOKEN_FILE names a fresh token
// minted for audience https://zeroid.test:
//
//	aws sts get-web-identity-token --audience https://zeroid.test --signing-algorithm RS256 \
//	  --output json | jq -r .WebIdentityToken > /tmp/aws-token
//	AAUTH_LIVE_AWS_TOKEN_FILE=/tmp/aws-token GOWORK=off go test ./interop -run TestAAuthLiveAWS -v
//
// It reaches the AWS account's token issuer for its keys, and nothing else
// outside the machine.
func TestAAuthLiveAWS(t *testing.T) {
	path := os.Getenv("AAUTH_LIVE_AWS_TOKEN_FILE")
	if path == "" {
		t.Skip("set AAUTH_LIVE_AWS_TOKEN_FILE to a fresh AWS STS web identity token for audience " + issuer)
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	awsToken := strings.TrimSpace(string(raw))
	awsClaims := decodePayload(t, awsToken)
	awsIss, _ := awsClaims["iss"].(string)
	role, _ := awsClaims["sub"].(string)
	require.Contains(t, awsIss, ".tokens.sts.global.api.aws", "an AWS STS web identity token")
	t.Logf("[1] AWS STS token: iss %s, sub %s, %ds left", awsIss, role,
		int64(awsClaims["exp"].(float64))-time.Now().Unix())

	e := newEnv(t)
	ctx := context.Background()
	e.admin(t, http.MethodPatch, "/credential-policies/"+e.policyID,
		map[string]any{"aauth_person_server": personServer}, http.StatusOK)
	row := e.admin(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "AWS account", "issuer": awsIss, "audiences": []string{issuer},
	}, http.StatusCreated)
	e.admin(t, http.MethodPost, "/external-issuers/"+row["id"].(string)+"/bindings", map[string]any{
		"subject_key": role, "identity_id": e.agentID,
	}, http.StatusCreated)
	agentID := "aauth:" + e.agentID + "@" + zeroidHost

	// Enrollment, with aauth-go's client.
	durable, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	agent, err := ap.Enroll(ctx, durable, map[string]string{"attestation": awsToken})
	require.NoError(t, err, "enroll with the AWS token")
	assert.Equal(t, agentID, agent.ID.String())
	assert.Equal(t, personServer, agent.PS, "the ps claim")
	t.Logf("[2] enrolled: %s, ps %s", agent.ID, agent.PS)

	// The same AWS token with another key: refused.
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ap.Issue(ctx, thief, map[string]string{"attestation": awsToken})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already redeemed by another key")
	t.Logf("[3] the same AWS token with another key: refused (%v)", err)

	// An aauth-go resource guard accepts the agent.
	call := func(a *aauth.Agent) map[string]any {
		t.Helper()
		tr := aauth.NewTransport(a, nil)
		tr.Base = e.client.Transport
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(resource + "/whoami")
		require.NoError(t, err)
		body := readJSON(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		return body
	}
	assert.Equal(t, agentID, call(agent)["agent"])
	t.Logf("[4] aauth-go resource guard accepted %s", agentID)

	// The bridge to an OAuth-only MCP resource.
	agentToken, err := agent.MintToken()
	require.NoError(t, err)
	access, err := demo.Bridge(ctx, e.client, issuer, agentToken, durable, resource, "tools:read")
	require.NoError(t, err)
	out, err := demo.CallMCP(ctx, e.client, resource+"/mcp", access, durable, "search")
	require.NoError(t, err)
	t.Logf("[5] bridged DPoP token, MCP tool result: %v", out["result"])

	// A sub-agent, with its own key.
	_, subKey, _ := ed25519.GenerateKey(rand.Reader)
	issued, err := ap.Subagent(ctx, agent, subKey.Public(), "worker1")
	require.NoError(t, err)
	subID, err := aauth.ParseAgentIdentifier("aauth:" + e.agentID + "+worker1@" + zeroidHost)
	require.NoError(t, err)
	sub, err := aauth.NewAgent(subID, aauth.WithKey(subKey), aauth.WithIssuer(issuer),
		aauth.WithTokenSource(func() (string, error) { return issued.AgentToken, nil }))
	require.NoError(t, err)
	assert.Equal(t, subID.String(), call(sub)["agent"])
	t.Logf("[6] sub-agent %s accepted", subID)

	// Two-key refresh, with no AWS token.
	_, eph, _ := ed25519.GenerateKey(rand.Reader)
	refreshed, err := ap.Refresh(ctx, durable, eph, nil)
	require.NoError(t, err, "two-key refresh")
	var rc aauth.AgentClaims
	_, _, err = jwt.NewParser().ParseUnverified(refreshed.AgentToken, &rc)
	require.NoError(t, err)
	refreshedAgent, err := aauth.NewAgent(agent.ID, aauth.WithKey(eph), aauth.WithIssuer(issuer),
		aauth.WithTokenSource(func() (string, error) { return refreshed.AgentToken, nil }))
	require.NoError(t, err)
	assert.Equal(t, agentID, call(refreshedAgent)["agent"])
	t.Logf("[7] refreshed to a fresh key without the AWS token; same agent %s", rc.Subject)

	// Revoking the agent's current token: revoked at aauth-go's person
	// server, and the durable key is cut off.
	e.revokeAgentToken(t, refreshed.AgentToken)
	n, err := e.srv.RunAAuthPersonServerRevocationsOnce(ctx)
	require.NoError(t, err)
	revoked, err := e.psStore.IsRevoked(ctx, issuer, rc.ID)
	require.NoError(t, err)
	assert.True(t, revoked, "aauth-go's person server recorded the revocation")
	_, eph2, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ap.Refresh(ctx, durable, eph2, nil)
	require.Error(t, err, "the durable key is cut off")
	t.Logf("[8] revoked: %d revocation(s) delivered to the person server; further refresh refused", n)
}
