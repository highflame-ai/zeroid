package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/examples/aauth/demo"
)

// TestAAuthLiveK8s enrolls agents from real projected service account tokens
// a Kubernetes kubelet minted, verified against the cluster's own published
// keys. It is skipped unless AAUTH_LIVE_K8S_DIR names a directory holding:
//
//	discovery.json  kubectl get --raw /.well-known/openid-configuration
//	jwks.json       kubectl get --raw /openid/v1/jwks
//	planner.token   a pod's projected token (audience https://zeroid.test),
//	                read from inside the pod
//	other.token     another pod's, under another service account
//
// The cluster's discovery document and keys are served as they are, under
// the cluster's issuer host, because the cluster's API server is not
// reachable from the test; the tokens and keys are the cluster's own.
func TestAAuthLiveK8s(t *testing.T) {
	dir := os.Getenv("AAUTH_LIVE_K8S_DIR")
	if dir == "" {
		t.Skip("set AAUTH_LIVE_K8S_DIR to the files a live cluster gave (see the doc comment)")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return b
	}
	var discovery map[string]any
	require.NoError(t, json.Unmarshal(read("discovery.json"), &discovery))
	clusterIss := discovery["issuer"].(string)
	jwks := read("jwks.json")
	plannerFile, otherFile := filepath.Join(dir, "planner.token"), filepath.Join(dir, "other.token")

	e := newEnv(t)
	ctx := context.Background()
	u, err := url.Parse(clusterIss)
	require.NoError(t, err)
	discovery["jwks_uri"] = clusterIss + "/openid/v1/jwks" // the cluster's own keys, at a reachable address
	e.serveHost(t, u.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(discovery)
		case "/openid/v1/jwks":
			_, _ = w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))

	// The admin setup: trust the cluster, bind each service account to an agent.
	row := e.admin(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "kind cluster", "issuer": clusterIss, "audiences": []string{issuer},
	}, http.StatusCreated)
	other := e.admin(t, http.MethodPost, "/identities", map[string]any{
		"external_id": "other", "identity_type": "agent", "trust_level": "unverified",
		"owner_user_id": "user-1", "credential_policy_id": e.policyID,
	}, http.StatusCreated)
	for sub, id := range map[string]string{
		"system:serviceaccount:agents:planner": e.agentID,
		"system:serviceaccount:agents:other":   other["id"].(string),
	} {
		e.admin(t, http.MethodPost, "/external-issuers/"+row["id"].(string)+"/bindings",
			map[string]any{"subject_key": sub, "identity_id": id}, http.StatusCreated)
	}

	// The pod's agent key on its shared volume, and the token read the way
	// the demo agent reads it (demo.FileToken).
	keyFile := filepath.Join(t.TempDir(), "pod", "agent.key")
	plannerToken, err := demo.FileToken(plannerFile)(ctx, issuer)
	require.NoError(t, err)
	t.Logf("[1] kubelet-minted token: iss %s, sub %v", clusterIss, decodePayload(t, plannerToken)["sub"])

	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	enroll := func(token string) (*aauth.Agent, ed25519.PrivateKey) {
		t.Helper()
		key, err := demo.LoadOrCreateKey(keyFile)
		require.NoError(t, err)
		agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": token})
		require.NoError(t, err)
		return agent, key
	}

	workerA, keyA := enroll(plannerToken)
	assert.Equal(t, "aauth:"+e.agentID+"@"+zeroidHost, workerA.ID.String())
	t.Logf("[2] worker-a enrolled: %s", workerA.ID)

	// The pod's second container: the same projected token, the same key on
	// the shared volume.
	workerB, _ := enroll(plannerToken)
	assert.Equal(t, workerA.ID, workerB.ID)
	t.Logf("[3] worker-b, same pod, same token and key: enrolled as the same agent")

	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ap.Issue(ctx, thief, map[string]string{"attestation": plannerToken})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already redeemed by another key")
	t.Logf("[4] the pod's token with another key: refused")

	// Another pod, another service account, its own agent.
	otherToken, err := demo.FileToken(otherFile)(ctx, issuer)
	require.NoError(t, err)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	otherAgent, err := ap.Enroll(ctx, otherKey, map[string]string{"attestation": otherToken})
	require.NoError(t, err)
	assert.Equal(t, "aauth:"+other["id"].(string)+"@"+zeroidHost, otherAgent.ID.String())
	t.Logf("[5] the other pod's service account: its own agent %s", otherAgent.ID)

	// The agent at an aauth-go resource, and bridged to the MCP tool.
	tr := aauth.NewTransport(workerA, nil)
	tr.Base = e.client.Transport
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(resource + "/whoami")
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	agentToken, err := workerA.MintToken()
	require.NoError(t, err)
	access, err := demo.Bridge(ctx, e.client, issuer, agentToken, keyA, resource, "tools:read")
	require.NoError(t, err)
	out, err := demo.CallMCP(ctx, e.client, resource+"/mcp", access, keyA, "search")
	require.NoError(t, err)
	t.Logf("[6] aauth-go guard accepted it; bridged MCP call: %v", out["result"])
}
