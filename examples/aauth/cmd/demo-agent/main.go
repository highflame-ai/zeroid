// Command demo-agent is a workload that holds no secrets: it gets its
// platform token, keeps one Ed25519 key for its pod, enrolls at ZeroID's
// AAuth Agent Provider with aauth-go's client, then calls two resources with
// one HTTP client that does not know which protocol each speaks: an AAuth
// resource accepts the signed agent token, and an OAuth-only MCP resource
// answers with a challenge the client meets by bridging at ZeroID (see
// demo.AutoTransport). It narrates each step.
//
// PLATFORM chooses where the platform token comes from: mockidp (local, the
// default), k8s (a projected token file) or aws (STS web identity token). Only
// mockidp is exercised by the local demo.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"

	"github.com/highflame-ai/zeroid/examples/aauth/demo"
)

func main() {
	issuer := demo.Env("ZEROID_ISSUER", "https://auth.zeroid.test")
	resource := demo.Env("RESOURCE", "https://resource.zeroid.test")
	ctx := context.Background()

	client, err := demo.ClientTrusting(demo.Env("CA_FILE", ""), time.Minute)
	must(err)

	var platform demo.PlatformToken
	switch p := demo.Env("PLATFORM", "mockidp"); p {
	case "mockidp":
		platform = demo.MockIdPToken(http.DefaultClient, demo.Env("MOCKIDP_URL", "http://mockidp:8080"),
			demo.Env("SA_SUBJECT", "system:serviceaccount:agents:planner"))
	case "k8s":
		platform = demo.FileToken(demo.Env("TOKEN_FILE", "/var/run/secrets/zeroid/token"))
	case "aws":
		platform = demo.AWSToken(os.Getenv("AWS_SIGNING_ALGORITHM"))
	default:
		log.Fatalf("PLATFORM %q: want mockidp, k8s or aws", p)
	}

	step(1, "Platform identity token (no secret anywhere)")
	token, err := platform(ctx, issuer)
	must(err)
	claims := payload(token)
	fmt.Printf("    iss %v\n    sub %v\n    aud %v\n", claims["iss"], claims["sub"], claims["aud"])

	step(2, "Agent key, one per pod")
	keyFile := demo.Env("KEY_FILE", "/pod/agent.key")
	key, err := demo.LoadOrCreateKey(keyFile)
	must(err)
	fmt.Printf("    Ed25519 key at %s\n", keyFile)

	step(3, "Enroll at ZeroID's Agent Provider (aauth-go client, hwk-signed)")
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: client}
	agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": token})
	must(err)
	agentToken, err := agent.MintToken()
	must(err)
	ac := payload(agentToken)
	fmt.Printf("    agent %v\n    iss   %v\n    cnf   bound to this pod's key\n    exp   in %ds\n",
		ac["sub"], ac["iss"], int64(ac["exp"].(float64))-time.Now().Unix())

	// One client for every resource: it tries AAuth, and bridges to OAuth
	// when a resource's challenge asks for it.
	signer := aauth.NewTransport(agent, nil)
	signer.Base = client.Transport
	auto := &demo.AutoTransport{AAuth: signer, Base: client.Transport, Issuer: issuer, Key: key, AgentToken: agent.MintToken,
		OnBridge: func(resource, access string) {
			bc := payload(access)
			fmt.Printf("    401 with an OAuth challenge, so the client bridged at ZeroID for %s\n      sub %v\n      aauth_agent %v\n      aud %v\n",
				resource, bc["sub"], bc["aauth_agent"], bc["aud"])
		}}
	hc := &http.Client{Transport: auto, Timeout: 30 * time.Second}

	step(4, "Call the agent-identity API (the client doesn't know what it speaks)")
	resp, err := hc.Get(resource + "/whoami")
	must(err)
	var who map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&who)
	_ = resp.Body.Close()
	fmt.Printf("    %d via AAuth: the resource accepted the signed agent token\n    %v\n", resp.StatusCode, who)

	step(5, "Call the MCP tool (the same client)")
	resp, err = hc.Post(resource+"/mcp", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`))
	must(err)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	fmt.Printf("    %d via OAuth, retried with the DPoP-bound access token\n    %v\n", resp.StatusCode, out["result"])
	if resp.StatusCode != 200 {
		log.Fatalf("MCP call: status %d", resp.StatusCode)
	}
	fmt.Println("\nDone: no secret was stored, shipped or exchanged.")
}

func step(n int, title string) { fmt.Printf("\n[%d] %s\n", n, title) }

func payload(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	out := map[string]any{}
	if len(parts) == 3 {
		if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(b, &out)
		}
	}
	return out
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
