// Command demo-agent is a workload that holds no secrets: it gets its
// platform token, keeps one Ed25519 key for its pod, enrolls at ZeroID's
// AAuth Agent Provider with aauth-go's client, then calls two resources with
// one HTTP client that does not know which protocol each speaks: an AAuth
// resource accepts the signed agent token, an OAuth-only MCP resource
// answers with a challenge the client meets by bridging at ZeroID (see
// demo.AutoTransport), and an API that needs the agent's person gets a person
// token from ZeroID's Person Server once the person approves. It narrates
// each step; a stand-in for your product does the approving.
//
// PLATFORM chooses where the platform token comes from: mockidp (local, the
// default), k8s (a projected token file) or aws (STS web identity token). Only
// mockidp is exercised by the local demo.
package main

import (
	"bytes"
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

	// One client for every resource: it tries AAuth, asks ZeroID's Person
	// Server when a resource needs the agent's person, and bridges to OAuth
	// when a resource's challenge asks for it.
	ps := &aauth.PSClient{BaseURL: issuer, HTTPClient: client, Agent: agent, OnRequirement: func(r aauth.Requirement) {
		if r.Requirement != aauth.RequirementInteraction {
			return
		}
		fmt.Printf("    202: ZeroID's Person Server asks the agent's person\n      open %s and enter %s\n", r.URL, r.Code)
		go func() {
			// Your product: it signs the person in and posts their decision.
			if err := approveAsProduct(r.Code); err != nil {
				log.Print(err)
			}
		}()
	}}
	_, err = ps.Discover(ctx)
	must(err)
	signer := aauth.NewTransport(agent, ps)
	signer.Capabilities = []string{aauth.CapabilityInteraction}
	signer.Base = client.Transport
	// The agent checks a resource's auth-token challenge against the
	// resource's keys, and the auth token against ZeroID's.
	keys := aauth.TokenVerifyOptions{Resolver: aauth.NewJWKSResolver(client)}
	signer.ResourceVerify, signer.AuthVerify = keys, keys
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

	step(6, "Call an API that needs the agent's person (the same client)")
	resp, err = hc.Get(resource + "/me")
	must(err)
	var person map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&person)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Fatalf("person call: status %d %v", resp.StatusCode, person)
	}
	fmt.Printf("    %d via AAuth with a person token from %v\n      person %v (this resource's own identifier for alice)\n",
		resp.StatusCode, person["person_server"], person["person"])

	step(7, "Write for alice: the API asks for an auth token granting notes:write (the same client)")
	resp, err = hc.Post(resource+"/notes", "application/json", strings.NewReader(`{"note":"buy milk"}`))
	must(err)
	var wrote map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&wrote)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Fatalf("write: status %d %v", resp.StatusCode, wrote)
	}
	fmt.Printf("    %d via AAuth with an auth token from %v\n      scope %v, and nothing more: alice approved that scope alone\n",
		resp.StatusCode, wrote["person_server"], wrote["scope"])
	fmt.Println("\nDone: no secret was stored, shipped or exchanged, and alice approved what the agent did for her.")
}

// approveAsProduct stands in for your product's consent page: alice brings
// the code, signs in (here: she is alice), and approves. The product finds
// the request by its code and posts her decision to ZeroID's admin API.
func approveAsProduct(code string) error {
	admin := demo.Env("ZEROID_ADMIN_URL", "http://zeroid:8899")
	headers := map[string]string{"X-Account-ID": demo.Env("ACCOUNT_ID", "acme"), "X-Project-ID": demo.Env("PROJECT_ID", "prod")}
	pending, err := adminPost(admin+"/aauth/person-server/pending/lookup", headers, map[string]any{"code": code})
	if err != nil {
		return err
	}
	fmt.Println("    alice signs in to the product, sees the agent and the resource, and approves")
	_, err = adminPost(admin+"/aauth/person-server/pending/"+fmt.Sprint(pending["id"])+"/decision", headers,
		map[string]any{"user_id": "alice", "approve": true})
	return err
}

func adminPost(url string, headers map[string]string, body any) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("%s: status %d %v", url, resp.StatusCode, out)
	}
	return out, nil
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
