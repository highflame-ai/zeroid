// Package interop checks ZeroID's AAuth Agent Provider against aauth-go, the
// reference implementation, in-process and with nothing leaving the machine:
//
//   - aauth-go's agentprovider client enrolls at ZeroID's POST /ap/token,
//     signing with aauth-go's own RFC 9421 signer;
//   - aauth-go's agent transport presents the ZeroID-issued agent token to a
//     resource guarded by aauth-go's ResourceGuard, which verifies it by
//     discovering ZeroID's metadata and JWKS itself;
//   - the bridged, DPoP-bound OAuth token reaches an OAuth-only resource,
//     and stops working when the agent token is revoked.
//
// Run with GOWORK=off from examples/aauth. Needs Docker (Postgres).
package interop

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
	"github.com/aauth-dev/aauth-go/personserver"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	zeroid "github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/examples/aauth/demo"
	"github.com/highflame-ai/zeroid/internal/mockidp"
)

const (
	zeroidHost   = "zeroid.test"
	resourceHost = "resource.test"
	psHost       = "ps.test"
	peopleHost   = "people.test" // an aauth-go resource that requires a person token
	remoteAPHost = "agents.test" // aauth-go's own Agent Provider, which ZeroID's tenant trusts
	people       = "https://" + peopleHost
	personServer = "https://" + psHost
	issuer       = "https://" + zeroidHost
	resource     = "https://" + resourceHost
)

// env is ZeroID, the mock cluster and the demo resource, each over TLS
// under its own host name, reached through one client that maps the names
// to the in-process servers.
type env struct {
	zeroidURL string // ZeroID by name; the client maps it to the in-process server
	srv       *zeroid.Server
	policyID  string
	psStore   *personserver.MemoryStore // aauth-go's person server at ps.test
	ca        *testCA
	addrs     *sync.Map // host:port -> local listener, for the client
	client    *http.Client
	idp       *mockidp.IdP
	headers   map[string]string
	sub       string
	agentID   string
}

func TestAAuthInterop(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	platform := e.platformToken(t)

	// 1. aauth-go's agent-provider client enrolls at ZeroID.
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	issued, err := ap.Issue(ctx, key, map[string]string{"attestation": platform})
	require.NoError(t, err, "aauth-go's client enrolls at ZeroID's /ap/token")
	assert.EqualValues(t, 900, issued.ExpiresIn)

	agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": platform})
	require.NoError(t, err, "the same key redeems the pod's platform token again")
	assert.Equal(t, "aauth:"+e.agentID+"@"+zeroidHost, agent.ID.String())

	// 2. aauth-go's transport presents the agent token to an aauth-go guard,
	// which verifies it from ZeroID's published metadata and JWKS.
	transport := aauth.NewTransport(agent, nil)
	transport.Base = e.client.Transport
	agentClient := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := agentClient.Get(resource + "/whoami")
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%v", body)
	assert.Equal(t, "aauth:"+e.agentID+"@"+zeroidHost, body["agent"])
	assert.Equal(t, issuer, body["agent_issuer"])
	assert.Equal(t, aauth.TypAgent, body["token_type"])

	// 3. The bridge: the agent token for a DPoP-bound OAuth token, accepted
	// by the OAuth-only resource.
	agentToken, err := agent.MintToken()
	require.NoError(t, err)
	access, err := demo.Bridge(ctx, e.client, issuer, agentToken, key, resource, "tools:read")
	require.NoError(t, err)
	out, err := demo.CallMCP(ctx, e.client, resource+"/mcp", access, key, "search")
	require.NoError(t, err, "the bridged token works at the OAuth resource")
	assert.Contains(t, fmt.Sprint(out["result"]), "ran search")

	// 3b. One client for both resources, told nothing about either: AAuth
	// where the resource accepts it, and a bridge where its OAuth challenge
	// asks for one, once per resource.
	var bridged []string
	auto := &http.Client{Timeout: 10 * time.Second, Transport: &demo.AutoTransport{
		AAuth: transport, Base: e.client.Transport, Issuer: issuer, Key: key, AgentToken: agent.MintToken,
		OnBridge: func(res, _ string) { bridged = append(bridged, res) },
	}}
	resp, err = auto.Get(resource + "/whoami")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "body=%v", readJSON(t, resp))
	assert.Empty(t, bridged, "an AAuth resource needs no bridge")
	for range 2 {
		resp, err = auto.Post(resource+"/mcp", "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`))
		require.NoError(t, err)
		body = readJSON(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body=%v", body)
		assert.Contains(t, fmt.Sprint(body["result"]), "ran search")
	}
	assert.Equal(t, []string{resource}, bridged, "one bridge for the OAuth resource, then the cached token")

	// A stolen bridged token without the key is useless.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	_, err = demo.CallMCP(ctx, e.client, resource+"/mcp", access, otherKey, "search")
	requireStatus(t, err, http.StatusUnauthorized, "a DPoP proof by another key")

	// 4. Revoking the agent token stops the bridged token at once.
	e.revokeAgentToken(t, agentToken)
	_, err = demo.CallMCP(ctx, e.client, resource+"/mcp", access, key, "search")
	requireStatus(t, err, http.StatusUnauthorized, "the bridged token died with its agent token")
}

// TestAAuthInteropSubagent: aauth-go's client asks ZeroID for a sub-agent
// token, signing with the parent's own agent token, and an aauth-go guard
// accepts the sub-agent.
func TestAAuthInteropSubagent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	parent, err := ap.Enroll(ctx, key, map[string]string{"attestation": e.platformToken(t)})
	require.NoError(t, err)

	_, subKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	issued, err := ap.Subagent(ctx, parent, subKey.Public(), "worker1")
	require.NoError(t, err, "aauth-go's client gets a sub-agent token from ZeroID's /ap/subagent")

	subID, err := aauth.ParseAgentIdentifier("aauth:" + e.agentID + "+worker1@" + zeroidHost)
	require.NoError(t, err)
	sub, err := aauth.NewAgent(subID, aauth.WithKey(subKey), aauth.WithIssuer(issuer),
		aauth.WithTokenSource(func() (string, error) { return issued.AgentToken, nil }))
	require.NoError(t, err)
	transport := aauth.NewTransport(sub, nil)
	transport.Base = e.client.Transport
	resp, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get(resource + "/whoami")
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "an aauth-go guard accepts the sub-agent: %v", body)
	assert.Equal(t, subID.String(), body["agent"])

	// A sub-agent may not have sub-agents.
	_, grandKey, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ap.Subagent(ctx, sub, grandKey.Public(), "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 403")
}

// TestAAuthInteropPersonServer: aauth-go's client discovers ZeroID's Person
// Server, co-hosted with the Agent Provider under one issuer, and gets a
// person token once the agent's person approves through the decision API;
// aauth-go verifies it, and aauth-go's agent Transport meets an aauth-go
// resource's requirement=person-token with it.
func TestAAuthInteropPersonServer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	md, err := (&aauth.PSClient{BaseURL: issuer, HTTPClient: e.client}).Discover(ctx)
	require.NoError(t, err, "aauth-go validates /.well-known/aauth-person.json")
	assert.Equal(t, issuer, md.Issuer)
	assert.Equal(t, issuer+"/ps/person", md.PersonTokenEndpoint)
	assert.Equal(t, issuer+"/ps/token", md.AuthTokenEndpoint)

	kid := func(path string) string {
		resp, err := e.client.Get(issuer + path)
		require.NoError(t, err)
		return readJSON(t, resp)["keys"].([]any)[0].(map[string]any)["kid"].(string)
	}
	psKid, apKid := kid("/ps/jwks.json"), kid("/ap/jwks.json")
	keys := aauth.NewJWKSResolver(e.client)
	_, err = keys.ResolveKey(ctx, issuer, aauth.WellKnownPerson, psKid, nil)
	require.NoError(t, err, "the Person Server's key, found through aauth-person.json")
	_, err = keys.ResolveKey(ctx, issuer, aauth.WellKnownPerson, apKid, nil)
	require.Error(t, err, "the Agent Provider's key is not the Person Server's")

	// The product: told of each request by the notifier, it approves as the
	// agent's person.
	prompts := make(chan zeroid.AAuthConsentPrompt, 4)
	e.srv.SetAAuthConsentNotifier(func(_ context.Context, p zeroid.AAuthConsentPrompt) error {
		prompts <- p
		return nil
	})
	approved := make(chan error, 1)
	go func() {
		select {
		case p := <-prompts:
			approved <- e.decide(p.PendingID, p.PersonUserID)
		case <-time.After(15 * time.Second):
			approved <- errors.New("no prompt")
		}
	}()

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": e.platformToken(t)})
	require.NoError(t, err)
	assert.Equal(t, issuer, agent.PS, "the agent token names the co-hosted Person Server")
	ps := &aauth.PSClient{BaseURL: issuer, HTTPClient: e.client, Agent: agent}
	_, err = ps.Discover(ctx)
	require.NoError(t, err)

	// aauth-go's client follows the 202 and polls until the person decides;
	// it checks typ, aud, cnf.jwk and iss of what it gets.
	res, err := ps.RequestPersonToken(ctx, aauth.PersonTokenRequest{Resource: people})
	require.NoError(t, err, "a person token once the person approves")
	require.NoError(t, <-approved)
	claims, err := aauth.VerifyPersonToken(ctx, res.PersonToken, people, aauth.TokenVerifyOptions{Resolver: keys})
	require.NoError(t, err, "aauth-go verifies the person token against ZeroID's published keys")
	assert.Equal(t, issuer, claims.Issuer)

	// aauth-go's Transport meets the resource's requirement=person-token on
	// its own; the approval is remembered, so no one is asked again.
	transport := aauth.NewTransport(agent, ps)
	transport.Base = e.client.Transport
	resp, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get(people + "/me")
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%v", body)
	assert.Equal(t, aauth.TypPerson, body["token_type"])
	assert.Equal(t, issuer, body["issuer"])
	assert.Equal(t, claims.Subject, body["subject"], "the same directed sub at the same resource")
	assert.Empty(t, prompts, "a remembered approval prompts no one")
}

// TestAAuthInteropAuthToken: aauth-go's resource guard asks for an auth
// token granting notes:write (requirement=auth-token, with a resource token
// for the person token the agent presented). aauth-go's Transport takes it
// to ZeroID's Person Server, the agent's person approves that scope, and
// the write goes through with the auth token, which aauth-go's guard
// verifies: three-party auth tokens, end to end.
func TestAAuthInteropAuthToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	prompts := make(chan zeroid.AAuthConsentPrompt, 4)
	e.srv.SetAAuthConsentNotifier(func(_ context.Context, p zeroid.AAuthConsentPrompt) error {
		prompts <- p
		return nil
	})
	// The product approves whatever the agent's person is asked.
	go func() {
		for p := range prompts {
			_ = e.decide(p.PendingID, p.PersonUserID)
		}
	}()
	t.Cleanup(func() { close(prompts) })

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	agent, err := (&agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}).Enroll(ctx, key, map[string]string{"attestation": e.platformToken(t)})
	require.NoError(t, err)
	ps := &aauth.PSClient{BaseURL: issuer, HTTPClient: e.client, Agent: agent}
	_, err = ps.Discover(ctx)
	require.NoError(t, err)
	transport := aauth.NewTransport(agent, ps)
	transport.Base = e.client.Transport
	// The agent checks the resource's challenge against its keys, and the
	// auth token against ZeroID's.
	keys := aauth.TokenVerifyOptions{Resolver: aauth.NewJWKSResolver(e.client)}
	transport.ResourceVerify, transport.AuthVerify = keys, keys
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}

	resp, err := client.Post(people+"/notes", "application/json", strings.NewReader(`{"note":"hi"}`))
	require.NoError(t, err)
	body := readJSON(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%v", body)
	assert.Equal(t, aauth.TypAuth, body["token_type"], "aauth-go's guard accepted ZeroID's auth token")
	assert.Equal(t, issuer, body["issuer"])
	assert.Equal(t, "notes:write", body["scope"])
}

// TestAAuthInteropPersonServerRemoteAgentProvider: ZeroID's Person Server
// acts for the agents of aauth-go's own Agent Provider, which the tenant
// trusts through an aauth_agent_provider issuer row. ZeroID discovers its
// keys from its aauth-agent.json and adopts the agent on first contact,
// owned by the row's person, who approves through the interaction code
// aauth-go's client surfaces.
func TestAAuthInteropPersonServerRemoteAgentProvider(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// An ES256 Agent Provider: ZeroID verifies its agent tokens and its
	// signed revocations by the algorithm its key set publishes.
	apKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	remote, err := agentprovider.New(agentprovider.Config{Issuer: "https://" + remoteAPHost, Key: apKey, HTTPClient: e.client})
	require.NoError(t, err)
	srv := e.ca.serve(t, remoteAPHost, remote)
	e.addrs.Store(remoteAPHost+":443", srv.Listener.Addr().String())

	e.admin(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "aauth_agent_provider", "issuer": "https://" + remoteAPHost, "enabled": true,
		"first_contact": "adopt", "first_contact_project_id": e.headers["X-Project-ID"], "first_contact_credential_policy_id": e.policyID,
		"first_contact_owner_user_id": "user-remote",
	}, http.StatusCreated)

	agentPub, agentKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	token, claims, err := remote.IssueAgentToken(ctx, agentprovider.AgentTokenParams{
		Name: "helper", Key: aauth.NewEd25519JWK(agentPub), PS: issuer})
	require.NoError(t, err)
	id, err := aauth.ParseAgentIdentifier(claims.Subject)
	require.NoError(t, err)
	agent, err := aauth.NewAgent(id, aauth.WithKey(agentKey), aauth.WithIssuer("https://"+remoteAPHost),
		aauth.WithTokenSource(func() (string, error) { return token, nil }))
	require.NoError(t, err)

	// The product: the person brings the code to its consent page, signs
	// in, and approves.
	codes := make(chan string, 1)
	approved := make(chan error, 1)
	go func() {
		select {
		case code := <-codes:
			view, err := e.adminCall(http.MethodPost, "/aauth/person-server/pending/lookup", map[string]any{"code": code})
			if err == nil {
				_, err = e.adminCall(http.MethodPost, "/aauth/person-server/pending/"+view["id"].(string)+"/decision",
					map[string]any{"user_id": "user-remote", "approve": true})
			}
			approved <- err
		case <-time.After(15 * time.Second):
			approved <- errors.New("no interaction code")
		}
	}()
	ps := &aauth.PSClient{BaseURL: issuer, HTTPClient: e.client, Agent: agent,
		OnRequirement: func(r aauth.Requirement) {
			if r.Requirement == aauth.RequirementInteraction {
				codes <- r.Code
			}
		}}
	_, err = ps.Discover(ctx)
	require.NoError(t, err)
	res, err := ps.RequestPersonToken(ctx, aauth.PersonTokenRequest{Resource: people,
		TokenRequestHints: aauth.TokenRequestHints{Capabilities: []string{"interaction"}}})
	require.NoError(t, err, "a person token for aauth-go's agent once its person approves")
	require.NoError(t, <-approved)
	pc, err := aauth.VerifyPersonToken(ctx, res.PersonToken, people, aauth.TokenVerifyOptions{Resolver: aauth.NewJWKSResolver(e.client)})
	require.NoError(t, err)
	assert.Equal(t, issuer, pc.Issuer)

	// aauth-go's Agent Provider revokes the agent token at ZeroID's Person
	// Server, found through its revocation_endpoint and signed as itself;
	// the agent is refused from then on.
	require.NoError(t, remote.RevokeAgentToken(ctx, issuer, claims.ID, claims.ExpiresAt.Time),
		"ZeroID's Person Server takes the revocation from the Agent Provider its tenant trusts")
	_, err = ps.RequestPersonToken(ctx, aauth.PersonTokenRequest{Resource: people})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "revoked_jwt")
}

// TestAAuthInteropRefresh: aauth-go's client performs the two-key refresh
// against ZeroID: the enrolled (durable) key names a fresh ephemeral key in a
// jkt-jwt naming JWT, and the new agent token binds the ephemeral key.
func TestAAuthInteropRefresh(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	durable, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	_, err = ap.Issue(ctx, durable, map[string]string{"attestation": e.platformToken(t)})
	require.NoError(t, err)

	_, ephemeral, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	refreshed, err := ap.Refresh(ctx, durable, ephemeral, nil)
	require.NoError(t, err, "aauth-go's two-key refresh at ZeroID's /ap/refresh")

	var claims aauth.AgentClaims
	_, _, err = jwt.NewParser().ParseUnverified(refreshed.AgentToken, &claims)
	require.NoError(t, err)
	assert.Equal(t, "aauth:"+e.agentID+"@"+zeroidHost, claims.Subject)
	want, err := aauth.NewJWK(ephemeral.Public())
	require.NoError(t, err)
	assert.Equal(t, want.Thumbprint(), claims.Cnf.JWK.Thumbprint(), "the new token binds the ephemeral key")

	// The refreshed agent works at an aauth-go guard.
	id, err := aauth.ParseAgentIdentifier(claims.Subject)
	require.NoError(t, err)
	agent, err := aauth.NewAgent(id, aauth.WithKey(ephemeral), aauth.WithIssuer(issuer),
		aauth.WithTokenSource(func() (string, error) { return refreshed.AgentToken, nil }))
	require.NoError(t, err)
	transport := aauth.NewTransport(agent, nil)
	transport.Base = e.client.Transport
	resp, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get(resource + "/whoami")
	require.NoError(t, err)
	body := readJSON(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
}

// TestAAuthInteropRevocationAtPersonServer: an agent with a person server
// carries ps, and revoking its agent token at ZeroID revokes it at aauth-go's
// person server, which verifies ZeroID's jwks_uri signature by discovering
// its key from /.well-known/aauth-agent.json.
func TestAAuthInteropRevocationAtPersonServer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.admin(t, http.MethodPatch, "/credential-policies/"+e.policyID,
		map[string]any{"aauth_person_server": personServer}, http.StatusOK)

	key, err := demo.LoadOrCreateKey(filepath.Join(t.TempDir(), "pod", "agent.key"))
	require.NoError(t, err)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	agent, err := ap.Enroll(ctx, key, map[string]string{"attestation": e.platformToken(t)})
	require.NoError(t, err)
	assert.Equal(t, personServer, agent.PS, "aauth-go reads ps from the agent token")
	token, err := agent.MintToken()
	require.NoError(t, err)
	var claims aauth.AgentClaims
	_, _, err = jwt.NewParser().ParseUnverified(token, &claims)
	require.NoError(t, err)

	revoked, err := e.psStore.IsRevoked(ctx, issuer, claims.ID)
	require.NoError(t, err)
	require.False(t, revoked)

	e.revokeAgentToken(t, token)
	n, err := e.srv.RunAAuthPersonServerRevocationsOnce(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	revoked, err = e.psStore.IsRevoked(ctx, issuer, claims.ID)
	require.NoError(t, err)
	assert.True(t, revoked, "aauth-go's person server recorded ZeroID's revocation under (iss, jti)")
}

func TestAAuthInteropRefusesAStolenPlatformToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	platform := e.platformToken(t)

	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	ap := &agentprovider.Client{BaseURL: issuer, HTTPClient: e.client}
	_, err := ap.Issue(ctx, owner, map[string]string{"attestation": platform})
	require.NoError(t, err)
	_, err = ap.Issue(ctx, thief, map[string]string{"attestation": platform})
	require.Error(t, err, "the pod's platform token is bound to the pod's key")
	assert.Contains(t, err.Error(), "403")
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	pg, err := tcpostgres.Run(ctx, "postgres:14-alpine",
		tcpostgres.WithDatabase("zeroid"), tcpostgres.WithUsername("zeroid"), tcpostgres.WithPassword("zeroid"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(60*time.Second)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pg.Terminate(ctx) })
	dbURL, err := pg.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	ca := newCA(t)
	idp, err := mockidp.New("https://placeholder")
	require.NoError(t, err)
	idpSrv := httptest.NewTLSServer(idp.Handler())
	t.Cleanup(idpSrv.Close)
	idp.SetBaseURL(idpSrv.URL)

	cfg := zeroid.Config{
		Server:   zeroid.ServerConfig{Port: "0", Env: "test", ShutdownTimeoutSeconds: 5},
		Database: zeroid.DatabaseConfig{URL: dbURL, MaxOpenConns: 5, MaxIdleConns: 2},
		Keys:     writeServerKeys(t, dir),
		Token: zeroid.TokenConfig{
			Issuer: issuer, DefaultTTL: 3600, MaxTTL: 86400, HMACSecret: strings.Repeat("s", 32), AuthCodeIssuer: issuer,
			// The demo resource introspects without client credentials.
			AllowUnauthenticatedTokenInspection: true,
		},
		Telemetry:   zeroid.TelemetryConfig{Enabled: false},
		Logging:     zeroid.LoggingConfig{Level: "warn"},
		WIMSEDomain: "zeroid.test",
		Federation:  zeroid.FederationConfig{IssuerStore: "db", AllowPrivateEndpoints: true},
		AAuth: zeroid.AAuthConfig{
			AgentProvider: zeroid.AAuthAgentProviderConfig{Enabled: true, SigningKeyPath: writeEd25519Key(t, dir), Name: "ZeroID interop"},
			PersonServer: zeroid.AAuthPersonServerConfig{Enabled: true, SigningKeyPath: writeEd25519Key(t, t.TempDir()),
				SubjectSecret: strings.Repeat("p", 32), InteractionURL: "https://consent.test/aauth"},
		},
	}
	// One client that reaches every host by name over verified TLS: ZeroID,
	// the resource and the person server under the test CA, and the mock
	// cluster under its own certificate. ZeroID's outbound requests (issuer
	// discovery, person servers) use it too. The hosts are mapped before any
	// request is made.
	addrs := &sync.Map{}
	// The system roots too: the live AWS test fetches the account's token
	// issuer keys from AWS.
	roots, err := x509.SystemCertPool()
	require.NoError(t, err)
	roots.AddCert(ca.cert)
	roots.AddCert(idpSrv.Certificate())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if mapped, ok := addrs.Load(addr); ok {
				addr = mapped.(string)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	srv, err := zeroid.NewServer(cfg, zeroid.WithExternalIssuerHTTPClient(client), zeroid.WithAAuthRevocationHTTPClient(client))
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown(ctx) })
	zeroidSrv := ca.serve(t, zeroidHost, srv.Router())
	addrs.Store(zeroidHost+":443", zeroidSrv.Listener.Addr().String())

	// aauth-go's person server, which receives ZeroID's revocations.
	_, psKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	psStore := personserver.NewMemoryStore()
	ps, err := personserver.New(personserver.Config{
		Issuer: personServer, Key: psKey, SubjectKey: make([]byte, 32), Store: psStore, HTTPClient: client,
		Decider: personserver.DeciderFunc(func(context.Context, *personserver.TokenRequest) (personserver.Decision, error) {
			return personserver.Decision{}, errors.New("this person server only takes revocations")
		}),
	})
	require.NoError(t, err)
	psSrv := ca.serve(t, psHost, ps)
	addrs.Store(psHost+":443", psSrv.Listener.Addr().String())

	// An aauth-go resource that requires the person (a person token from
	// ZeroID's Person Server) to read, and an auth token granting
	// notes:write to write: it issues resource tokens with an ES256 key,
	// published at its aauth-resource.json.
	peopleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	guard, err := aauth.NewResourceGuard(aauth.ResourceGuardConfig{
		Resource: people, Key: peopleKey, KeyID: "people-1", TrustIssuer: aauth.TrustIssuers(issuer),
		Verify: aauth.TokenVerifyOptions{Resolver: aauth.NewJWKSResolver(client)},
	})
	require.NoError(t, err)
	caller := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := aauth.CallerFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": c.TokenType, "issuer": c.Issuer, "subject": c.Subject, "scope": c.Scope})
	})
	peopleMux := http.NewServeMux()
	peopleMux.Handle("/.well-known/", guard.WellKnown())
	peopleMux.Handle("/jwks.json", guard.WellKnown())
	peopleMux.Handle("/notes", guard.Require(aauth.Access{Level: aauth.AccessAuth, Scope: "notes:write"}, caller))
	peopleMux.Handle("/", guard.Require(aauth.Access{Level: aauth.AccessPerson}, caller))
	peopleSrv := ca.serve(t, peopleHost, peopleMux)
	addrs.Store(peopleHost+":443", peopleSrv.Listener.Addr().String())

	res, err := demo.NewResource(demo.ResourceConfig{Resource: resource, AgentProviders: []string{issuer}, ZeroIDIssuer: issuer, HTTPClient: client})
	require.NoError(t, err)
	resourceSrv := ca.serve(t, resourceHost, res)
	addrs.Store(resourceHost+":443", resourceSrv.Listener.Addr().String())

	e := &env{zeroidURL: issuer, srv: srv, psStore: psStore, ca: ca, addrs: addrs, client: client, idp: idp,
		headers: map[string]string{"X-Account-ID": "acct-interop", "X-Project-ID": "proj-interop"},
		sub:     "system:serviceaccount:agents:planner"}
	e.seed(t)
	return e
}

// seed creates what an admin sets up once: a policy that opts into AAuth, an
// identity, the cluster's issuer row and the service account's binding.
func (e *env) seed(t *testing.T) {
	t.Helper()
	policy := e.admin(t, http.MethodPost, "/credential-policies", map[string]any{
		"name": "aauth", "allowed_grant_types": []string{"aauth_agent", "aauth_bridge", "aauth_subagent", "aauth_refresh", "aauth_person", "aauth_auth"},
		"allowed_scopes": []string{"tools:read"}, "max_ttl_seconds": 3600,
	}, http.StatusCreated)
	e.policyID = policy["id"].(string)
	identity := e.admin(t, http.MethodPost, "/identities", map[string]any{
		"external_id": "planner", "identity_type": "agent", "trust_level": "unverified",
		"owner_user_id": "user-1", "credential_policy_id": policy["id"],
	}, http.StatusCreated)
	e.agentID = identity["id"].(string)
	row := e.admin(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "workload", "display_name": "Mock cluster", "issuer": e.idp.K8sIssuer(), "audiences": []string{issuer},
	}, http.StatusCreated)
	e.admin(t, http.MethodPost, "/external-issuers/"+row["id"].(string)+"/bindings", map[string]any{
		"subject_key": e.sub, "identity_id": e.agentID,
	}, http.StatusCreated)
}

func (e *env) platformToken(t *testing.T) string {
	t.Helper()
	tok, _, err := e.idp.Mint(mockidp.MintRequest{Profile: mockidp.ProfileK8sServiceAccount,
		Claims: map[string]any{"sub": e.sub, "aud": issuer, "jti": fmt.Sprint(time.Now().UnixNano())}})
	require.NoError(t, err)
	return tok
}

func (e *env) revokeAgentToken(t *testing.T, agentToken string) {
	t.Helper()
	claims := decodePayload(t, agentToken)
	list := e.admin(t, http.MethodGet, "/credentials?identity_id="+e.agentID, nil, http.StatusOK)
	for _, c := range list["credentials"].([]any) {
		cred := c.(map[string]any)
		if cred["jti"] == claims["jti"] {
			e.admin(t, http.MethodPost, "/credentials/"+cred["id"].(string)+"/revoke", map[string]any{"reason": "interop"}, 0)
			return
		}
	}
	t.Fatalf("no credential row for agent token jti %v", claims["jti"])
}

// decide approves pending request id as userID through the decision API,
// off the test goroutine.
func (e *env) decide(id, userID string) error {
	b, _ := json.Marshal(map[string]any{"user_id": userID, "approve": true})
	req, err := http.NewRequest(http.MethodPost, e.zeroidURL+"/aauth/person-server/pending/"+id+"/decision", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("decision: status %d", resp.StatusCode)
	}
	return nil
}

// adminCall is an admin request off the test goroutine.
func (e *env) adminCall(method, path string, body any) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, e.zeroidURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("%s %s: status %d: %v", method, path, resp.StatusCode, out)
	}
	return out, nil
}

func (e *env) admin(t *testing.T, method, path string, body any, want int) map[string]any {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.zeroidURL+path, r)
	require.NoError(t, err)
	req.Host = zeroidHost
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	out := readJSON(t, resp)
	if want != 0 {
		require.Equal(t, want, resp.StatusCode, "%s %s: %v", method, path, out)
	} else {
		require.Less(t, resp.StatusCode, 300, "%s %s: %v", method, path, out)
	}
	return out
}

func readJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func requireStatus(t *testing.T, err error, status int, msg string) {
	t.Helper()
	var se *demo.StatusError
	require.ErrorAs(t, err, &se, msg)
	assert.Equal(t, status, se.Status, "%s: %s", msg, se.Body)
}

func decodePayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64URLDecode(parts[1])
	require.NoError(t, err)
	out := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// testCA issues TLS certificates for the test host names.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "interop CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key, pool: certPool(cert)}
}

func (c *testCA) serve(t *testing.T, host string, h http.Handler) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func certPool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func writeServerKeys(t *testing.T, dir string) zeroid.KeysConfig {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalECPrivateKey(ec)
	require.NoError(t, err)
	ecPub, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	require.NoError(t, err)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPub, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	require.NoError(t, err)
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600))
		return p
	}
	return zeroid.KeysConfig{
		PrivateKeyPath: write("ec.pem", "EC PRIVATE KEY", ecDER), PublicKeyPath: write("ec.pub", "PUBLIC KEY", ecPub), KeyID: "ec-1",
		RSAPrivateKeyPath: write("rsa.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)),
		RSAPublicKeyPath:  write("rsa.pub", "PUBLIC KEY", rsaPub), RSAKeyID: "rsa-1",
	}
}

func writeEd25519Key(t *testing.T, dir string) string {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	p := filepath.Join(dir, "aauth.pem")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return p
}

func base64URLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// serveHost serves h over verified TLS as host, and routes the client there.
func (e *env) serveHost(t *testing.T, host string, h http.Handler) {
	t.Helper()
	srv := e.ca.serve(t, host, h)
	e.addrs.Store(host+":443", srv.Listener.Addr().String())
}
