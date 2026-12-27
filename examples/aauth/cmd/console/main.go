// Command console is the AAuth demo console: one page, at
// http://localhost:8090, where alice approves what agents ask of her, beside
// a live trace of every call they make and every token ZeroID issues them.
//
// Two agents act for alice. planner runs in the demo cluster and gets its
// identity from ZeroID's Agent Provider, with no secret. helper comes from a
// partner's Agent Provider (aauth-go's, run here at partner.zeroid.test),
// which alice's organization trusts and adopts with alice as their owner.
// Both ask ZeroID's Person Server for alice's consent: person tokens to
// read as her, auth tokens for the scopes a resource asks for.
//
// The console stands in for your product: it shows alice each request ZeroID
// is waiting on, found by the interaction code the agent was given, and posts
// her decision to ZeroID's admin API. It drives that API without
// authentication, so it listens on localhost only.
//
// With -auto it plays every act headlessly, approving all but crm:write,
// and exits non-zero if the demo goes off script.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"

	"github.com/highflame-ai/zeroid/examples/aauth/demo"
)

//go:embed console.html
var page []byte

type config struct {
	issuer, resource, partner, admin, mockidp, clusterIssuer, stateDir string
	headers                                                            map[string]string
}

func main() {
	auto := flag.Bool("auto", false, "play every act headlessly and exit non-zero if the demo goes off script")
	flag.Parse()
	cfg := config{
		issuer:        demo.Env("ZEROID_ISSUER", "https://auth.zeroid.test"),
		resource:      demo.Env("RESOURCE", "https://resource.zeroid.test"),
		partner:       demo.Env("PARTNER", "https://partner.zeroid.test"),
		admin:         demo.Env("ZEROID_ADMIN_URL", "http://zeroid:8899"),
		mockidp:       demo.Env("MOCKIDP_URL", "http://mockidp:8080"),
		clusterIssuer: demo.Env("CLUSTER_ISSUER", "http://mockidp:8080/k8s"),
		stateDir:      demo.Env("STATE_DIR", "/console"),
		headers:       map[string]string{"X-Account-ID": demo.Env("ACCOUNT_ID", "acme"), "X-Project-ID": demo.Env("PROJECT_ID", "prod")},
	}
	client, err := demo.ClientTrusting(demo.Env("CA_FILE", ""), time.Minute)
	if err != nil {
		log.Fatal(err)
	}
	c := &console{cfg: cfg, base: client.Transport, auto: *auto, hub: newHub()}

	// The partner's Agent Provider: aauth-go's, signing with ES256, behind
	// Caddy at its own host. Its key is kept, so ZeroID's cached copy of its
	// key set stays good across restarts.
	key, err := loadOrCreateES256(filepath.Join(cfg.stateDir, "partner.pem"))
	if err != nil {
		log.Fatal(err)
	}
	if c.partner, err = agentprovider.New(agentprovider.Config{Issuer: cfg.partner, Key: key}); err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.ListenAndServe(demo.Env("PARTNER_ADDR", ":8081"), c.partner)) }()

	if err := c.setup(context.Background()); err != nil {
		log.Fatal(err)
	}
	if *auto {
		os.Exit(c.playAll())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("GET /api/events", c.handleEvents)
	mux.HandleFunc("POST /api/act/{n}", c.handleAct)
	mux.HandleFunc("POST /api/decide", c.handleDecide)
	mux.HandleFunc("POST /api/session", c.handleSession)
	mux.HandleFunc("GET /api/busy", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		busy := c.busy
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"busy": busy})
	})
	addr := demo.Env("ADDR", ":8090")
	log.Printf("console on %s", addr)
	// Only the console's own page may post: another site open in the same
	// browser can't drive the admin API through it.
	log.Fatal(http.ListenAndServe(addr, http.NewCrossOriginProtection().Handler(mux)))
}

// ── events ──────────────────────────────────────────────────────────────

type kv struct {
	K string `json:"k"`
	V string `json:"v"`
}

// event is one line of the trace, or an approval card opening or closing.
type event struct {
	Seq    int       `json:"seq"`
	At     time.Time `json:"at"`
	Who    string    `json:"who"`  // planner, helper, thief, alice, zeroid
	Kind   string    `json:"kind"` // call, token, ok, fail, info, wait, card, closed, act, done, session
	Act    int       `json:"act,omitempty"`
	Title  string    `json:"title"`
	Detail []kv      `json:"detail,omitempty"`
	Card   *card     `json:"card,omitempty"`
}

// card is a request ZeroID is waiting on alice for, as the product shows it.
// Scope and resource come from ZeroID's record (the resource's own signed
// resource token, for an auth token); the justification is the agent's own
// words, and shown apart.
type card struct {
	ID            string `json:"id"`
	Who           string `json:"who"`
	Agent         string `json:"agent"`
	Provider      string `json:"provider"`
	Kind          string `json:"kind"`
	Resource      string `json:"resource"`
	Scope         string `json:"scope,omitempty"`
	Account       string `json:"account,omitempty"`
	Justification string `json:"justification,omitempty"`
	ExpiresAt     string `json:"expires_at"`
}

// hub keeps every event, so a reloaded page replays them, and fans new
// ones out to the open pages.
type hub struct {
	mu     sync.Mutex
	events []event
	subs   map[chan event]struct{}
}

func newHub() *hub { return &hub{subs: map[chan event]struct{}{}} }

func (h *hub) emit(e event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e.Seq, e.At = len(h.events)+1, time.Now()
	h.events = append(h.events, e)
	for ch := range h.subs {
		select {
		case ch <- e:
		default: // a stalled page catches up on reload
		}
	}
	if e.Kind != "card" && e.Kind != "closed" {
		log.Printf("%-7s %-6s %s", e.Who, e.Kind, e.Title)
	}
}

func (c *console) handleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch := make(chan event, 256)
	c.hub.mu.Lock()
	past := append([]event(nil), c.hub.events...)
	c.hub.subs[ch] = struct{}{}
	c.hub.mu.Unlock()
	defer func() { c.hub.mu.Lock(); delete(c.hub.subs, ch); c.hub.mu.Unlock() }()
	send := func(e event) bool {
		b, _ := json.Marshal(e)
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		w.(http.Flusher).Flush()
		return true
	}
	for _, e := range past {
		if !send(e) {
			return
		}
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			if !send(e) {
				return
			}
		}
	}
}

// ── the console ─────────────────────────────────────────────────────────

type console struct {
	cfg     config
	base    http.RoundTripper // trusts the demo's CA
	hub     *hub
	partner *agentprovider.Server
	auto    bool

	policyID, clusterRowID string

	mu              sync.Mutex
	busy            bool
	session         string
	planner, helper *agentState
}

// agentState is one agent: its key, its token source, and the tokens it
// holds for the resource.
type agentState struct {
	who, provider string
	key           ed25519.PrivateKey
	agent         *aauth.Agent
	ps            *aauth.PSClient
	hc            *http.Client // traced
	mcp           *http.Client // planner: AAuth or OAuth, as each resource answers
	identityID    string
	personToken   string
	authToken     string
}

// setup does what the deployer does once: a credential policy for the
// console's agents, and trust in the partner's Agent Provider (an
// aauth_agent_provider issuer row that adopts its agents on first contact,
// owned by alice). Idempotent.
func (c *console) setup(ctx context.Context) error {
	for i := 0; ; i++ {
		if _, _, err := c.adminCall(ctx, http.MethodGet, "/health", nil); err == nil {
			break
		} else if i == 60 {
			return err
		}
		time.Sleep(time.Second)
	}
	issuers, _, err := c.adminCall(ctx, http.MethodGet, "/external-issuers", nil)
	if err != nil {
		return err
	}
	for _, it := range asList(issuers["items"]) {
		if row := asMap(it); row["issuer"] == c.cfg.clusterIssuer {
			c.clusterRowID = fmt.Sprint(row["id"])
		}
	}
	if c.clusterRowID == "" {
		return fmt.Errorf("no issuer row for the demo cluster %s: run demo-setup first", c.cfg.clusterIssuer)
	}
	policies, _, err := c.adminCall(ctx, http.MethodGet, "/credential-policies", nil)
	if err != nil {
		return err
	}
	for _, it := range asList(policies["credential_policies"]) {
		if p := asMap(it); p["name"] == "aauth-console" {
			c.policyID = fmt.Sprint(p["id"])
		}
	}
	if c.policyID == "" {
		p, _, err := c.adminCall(ctx, http.MethodPost, "/credential-policies", map[string]any{
			"name": "aauth-console", "allowed_grant_types": []string{"aauth_agent", "aauth_bridge", "aauth_person", "aauth_auth"},
			"allowed_scopes": []string{"tools:read"}, "max_ttl_seconds": 3600,
		})
		if err != nil {
			return err
		}
		c.policyID = fmt.Sprint(p["id"])
	}
	// The partner's metadata must be reachable through Caddy before ZeroID
	// is told to trust it: trusting it fetches its key set.
	probe := &http.Client{Transport: c.base, Timeout: 5 * time.Second}
	for i := 0; ; i++ {
		res, err := probe.Get(c.cfg.partner + "/.well-known/aauth-agent.json")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if i == 60 {
			return fmt.Errorf("the partner Agent Provider at %s is not reachable: %v", c.cfg.partner, err)
		}
		time.Sleep(time.Second)
	}
	_, status, err := c.adminCall(ctx, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "aauth_agent_provider", "issuer": c.cfg.partner, "display_name": "Partner agents", "enabled": true,
		"first_contact": "adopt", "first_contact_project_id": c.cfg.headers["X-Project-ID"], "first_contact_credential_policy_id": c.policyID,
		"first_contact_owner_user_id": "alice",
	})
	if err != nil && status != http.StatusConflict { // already trusted: a restart
		return err
	}
	c.newSession()
	return nil
}

func (c *console) newSession() {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	c.mu.Lock()
	c.session, c.planner, c.helper = hex.EncodeToString(b), nil, nil
	c.mu.Unlock()
	// A new session starts a clean page: the old trace and cards go.
	c.hub.mu.Lock()
	c.hub.events = nil
	c.hub.mu.Unlock()
	c.hub.emit(event{Who: "console", Kind: "session", Title: "New session " + c.session + ": fresh agents, nothing remembered"})
}

func (c *console) handleSession(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	busy := c.busy
	c.mu.Unlock()
	if busy {
		http.Error(w, "an act is running", http.StatusConflict)
		return
	}
	c.newSession()
	w.WriteHeader(http.StatusNoContent)
}

// ── acts ────────────────────────────────────────────────────────────────

type act struct {
	who   string
	title string
	run   func(ctx context.Context) error
}

// acts are the demo's use cases, in the order the page shows them.
func (c *console) acts() []act {
	return []act{
		{"planner", "Secretless agent identity", c.actIdentity},
		{"planner", "Acting for alice, with her consent", c.actProfile},
		{"planner", "Least privilege, enforced", c.actLeastPrivilege},
		{"planner", "alice stays in control", c.actWriteDenied},
		{"thief", "Stolen tokens are useless", c.actStolen},
		{"zeroid", "One switch to cut an agent off", c.actRevoke},
		{"helper", "Agents from other providers", c.actPartner},
	}
}

// actIdentity: the agent proves who it is to an AAuth API with its agent
// token, then to an OAuth-only MCP server through ZeroID's bridge.
func (c *console) actIdentity(ctx context.Context) error {
	if err := c.actWhoAmI(ctx); err != nil {
		return err
	}
	return c.actMCP(ctx)
}

func (c *console) handleAct(w http.ResponseWriter, r *http.Request) {
	var n int
	if _, err := fmt.Sscan(r.PathValue("n"), &n); err != nil || n < 1 || n > len(c.acts()) {
		http.Error(w, "no such act", http.StatusNotFound)
		return
	}
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		http.Error(w, "an act is running", http.StatusConflict)
		return
	}
	c.busy = true
	c.mu.Unlock()
	go func() {
		_ = c.play(n)
		c.mu.Lock()
		c.busy = false
		c.mu.Unlock()
	}()
	w.WriteHeader(http.StatusAccepted)
}

// play runs act n (1-based), reporting whether it went to script.
func (c *console) play(n int) error {
	a := c.acts()[n-1]
	// Long enough for a person to read the request and decide.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	c.hub.emit(event{Who: a.who, Kind: "act", Act: n, Title: fmt.Sprintf("Use case %d · %s", n, a.title)})
	err := a.run(ctx)
	if err != nil {
		c.hub.emit(event{Who: a.who, Kind: "fail", Title: "Off script: " + err.Error()})
		return err
	}
	c.hub.emit(event{Who: a.who, Kind: "done", Act: n, Title: "Use case " + fmt.Sprint(n) + " done"})
	return nil
}

func (c *console) playAll() int {
	for n := range c.acts() {
		if err := c.play(n + 1); err != nil {
			return 1
		}
	}
	return 0
}

// actWhoAmI: the agent token alone gets the agent into an AAuth API, which
// checks the signature and the token itself.
func (c *console) actWhoAmI(ctx context.Context) error {
	a, err := c.plannerAgent(ctx)
	if err != nil {
		return err
	}
	tok, err := a.agent.MintToken()
	if err != nil {
		return err
	}
	res, body, err := c.call(ctx, a, http.MethodGet, "/whoami", tok)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("whoami answered %d", res.StatusCode)
	}
	c.hub.emit(event{Who: "planner", Kind: "ok", Title: "The API knows the agent, with no API key: it verified ZeroID's agent token and the request signature itself",
		Detail: []kv{{"agent", fmt.Sprint(body["agent"])}, {"provider", fmt.Sprint(body["agent_issuer"])}}})
	return nil
}

// actMCP: an OAuth-only MCP server answers 401 with a challenge; the client
// exchanges its agent token at ZeroID for a DPoP-bound access token.
func (c *console) actMCP(ctx context.Context) error {
	a, err := c.plannerAgent(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.resource+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := a.mcp.Do(req)
	if err != nil {
		return err
	}
	drain(res)
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the MCP tool answered %d", res.StatusCode)
	}
	c.hub.emit(event{Who: "planner", Kind: "ok", Title: "Same agent, OAuth world: ZeroID bridged its AAuth identity into a DPoP-bound access token for the MCP server"})
	return nil
}

// actProfile: an API that needs the agent's person asks for a person token;
// ZeroID's Person Server asks alice, once.
func (c *console) actProfile(ctx context.Context) error {
	a, err := c.plannerAgent(ctx)
	if err != nil {
		return err
	}
	return c.readProfile(ctx, a, "to greet alice by name and plan her day")
}

func (c *console) readProfile(ctx context.Context, a *agentState, why string) error {
	tok, err := a.agent.MintToken()
	if err != nil {
		return err
	}
	res, _, err := c.call(ctx, a, http.MethodGet, "/me", tok)
	if err != nil {
		return err
	}
	if res.StatusCode == http.StatusUnauthorized {
		c.hub.emit(event{Who: a.who, Kind: "info", Title: "The API wants to know whom the agent acts for: it asks for a person token"})
	}
	pt, err := a.ps.RequestPersonToken(ctx, aauth.PersonTokenRequest{Resource: c.cfg.resource,
		TokenRequestHints: aauth.TokenRequestHints{Justification: why, Capabilities: []string{aauth.CapabilityInteraction}}})
	if err != nil {
		return err
	}
	a.personToken = pt.PersonToken
	res, body, err := c.call(ctx, a, http.MethodGet, "/me", pt.PersonToken)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("/me answered %d with a person token", res.StatusCode)
	}
	c.hub.emit(event{Who: a.who, Kind: "ok", Title: "The API sees alice, by an identifier only it gets",
		Detail: []kv{{"person", short(fmt.Sprint(body["person"]))}, {"vouched for by", fmt.Sprint(body["person_server"])}}})
	return nil
}

// actLeastPrivilege: alice grants crm:read, and that is all the agent can
// do: a write with that token is refused, and so is a token the agent
// edits to claim more, since ZeroID's signature no longer matches.
func (c *console) actLeastPrivilege(ctx context.Context) error {
	a, err := c.plannerAgent(ctx)
	if err != nil {
		return err
	}
	if a.personToken == "" {
		return errors.New("run use case 2 first: the agent needs alice's person token to ask for more")
	}
	read, err := c.stepUp(ctx, a, http.MethodGet, "/crm/contacts", a.personToken, "to look up the people alice meets today")
	if err != nil {
		return err
	}
	a.authToken = read
	c.hub.emit(event{Who: "planner", Kind: "ok", Title: "Contacts read, with an auth token for crm:read and nothing else", Detail: tokenDetail(read)})

	c.hub.emit(event{Who: "planner", Kind: "info", Title: "planner tries to write to the CRM with its crm:read token"})
	res, _, err := c.call(ctx, a, http.MethodPost, "/crm/contacts", read)
	if err != nil {
		return err
	}
	if res.StatusCode == http.StatusOK {
		return errors.New("the API accepted a write with a crm:read token")
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Blocked: the API refuses the write. alice granted crm:read, not crm:write"})

	c.hub.emit(event{Who: "planner", Kind: "info", Title: "planner edits its own token to claim crm:write, and tries again"})
	forged := withScope(read, "crm:read crm:write")
	res, _, err = c.call(ctx, a, http.MethodPost, "/crm/contacts", forged)
	if err != nil {
		return err
	}
	if res.StatusCode == http.StatusOK {
		return errors.New("the API accepted a token whose scope the agent rewrote")
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Blocked: an agent can't widen its own token. ZeroID's signature no longer matches"})
	return nil
}

// actWriteDenied: the agent asks alice for crm:write; she says no, and the
// agent's retry is refused at once, without asking her again.
func (c *console) actWriteDenied(ctx context.Context) error {
	a, err := c.plannerAgent(ctx)
	if err != nil {
		return err
	}
	if a.personToken == "" {
		return errors.New("run use case 2 first: the agent needs alice's person token to ask for more")
	}
	// Asked from the person token, the request is for crm:write alone.
	if _, err := c.stepUp(ctx, a, http.MethodPost, "/crm/contacts", a.personToken, "to add today's meetings to alice's CRM"); err == nil {
		c.hub.emit(event{Who: "planner", Kind: "ok", Title: "alice approved crm:write: the CRM is updated"})
		return nil
	} else if !strings.Contains(err.Error(), "denied") {
		return err
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Refused: alice said no to crm:write"})
	c.hub.emit(event{Who: "planner", Kind: "info", Title: "The agent asks again"})
	if _, err := c.stepUp(ctx, a, http.MethodPost, "/crm/contacts", a.personToken, "it's important, really"); err == nil || !strings.Contains(err.Error(), "denied") {
		return fmt.Errorf("the retry was not refused: %v", err)
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Refused at once: alice's answer is remembered, and nobody asked her twice"})
	return nil
}

// actStolen: the auth token, copied to another machine, is useless without
// the agent's key: every request must be signed by the key it is bound to.
func (c *console) actStolen(ctx context.Context) error {
	c.mu.Lock()
	a := c.planner
	c.mu.Unlock()
	if a == nil || firstOf(a.authToken, a.personToken) == "" {
		return errors.New("run use case 2 first, so there is a token to steal")
	}
	stolen := firstOf(a.authToken, a.personToken)
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	c.hub.emit(event{Who: "thief", Kind: "info", Title: "An attacker copies planner's token and signs a request with their own key",
		Detail: tokenDetail(stolen)})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.resource+"/crm/contacts", nil)
	aauth.AttachSignatureKey(req, stolen)
	if err := aauth.SignRequest(req, thief, ""); err != nil {
		return err
	}
	res, err := (&http.Client{Transport: &tracer{who: "thief", base: c.base, hub: c.hub}}).Do(req)
	if err != nil {
		return err
	}
	drain(res)
	if res.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("the stolen token was accepted (%d)", res.StatusCode)
	}
	c.hub.emit(event{Who: "thief", Kind: "fail", Title: "Refused: the token is bound to planner's key, which never left its pod"})
	return nil
}

// actRevoke: the deployer revokes planner's agent token; everything ZeroID
// issued under it is revoked with it, and nothing new is issued.
func (c *console) actRevoke(ctx context.Context) error {
	c.mu.Lock()
	a := c.planner
	c.mu.Unlock()
	if a == nil {
		return errors.New("run one of planner's acts first, so there is something to revoke")
	}
	list := func() ([]map[string]any, error) {
		out, _, err := c.adminCall(ctx, http.MethodGet, "/credentials?identity_id="+a.identityID, nil)
		if err != nil {
			return nil, err
		}
		var creds []map[string]any
		for _, it := range asList(out["credentials"]) {
			creds = append(creds, asMap(it))
		}
		return creds, nil
	}
	creds, err := list()
	if err != nil {
		return err
	}
	for _, cred := range creds {
		if cred["grant_type"] == "aauth_agent" && cred["is_revoked"] != true {
			if _, _, err := c.adminCall(ctx, http.MethodPost, "/credentials/"+fmt.Sprint(cred["id"])+"/revoke",
				map[string]any{"reason": "revoked from the demo console"}); err != nil {
				return err
			}
		}
	}
	c.hub.emit(event{Who: "zeroid", Kind: "info", Title: "The deployer revokes planner's agent token"})
	if creds, err = list(); err != nil {
		return err
	}
	var detail []kv
	for _, cred := range creds {
		state := "live"
		if cred["is_revoked"] == true {
			state = "revoked"
		}
		detail = append(detail, kv{grantName(fmt.Sprint(cred["grant_type"])), state})
	}
	c.hub.emit(event{Who: "zeroid", Kind: "ok", Title: "Everything issued under it is revoked with it", Detail: detail})

	c.hub.emit(event{Who: "planner", Kind: "info", Title: "planner calls the MCP tool again"})
	if err := c.actMCP(ctx); err == nil {
		return errors.New("the MCP tool still answered after the revocation")
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Refused: the MCP server checks with ZeroID, and the bridged token is dead"})
	c.hub.emit(event{Who: "planner", Kind: "info", Title: "planner asks the Person Server for alice again"})
	if _, err := a.ps.RequestPersonToken(ctx, aauth.PersonTokenRequest{Resource: c.cfg.resource}); err == nil {
		return errors.New("the Person Server still issued after the revocation")
	}
	c.hub.emit(event{Who: "planner", Kind: "fail", Title: "Refused: ZeroID issues nothing more to a revoked agent token"})
	return nil
}

// actPartner: an agent from another Agent Provider, which alice's
// organization trusts and adopts on its first call, owned by alice. It
// asks alice like any agent, and the API sees the same alice as before.
func (c *console) actPartner(ctx context.Context) error {
	a, err := c.helperAgent(ctx)
	if err != nil {
		return err
	}
	return c.readProfile(ctx, a, "to draft alice's weekly report")
}

// stepUp calls method path with presented; the API answers with an
// auth-token challenge, which the agent takes to ZeroID's Person Server,
// then the call is made again with the auth token. It returns the auth
// token.
func (c *console) stepUp(ctx context.Context, a *agentState, method, path, presented, why string) (string, error) {
	res, _, err := c.call(ctx, a, method, path, presented)
	if err != nil {
		return "", err
	}
	r, err := aauth.ParseRequirement(res.Header.Get("AAuth-Requirement"))
	if err != nil || r.ResourceToken == "" {
		return "", fmt.Errorf("%s %s answered %d with no auth-token challenge", method, path, res.StatusCode)
	}
	_, rc := decode(r.ResourceToken)
	c.hub.emit(event{Who: a.who, Kind: "info", Title: "The API asks for an auth token, with a signed resource token naming the scope",
		Detail: []kv{{"scope", fmt.Sprint(rc["scope"])}, {"for", c.cfg.resource}}})
	grant, err := a.ps.RequestAuthToken(ctx, aauth.AuthTokenRequest{ResourceToken: r.ResourceToken, PresentedToken: presented,
		TokenRequestHints: aauth.TokenRequestHints{Justification: why, Capabilities: []string{aauth.CapabilityInteraction}}})
	if err != nil {
		return "", err
	}
	res, _, err = c.call(ctx, a, method, path, grant.AuthToken)
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %s answered %d with the auth token", method, path, res.StatusCode)
	}
	return grant.AuthToken, nil
}

// ── agents ──────────────────────────────────────────────────────────────

// plannerAgent is this session's planner: a fresh agent identity, owned by
// alice and bound to its own service account, enrolled at ZeroID's Agent
// Provider with that account's platform token and a fresh key.
func (c *console) plannerAgent(ctx context.Context) (*agentState, error) {
	c.mu.Lock()
	a, session := c.planner, c.session
	c.mu.Unlock()
	if a != nil {
		return a, nil
	}
	name := "planner-" + session
	subject := "system:serviceaccount:agents:" + name
	identity, _, err := c.adminCall(ctx, http.MethodPost, "/identities", map[string]any{
		"external_id": name, "identity_type": "agent", "trust_level": "unverified",
		"owner_user_id": "alice", "credential_policy_id": c.policyID,
	})
	if err != nil {
		return nil, err
	}
	if _, _, err := c.adminCall(ctx, http.MethodPost, "/external-issuers/"+c.clusterRowID+"/bindings",
		map[string]any{"subject_key": subject, "identity_id": identity["id"]}); err != nil {
		return nil, err
	}
	platform, err := demo.MockIdPToken(http.DefaultClient, c.cfg.mockidp, subject)(ctx, c.cfg.issuer)
	if err != nil {
		return nil, err
	}
	_, claims := decode(platform)
	c.hub.emit(event{Who: "planner", Kind: "info", Title: "planner starts in its pod with only what the cluster gives it: a service account token",
		Detail: []kv{{"sub", fmt.Sprint(claims["sub"])}, {"from", fmt.Sprint(claims["iss"])}}})
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	a = &agentState{who: "planner", provider: c.cfg.issuer, key: key, identityID: fmt.Sprint(identity["id"])}
	a.hc = &http.Client{Transport: &tracer{who: "planner", base: c.base, hub: c.hub}}
	enrolled, err := (&agentprovider.Client{BaseURL: c.cfg.issuer, HTTPClient: a.hc}).Enroll(ctx, key, map[string]string{"attestation": platform})
	if err != nil {
		return nil, err
	}
	a.agent = enrolled
	if a.ps, err = c.psClient(ctx, a); err != nil {
		return nil, err
	}
	signer := aauth.NewTransport(enrolled, a.ps)
	signer.Base = a.hc.Transport
	a.mcp = &http.Client{Transport: &demo.AutoTransport{AAuth: signer, Base: a.hc.Transport, Issuer: c.cfg.issuer, Key: key, AgentToken: enrolled.MintToken}}
	c.mu.Lock()
	c.planner = a
	c.mu.Unlock()
	return a, nil
}

// helperAgent is this session's partner agent: issued by the partner's
// Agent Provider, naming ZeroID as its Person Server.
func (c *console) helperAgent(ctx context.Context) (*agentState, error) {
	c.mu.Lock()
	a, session := c.helper, c.session
	c.mu.Unlock()
	if a != nil {
		return a, nil
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	token, claims, err := c.partner.IssueAgentToken(ctx, agentprovider.AgentTokenParams{
		Name: "helper-" + session, Key: aauth.NewEd25519JWK(pub), PS: c.cfg.issuer})
	if err != nil {
		return nil, err
	}
	id, err := aauth.ParseAgentIdentifier(claims.Subject)
	if err != nil {
		return nil, err
	}
	c.hub.emit(event{Who: "helper", Kind: "token", Title: "helper's agent token, from the partner's Agent Provider", Detail: tokenDetail(token)})
	agent, err := aauth.NewAgent(id, aauth.WithKey(key), aauth.WithIssuer(c.cfg.partner),
		aauth.WithTokenSource(func() (string, error) { return token, nil }))
	if err != nil {
		return nil, err
	}
	a = &agentState{who: "helper", provider: c.cfg.partner, key: key, agent: agent}
	a.hc = &http.Client{Transport: &tracer{who: "helper", base: c.base, hub: c.hub}}
	if a.ps, err = c.psClient(ctx, a); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.helper = a
	c.mu.Unlock()
	return a, nil
}

// psClient is aauth-go's Person Server client for a, its endpoints found
// in ZeroID's aauth-person.json. When ZeroID answers with an interaction
// code, the console, as the product, finds the request by its code and
// shows it to alice.
func (c *console) psClient(ctx context.Context, a *agentState) (*aauth.PSClient, error) {
	ps := &aauth.PSClient{BaseURL: c.cfg.issuer, HTTPClient: a.hc, Agent: a.agent, OnRequirement: func(r aauth.Requirement) {
		if r.Requirement == aauth.RequirementInteraction {
			c.openCard(a, r.Code)
		}
	}}
	_, err := ps.Discover(ctx)
	return ps, err
}

// ── alice's approvals ───────────────────────────────────────────────────

func (c *console) openCard(a *agentState, code string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	view, _, err := c.adminCall(ctx, http.MethodPost, "/aauth/person-server/pending/lookup", map[string]any{"code": code})
	if err != nil {
		c.hub.emit(event{Who: "zeroid", Kind: "fail", Title: "Could not find the request for code " + code + ": " + err.Error()})
		return
	}
	cd := &card{ID: fmt.Sprint(view["id"]), Who: a.who, Agent: a.agent.ID.String(), Provider: a.provider,
		Kind: fmt.Sprint(view["kind"]), Resource: fmt.Sprint(view["resource"]), ExpiresAt: fmt.Sprint(view["expires_at"])}
	if s, ok := view["scope"].(string); ok {
		cd.Scope = s
	}
	if acct, ok := view["account"].(string); ok {
		cd.Account = acct
	}
	if j, ok := view["justification"].(string); ok {
		cd.Justification = j
	}
	c.hub.emit(event{Who: "zeroid", Kind: "wait", Title: "ZeroID's Person Server asks alice, and the agent waits",
		Detail: []kv{{"interaction code", code}}})
	c.hub.emit(event{Who: "alice", Kind: "card", Title: "alice is asked", Card: cd})
	if c.auto {
		// The script: alice approves everything but writing to her CRM.
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = c.decide(context.Background(), cd, !strings.Contains(cd.Scope, "crm:write"))
		}()
	}
}

func (c *console) handleDecide(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID      string `json:"id"`
		Approve bool   `json:"approve"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cd := c.openCardByID(in.ID)
	if cd == nil {
		http.Error(w, "no such request", http.StatusNotFound)
		return
	}
	if err := c.decide(r.Context(), cd, in.Approve); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *console) openCardByID(id string) *card {
	c.hub.mu.Lock()
	defer c.hub.mu.Unlock()
	var found *card
	for _, e := range c.hub.events {
		switch {
		case e.Kind == "card" && e.Card.ID == id:
			found = e.Card
		case e.Kind == "closed" && e.Card.ID == id:
			found = nil
		}
	}
	return found
}

// decide posts alice's decision, as the product does once it has signed her
// in.
func (c *console) decide(ctx context.Context, cd *card, approve bool) error {
	if _, _, err := c.adminCall(ctx, http.MethodPost, "/aauth/person-server/pending/"+cd.ID+"/decision",
		map[string]any{"user_id": "alice", "approve": approve}); err != nil {
		return err
	}
	verb := "denies"
	if approve {
		verb = "approves"
	}
	title := "alice " + verb + " " + describe(cd)
	c.hub.emit(event{Who: "alice", Kind: "closed", Title: title, Card: cd})
	return nil
}

func describe(cd *card) string {
	if cd.Kind == "auth" {
		return cd.Scope + " at " + host(cd.Resource)
	}
	return "acting as her at " + host(cd.Resource)
}

// ── calls and the trace ─────────────────────────────────────────────────

// call makes a request to the resource as a, presenting token, signed with
// a's key, and returns the response with its JSON body.
func (c *console) call(ctx context.Context, a *agentState, method, path, token string) (*http.Response, map[string]any, error) {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(`{"name":"Dana Okafor","note":"met at the 2pm sync"}`)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.resource+path, body)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	aauth.AttachSignatureKey(req, token)
	if err := aauth.SignRequest(req, a.key, ""); err != nil {
		return nil, nil, err
	}
	res, err := a.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
	return res, out, nil
}

// tracer puts each of an agent's requests into the trace: what it
// presented, what came back, and any token ZeroID issued, decoded.
type tracer struct {
	who  string
	base http.RoundTripper
	hub  *hub
}

var sigKeyJWT = regexp.MustCompile(`jwt="([^"]+)"`)

func (t *tracer) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.base.RoundTrip(req)
	path := req.URL.Path
	// Discovery is noise here; a poll still waiting adds nothing new.
	if strings.HasPrefix(path, "/.well-known/") || strings.HasSuffix(path, "jwks.json") ||
		(err == nil && res.StatusCode == http.StatusAccepted && strings.HasPrefix(path, "/ps/pending/")) {
		return res, err
	}
	if err != nil {
		t.hub.emit(event{Who: t.who, Kind: "fail", Title: fmt.Sprintf("%s %s: %v", req.Method, req.URL.Host+path, err)})
		return res, err
	}
	ev := event{Who: t.who, Kind: "call", Title: fmt.Sprintf("%s %s → %d", req.Method, req.URL.Host+path, res.StatusCode)}
	if m := sigKeyJWT.FindStringSubmatch(req.Header.Get("Signature-Key")); m != nil {
		hdr, _ := decode(m[1])
		ev.Detail = append(ev.Detail, kv{"presents", tokenName(fmt.Sprint(hdr["typ"]))})
	}
	if v := res.Header.Get("AAuth-Requirement"); v != "" {
		if r, err := aauth.ParseRequirement(v); err == nil {
			ev.Detail = append(ev.Detail, kv{"requires", r.Requirement})
		}
	}
	if v := res.Header.Get("Signature-Error"); v != "" {
		ev.Detail = append(ev.Detail, kv{"signature error", v})
	}
	var issued map[string]string
	if strings.Contains(res.Header.Get("Content-Type"), "json") {
		raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		if err != nil {
			t.hub.emit(event{Who: t.who, Kind: "fail", Title: fmt.Sprintf("%s %s: reading the response: %v", req.Method, req.URL.Host+path, err)})
			return nil, err
		}
		res.Body = io.NopCloser(bytes.NewReader(raw))
		var body map[string]any
		if json.Unmarshal(raw, &body) == nil {
			if e, ok := body["error"].(string); ok {
				ev.Detail = append(ev.Detail, kv{"error", e})
			}
			for _, f := range []string{"agent_token", "person_token", "auth_token", "access_token"} {
				if s, ok := body[f].(string); ok {
					if issued == nil {
						issued = map[string]string{}
					}
					issued[f] = s
				}
			}
		}
	}
	t.hub.emit(ev)
	for _, f := range []string{"agent_token", "person_token", "auth_token", "access_token"} {
		if tok, ok := issued[f]; ok {
			hdr, _ := decode(tok)
			name := tokenName(fmt.Sprint(hdr["typ"]))
			if f == "access_token" {
				name = "OAuth access token (bridged)"
			}
			t.hub.emit(event{Who: "zeroid", Kind: "token", Title: "ZeroID issues " + t.who + " " + article(name) + " " + name, Detail: tokenDetail(tok)})
		}
	}
	return res, nil
}

func tokenDetail(tok string) []kv {
	hdr, c := decode(tok)
	d := []kv{{"type", fmt.Sprint(hdr["typ"])}, {"signed with", fmt.Sprint(hdr["alg"])}}
	add := func(k string, v any) {
		if v != nil && fmt.Sprint(v) != "" {
			d = append(d, kv{k, fmt.Sprint(v)})
		}
	}
	add("iss", c["iss"])
	if s, ok := c["sub"].(string); ok {
		add("sub", short(s))
	}
	add("aud", c["aud"])
	add("scope", c["scope"])
	if cnf, ok := c["cnf"].(map[string]any); ok {
		if jwk, ok := cnf["jwk"].(map[string]any); ok {
			add("bound to key", short(fmt.Sprint(jwk["x"])))
		}
		if jkt, ok := cnf["jkt"].(string); ok {
			add("bound to key", short(jkt))
		}
	}
	if exp, ok := c["exp"].(float64); ok {
		add("expires in", time.Until(time.Unix(int64(exp), 0)).Round(time.Second).String())
	}
	return d
}

func tokenName(typ string) string {
	switch typ {
	case "aa-agent+jwt":
		return "agent token"
	case "aa-person+jwt":
		return "person token"
	case "aa-auth+jwt":
		return "auth token"
	case "aa-resource+jwt":
		return "resource token"
	}
	return "access token"
}

func grantName(g string) string {
	switch g {
	case "aauth_agent":
		return "agent token"
	case "aauth_bridge":
		return "bridged OAuth token"
	case "aauth_person":
		return "person token"
	case "aauth_auth":
		return "auth token"
	}
	return g
}

// ── helpers ─────────────────────────────────────────────────────────────

func (c *console) adminCall(ctx context.Context, method, path string, body any) (map[string]any, int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.admin+path, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.cfg.headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, res.StatusCode, fmt.Errorf("%s %s: reading the response: %w", method, path, err)
	}
	out := map[string]any{}
	jsonErr := json.Unmarshal(raw, &out)
	if res.StatusCode/100 != 2 {
		return out, res.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, bytes.TrimSpace(raw))
	}
	if len(bytes.TrimSpace(raw)) > 0 && jsonErr != nil {
		return nil, res.StatusCode, fmt.Errorf("%s %s: decoding the response: %w", method, path, jsonErr)
	}
	return out, res.StatusCode, nil
}

// decode reads a JWT's header and claims, unverified: for display only.
func decode(tok string) (hdr, claims map[string]any) {
	hdr, claims = map[string]any{}, map[string]any{}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return
	}
	for i, out := range []map[string]any{hdr, claims} {
		if b, err := base64.RawURLEncoding.DecodeString(parts[i]); err == nil {
			_ = json.Unmarshal(b, &out)
		}
	}
	return
}

func loadOrCreateES256(path string) (crypto.Signer, error) {
	if raw, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("%s is not PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return k.(crypto.Signer), nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

func asList(v any) []any         { l, _ := v.([]any); return l }
func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func host(u string) string       { return strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://") }
func drain(res *http.Response)   { _, _ = io.Copy(io.Discard, res.Body); _ = res.Body.Close() }
func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// withScope is tok with its scope claim rewritten and its signature left
// as it was: what an agent trying to widen its own token would send.
func withScope(tok, scope string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return tok
	}
	_, claims := decode(tok)
	claims["scope"] = scope
	b, _ := json.Marshal(claims)
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
}

func article(noun string) string {
	if strings.ContainsRune("aeiouAEIOU", rune(noun[0])) {
		return "an"
	}
	return "a"
}

// short abbreviates a long identifier for the trace.
func short(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:12] + "…"
}
