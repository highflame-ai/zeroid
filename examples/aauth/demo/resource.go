package demo

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"

	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	aauth "github.com/aauth-dev/aauth-go"

	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// ResourceConfig configures the demo resource.
type ResourceConfig struct {
	// Resource is the resource's identifier: https, host only. The bridged
	// tokens it accepts must name it as their resource.
	Resource string
	// AgentProviders are the Agent Provider issuers whose agent tokens
	// /whoami accepts (ZeroID's issuer).
	AgentProviders []string
	// ZeroIDIssuer is where /mcp introspects the bridged tokens it is shown,
	// so a revoked token stops working at once. It is also the Person
	// Server whose person tokens /me accepts.
	ZeroIDIssuer string
	// HTTPClient makes discovery and introspection requests.
	HTTPClient *http.Client
}

// NewResource returns the demo resource:
//
//   - GET /whoami is an AAuth resource in agent-identity mode, guarded by
//     aauth-go's ResourceGuard: it verifies the request signature and the
//     agent token itself, discovering the Agent Provider's keys from its
//     metadata, and answers with the caller.
//   - GET /me needs the agent's person: a person token from ZeroID's Person
//     Server, which the guard asks the agent for (requirement=person-token)
//     and verifies itself. It answers with the person as this resource
//     sees them: a directed identifier, its own.
//   - POST /notes writes for the person: it needs an auth token granting
//     notes:write, which the guard asks for with a resource token
//     (requirement=auth-token), signed with this resource's own key and
//     published at its aauth-resource.json. The agent steps up from the
//     person token it read with; the person approves that scope alone.
//     DELETE /notes needs notes:delete the same way.
//   - /crm/contacts is the person's CRM: GET needs crm:read, POST needs
//     crm:write. An auth token for one does not reach the other.
//   - POST /mcp stands in for an MCP server that only speaks OAuth: it takes
//     a DPoP-bound access token from ZeroID's bridge grant, checks the DPoP
//     proof against the token's cnf.jkt, and introspects the token. Without
//     one it answers 401 with a challenge naming its RFC 9728 metadata, as
//     MCP requires, which is how an agent learns to bridge.
func NewResource(cfg ResourceConfig) (http.Handler, error) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	resolver := trustedProviders{inner: aauth.NewJWKSResolver(cfg.HTTPClient), issuers: append(slices.Clone(cfg.AgentProviders), cfg.ZeroIDIssuer)}
	// ponytail: a key per process; a stored one if resource tokens must
	// outlive a restart (they last five minutes).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	guard, err := aauth.NewResourceGuard(aauth.ResourceGuardConfig{
		Resource: cfg.Resource,
		// The kid is the key's thumbprint (the default): a new key per
		// process is a new kid, which verifiers fetch rather than trusting a
		// cached key under the old name.
		Key:         key,
		Verify:      aauth.TokenVerifyOptions{Resolver: resolver},
		TrustIssuer: aauth.TrustIssuers(cfg.ZeroIDIssuer),
	})
	if err != nil {
		return nil, err
	}
	verifier, err := dpop.NewVerifier(dpop.Config{Store: dpop.NewMemoryStore()})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /whoami", guard.Require(aauth.Access{Level: aauth.AccessAgent}, http.HandlerFunc(whoami)))
	mux.Handle("GET /me", guard.Require(aauth.Access{Level: aauth.AccessPerson}, http.HandlerFunc(me)))
	mux.Handle("POST /notes", guard.Require(aauth.Access{Level: aauth.AccessAuth, Scope: "notes:write"}, http.HandlerFunc(me)))
	mux.Handle("DELETE /notes", guard.Require(aauth.Access{Level: aauth.AccessAuth, Scope: "notes:delete"}, http.HandlerFunc(me)))
	mux.Handle("GET /crm/contacts", guard.Require(aauth.Access{Level: aauth.AccessAuth, Scope: "crm:read"}, http.HandlerFunc(contacts)))
	mux.Handle("POST /crm/contacts", guard.Require(aauth.Access{Level: aauth.AccessAuth, Scope: "crm:write"}, http.HandlerFunc(contacts)))
	mux.Handle("GET /jwks.json", guard.WellKnown())
	mux.Handle("POST /mcp", &mcpResource{cfg: cfg, dpop: verifier})
	mux.Handle("GET /.well-known/aauth-resource.json", guard.WellKnown())
	mux.HandleFunc("GET "+protectedResourcePath, func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"resource":                          cfg.Resource,
			"authorization_servers":             []string{cfg.ZeroIDIssuer},
			"scopes_supported":                  []string{mcpScope},
			"dpop_bound_access_tokens_required": true,
		})
	})
	return mux, nil
}

func whoami(w http.ResponseWriter, r *http.Request) {
	caller, _ := aauth.CallerFromContext(r.Context())
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"agent":        caller.Agent,
		"agent_issuer": caller.AgentIssuer,
		"agent_jkt":    caller.AgentJKT,
		"token_type":   caller.TokenType,
	})
}

// me answers with the person a person token names, as this resource sees
// them.
func me(w http.ResponseWriter, r *http.Request) {
	caller, _ := aauth.CallerFromContext(r.Context())
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"person":        caller.Subject,
		"person_server": caller.Issuer,
		"scope":         caller.Scope,
		"agent_jkt":     caller.AgentJKT,
		"token_type":    caller.TokenType,
	})
}

// contacts answers for the person's CRM, with the scope the caller's auth
// token grants.
func contacts(w http.ResponseWriter, r *http.Request) {
	caller, _ := aauth.CallerFromContext(r.Context())
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"contacts": []string{"Sam Rivera", "Priya Nair"},
		"person":   caller.Subject,
		"scope":    caller.Scope,
	})
}

// trustedProviders resolves token keys only for the configured Agent
// Providers and ZeroID's Person Server. A valid signature proves only that some issuer signed a token.
type trustedProviders struct {
	inner   aauth.JWKSResolver
	issuers []string
}

func (t trustedProviders) ResolveKey(ctx context.Context, iss, dwk, kid string, jwk *aauth.JWK) (crypto.PublicKey, error) {
	if !slices.Contains(t.issuers, iss) {
		return nil, fmt.Errorf("agent provider %q is not trusted here", iss)
	}
	return t.inner.ResolveKey(ctx, iss, dwk, kid, jwk)
}

func (t trustedProviders) RefreshKey(ctx context.Context, iss, dwk, kid string, jwk *aauth.JWK) (crypto.PublicKey, error) {
	if !slices.Contains(t.issuers, iss) {
		return nil, fmt.Errorf("agent provider %q is not trusted here", iss)
	}
	return t.inner.RefreshKey(ctx, iss, dwk, kid, jwk)
}

// protectedResourcePath is the resource's RFC 9728 metadata, and mcpScope
// the scope /mcp asks for.
const (
	protectedResourcePath = "/.well-known/oauth-protected-resource"
	mcpScope              = "tools:read"
)

type mcpResource struct {
	cfg  ResourceConfig
	dpop *dpop.Verifier
}

func (m *mcpResource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") || token == "" {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP algs="EdDSA ES256", resource_metadata="%s", scope="%s"`,
			m.cfg.Resource+protectedResourcePath, mcpScope))
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token", "error_description": "a DPoP-bound access token is required"})
		return
	}
	info, err := m.introspect(r.Context(), token)
	if err != nil {
		writeJSONResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	if active, _ := info["active"].(bool); !active {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token", "error_description": "the token is not active"})
		return
	}
	if !audienceIncludes(info["aud"], m.cfg.Resource) {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token", "error_description": "the token is not for this resource"})
		return
	}
	cnf, _ := info["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	if jkt == "" {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token", "error_description": "the token is not DPoP-bound"})
		return
	}
	if _, err := m.dpop.ValidateBoundToToken(r.Context(), dpop.ValidateRequest{
		ProofJWT:    r.Header.Get("DPoP"),
		Method:      r.Method,
		URL:         m.cfg.Resource + r.URL.Path,
		AccessToken: token,
	}, jkt); err != nil {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_dpop_proof", "error_description": err.Error()})
		return
	}
	var call struct {
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&call)
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{"content": []map[string]string{{
			"type": "text",
			"text": fmt.Sprintf("ran %s for %v", call.Params.Name, info["sub"]),
		}}},
	})
}

func (m *mcpResource) introspect(ctx context.Context, token string) (map[string]any, error) {
	form := url.Values{"token": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.cfg.ZeroIDIssuer, "/")+"/oauth2/token/introspect",
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out map[string]any
	if err := doJSON(m.cfg.HTTPClient, req, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func audienceIncludes(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, a := range v {
			if a == want {
				return true
			}
		}
	}
	return false
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
