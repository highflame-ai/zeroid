package demo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// AutoTransport lets an agent call a resource without knowing whether it
// speaks AAuth or only OAuth. Each request goes out signed with the agent
// token (AAuth). A resource that speaks only OAuth answers 401 with a
// WWW-Authenticate challenge naming its RFC 9728 metadata; the transport
// reads it, exchanges the agent token at ZeroID's bridge for an access token
// for that one resource, bound to the agent key, and sends the request again
// with DPoP. Later requests to that resource use the access token directly
// until it nears expiry.
//
// The agent token an OAuth-only resource sees on the first request is bound
// to the agent key, so it is no use to the resource on its own.
type AutoTransport struct {
	// AAuth signs requests with the agent token: aauth-go's Transport, which
	// hands a 401 that is not an AAuth challenge back to its caller.
	AAuth http.RoundTripper
	// Base sends the DPoP requests and talks to the metadata and ZeroID.
	Base http.RoundTripper
	// Issuer is ZeroID's issuer: the only authorization server the agent
	// bridges at.
	Issuer string
	// Key is the agent key; AgentToken returns the current agent token.
	Key        ed25519.PrivateKey
	AgentToken func() (string, error)
	// OnBridge, when set, is told of each bridge exchange.
	OnBridge func(resource, accessToken string)

	mu    sync.Mutex
	oauth map[string]bridgedToken // by resource origin
}

type bridgedToken struct {
	token string
	exp   time.Time
}

// protectedResource is the RFC 9728 metadata the transport reads.
type protectedResource struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

var (
	resourceMetadataParam = regexp.MustCompile(`resource_metadata="([^"]+)"`)
	scopeParam            = regexp.MustCompile(`scope="([^"]*)"`)
)

func (t *AutoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// A request may be sent twice (AAuth, then DPoP), so its body must be
	// replayable.
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(b))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
	origin := req.URL.Scheme + "://" + req.URL.Host
	if tok, ok := t.cached(origin); ok {
		res, err := t.sendDPoP(req, tok)
		if err != nil || res.StatusCode != http.StatusUnauthorized {
			return res, err
		}
		// Refused: the token expired or was revoked, or this endpoint wants
		// something else (an AAuth person token, say). Start over.
		drainBody(res.Body)
		t.forget(origin)
	}
	res, err := t.AAuth.RoundTrip(req)
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		return res, err
	}
	challenge := strings.Join(res.Header.Values("WWW-Authenticate"), ", ")
	m := resourceMetadataParam.FindStringSubmatch(challenge)
	if m == nil {
		return res, nil // not an OAuth challenge we can answer
	}
	drainBody(res.Body)
	scope := ""
	if s := scopeParam.FindStringSubmatch(challenge); s != nil {
		scope = s[1]
	}
	tok, err := t.bridge(req, origin, m[1], scope)
	if err != nil {
		return nil, err
	}
	return t.sendDPoP(req, tok)
}

// bridge reads the resource's metadata and exchanges the agent token at
// ZeroID for an access token for it.
func (t *AutoTransport) bridge(req *http.Request, origin, metadataURL, scope string) (string, error) {
	hc := &http.Client{Transport: t.Base, Timeout: 15 * time.Second}
	mreq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, metadataURL, nil)
	if err != nil {
		return "", err
	}
	var md protectedResource
	if err := doJSON(hc, mreq, &md); err != nil {
		return "", fmt.Errorf("resource metadata %s: %w", metadataURL, err)
	}
	// RFC 9728 §3.3: the metadata must name the resource being called.
	if md.Resource != origin {
		return "", fmt.Errorf("resource metadata names %q, not %q", md.Resource, origin)
	}
	issuer := strings.TrimRight(t.Issuer, "/")
	if !slices.ContainsFunc(md.AuthorizationServers, func(as string) bool { return strings.TrimRight(as, "/") == issuer }) {
		return "", fmt.Errorf("%s does not accept tokens from %s", origin, issuer)
	}
	if scope == "" {
		scope = strings.Join(md.ScopesSupported, " ")
	}
	agentToken, err := t.AgentToken()
	if err != nil {
		return "", err
	}
	access, err := Bridge(req.Context(), hc, issuer, agentToken, t.Key, md.Resource, scope)
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	if t.oauth == nil {
		t.oauth = map[string]bridgedToken{}
	}
	t.oauth[origin] = bridgedToken{token: access, exp: tokenExp(access)}
	t.mu.Unlock()
	if t.OnBridge != nil {
		t.OnBridge(md.Resource, access)
	}
	return access, nil
}

func (t *AutoTransport) sendDPoP(req *http.Request, accessToken string) (*http.Response, error) {
	out := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		out.Body = body
	}
	htu := req.URL.Scheme + "://" + req.URL.Host + req.URL.Path
	out.Header.Set("Authorization", "DPoP "+accessToken)
	out.Header.Set("DPoP", DPoPProof(t.Key, req.Method, htu, accessToken))
	return t.Base.RoundTrip(out)
}

func (t *AutoTransport) cached(origin string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.oauth[origin]
	return b.token, ok && time.Now().Add(30*time.Second).Before(b.exp)
}

func (t *AutoTransport) forget(origin string) {
	t.mu.Lock()
	delete(t.oauth, origin)
	t.mu.Unlock()
}

// tokenExp reads a JWT's exp; a token without one is treated as expired.
func tokenExp(jwt string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	_ = json.Unmarshal(b, &c)
	return time.Unix(c.Exp, 0)
}

func drainBody(b io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(b, 1<<16))
	_ = b.Close()
}
