package personserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
)

const (
	issuer = "https://zeroid.example"
	host   = "zeroid.example"
	secret = "0123456789abcdef0123456789abcdef"
)

func writeKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, priv
}

// fakeAP accepts the agent tokens "good", "sub" (a sub-agent's) and
// "elsewhere" (naming another Person Server) for key, and refuses "expired"
// and anything else.
type fakeAP struct {
	key  aauth.JWK
	keys []aauth.JWK
}

func (f fakeAP) VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error) {
	switch raw {
	case "good":
		return &aauth.AgentClaims{Subject: "aauth:a@" + host, JTI: "jti-good", ExpiresAt: now.Add(time.Hour), Cnf: f.key, PS: issuer}, nil
	case "sub":
		return &aauth.AgentClaims{Subject: "aauth:a+s@" + host, JTI: "jti-sub", ExpiresAt: now.Add(time.Hour), Cnf: f.key, PS: issuer, ParentAgent: "aauth:a@" + host}, nil
	case "elsewhere":
		return &aauth.AgentClaims{Subject: "aauth:a@" + host, JTI: "jti-x", ExpiresAt: now.Add(time.Hour), Cnf: f.key, PS: "https://ps.example"}, nil
	case "expired":
		return nil, aauth.ErrAgentTokenExpired
	case "down":
		return nil, fmt.Errorf("%w: the key set could not be fetched", aauth.ErrUnavailable)
	}
	return nil, errors.New("not signed by a key this Agent Provider publishes")
}

func (f fakeAP) PublishedKeys() []aauth.JWK { return f.keys }

// Issuer is "": the fake's tokens are opaque strings with no iss, so they
// take the co-hosted path.
func (f fakeAP) Issuer() string { return "" }

// LiveAgent is never reached: these tests cover the refusals made before
// storage is read.
func (f fakeAP) LiveAgent(context.Context, string) (*domain.IssuedCredential, *domain.Identity, error) {
	return nil, nil, errors.New("not in unit tests")
}

// signed builds a request to path signed with priv under sigKey for
// authority, created at created (RFC 9421, the AAuth profile), written
// independently of the package's signer: a POST with a JSON body, or a
// bodiless GET for a pending URL, as an agent polls.
func signed(t *testing.T, priv ed25519.PrivateKey, path, sigKey, authority string, created time.Time) *http.Request {
	t.Helper()
	if strings.HasPrefix(path, PathPending) {
		req := httptest.NewRequest(http.MethodGet, "https://"+authority+path, nil)
		req.Header.Set("Signature-Key", sigKey)
		params := fmt.Sprintf(`("@method" "@authority" "@path" "signature-key");created=%d`, created.Unix())
		sign(req, priv, params, `"@method": GET`, `"@authority": `+authority, `"@path": `+path, `"signature-key": `+sigKey)
		return req
	}
	const body = `{"resource":"https://api.example"}`
	req := httptest.NewRequest(http.MethodPost, "https://"+authority+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	sum := sha256.Sum256([]byte(body))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	req.Header.Set("Content-Digest", digest)
	req.Header.Set("Signature-Key", sigKey)
	params := fmt.Sprintf(`("@method" "@authority" "@path" "signature-key" "content-digest" "content-type");created=%d`, created.Unix())
	sign(req, priv, params, `"@method": POST`, `"@authority": `+authority, `"@path": `+path, `"signature-key": `+sigKey,
		`"content-digest": `+digest, `"content-type": application/json`)
	return req
}

// sign sets Signature-Input and Signature over the base of lines and params.
func sign(req *http.Request, priv ed25519.PrivateKey, params string, lines ...string) {
	base := strings.Join(append(lines, `"@signature-params": `+params), "\n")
	req.Header.Set("Signature-Input", "sig="+params)
	req.Header.Set("Signature", "sig=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base)))+":")
}

func newServer(t *testing.T, ap AgentProvider) http.Handler {
	t.Helper()
	path, _ := writeKey(t)
	s, err := New(Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: secret}, ap, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	s.Mount(r)
	return r
}

func TestNewRefuses(t *testing.T) {
	path, priv := writeKey(t)
	if _, err := New(Config{Issuer: "https://zeroid.example:8443", SigningKeyPath: path, SubjectSecret: secret}, nil, Deps{}); err == nil {
		t.Error("an issuer with a port")
	}
	if _, err := New(Config{Issuer: issuer, SubjectSecret: secret}, nil, Deps{}); err == nil || !strings.Contains(err.Error(), "signing_key_path is required") {
		t.Errorf("no key: %v", err)
	}
	if _, err := New(Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: "short"}, nil, Deps{}); err == nil || !strings.Contains(err.Error(), "subject_secret") {
		t.Errorf("a short subject secret: %v", err)
	}
	shared := aauth.Ed25519JWK(priv.Public().(ed25519.PublicKey))
	other := aauth.Ed25519JWK(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	for name, keys := range map[string][]aauth.JWK{"current": {shared}, "retired": {other, shared}} {
		_, err := New(Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: secret}, fakeAP{keys: keys}, Deps{})
		if err == nil || !strings.Contains(err.Error(), "must not be the Agent Provider's") {
			t.Errorf("a key the Agent Provider publishes (%s): %v", name, err)
		}
	}
	if _, err := New(Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: secret}, fakeAP{keys: []aauth.JWK{other}}, Deps{}); err != nil {
		t.Errorf("distinct keys: %v", err)
	}
}

func TestMetadataAndKeys(t *testing.T) {
	h := newServer(t, nil)
	get := func(path string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		var v map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	md := get("/.well-known/aauth-person.json")
	for k, want := range map[string]string{
		"issuer": issuer, "jwks_uri": issuer + "/ps/jwks.json",
		"person_token_endpoint": issuer + "/ps/person", "auth_token_endpoint": issuer + "/ps/token",
	} {
		if md[k] != want {
			t.Errorf("%s = %v, want %s", k, md[k], want)
		}
	}
	keys := get("/ps/jwks.json")["keys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["alg"] != aauth.AlgEd25519 {
		t.Fatalf("keys: %v", keys)
	}
}

// TestAuthenticate covers the refusals made before storage is read; those
// that read it (revoked, unknown, inactive) are integration tests.
func TestAuthenticate(t *testing.T) {
	_, agentPriv := writeKey(t)
	agentKey := aauth.Ed25519JWK(agentPriv.Public().(ed25519.PublicKey))
	ap := fakeAP{key: agentKey}
	now := time.Now()
	jwt := func(tok string) string { return `sig=jwt;jwt="` + tok + `"` }

	for _, tc := range []struct {
		name      string
		ap        AgentProvider // nil: the default fake
		noAP      bool          // trust no Agent Provider
		sigKey    string
		authority string
		created   time.Time
		status    int
		code      string // Signature-Error code for a 401, else the body's error
	}{
		{name: "hwk refused", sigKey: `sig=hwk;kty="OKP";crv="Ed25519";x="` + base64.RawURLEncoding.EncodeToString(agentPriv.Public().(ed25519.PublicKey)) + `"`, status: 401, code: "unsupported_scheme"},
		{name: "jwks_uri refused", sigKey: `sig=jwks_uri;id="https://ap.example";dwk="aauth-agent.json";kid="k"`, status: 401, code: "unsupported_scheme"},
		{name: "untrusted agent token", sigKey: jwt("stranger"), status: 401, code: "invalid_jwt"},
		{name: "no Agent Provider trusted", noAP: true, sigKey: jwt("good"), status: 401, code: "invalid_jwt"},
		{name: "expired agent token", sigKey: jwt("expired"), status: 401, code: "expired_jwt"},
		{name: "signed for another server", sigKey: jwt("good"), authority: "other.example", status: 401, code: "invalid_signature"},
		{name: "created too long ago", sigKey: jwt("good"), created: now.Add(-2 * time.Minute), status: 401, code: "invalid_signature"},
		{name: "created in the future", sigKey: jwt("good"), created: now.Add(2 * time.Minute), status: 401, code: "clock_skew"},
		{name: "sub-agent refused", sigKey: jwt("sub"), status: http.StatusBadRequest, code: "invalid_request"},
		{name: "names another Person Server", sigKey: jwt("elsewhere"), status: http.StatusForbidden, code: "invalid_request"},
		{name: "a key that can't be checked is ours: 500, never a refusal", sigKey: jwt("down"), status: http.StatusInternalServerError, code: "server_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tap := tc.ap
			if tap == nil && !tc.noAP {
				tap = ap
			}
			authority, created := tc.authority, tc.created
			if authority == "" {
				authority = host
			}
			if created.IsZero() {
				created = now
			}
			h := newServer(t, tap)
			for _, path := range []string{PathPersonToken, PathAuthToken, PathPending + "p1"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, signed(t, agentPriv, path, tc.sigKey, authority, created))
				var body struct{ Error string }
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				if w.Code != tc.status || body.Error != tc.code {
					t.Fatalf("%s: %d %s, want %d %s (Signature-Error %q)", path, w.Code, body.Error, tc.status, tc.code, w.Header().Get("Signature-Error"))
				}
				if tc.status == 401 && !strings.Contains(w.Header().Get("Signature-Error"), tc.code) {
					t.Fatalf("%s: Signature-Error %q", path, w.Header().Get("Signature-Error"))
				}
				if tc.code == "unsupported_scheme" && w.Header().Get("Accept-Signature-Scheme") != "jwt" {
					t.Fatalf("%s: Accept-Signature-Scheme %q", path, w.Header().Get("Accept-Signature-Scheme"))
				}
			}
		})
	}
}

func TestDirectedSubject(t *testing.T) {
	a := directedSubject([]byte(secret), "acct:alice", "https://a.example")
	switch {
	case a != directedSubject([]byte(secret), "acct:alice", "https://a.example"):
		t.Error("not stable")
	case a == directedSubject([]byte(secret), "acct:alice", "https://b.example"):
		t.Error("the same at two resources")
	case a == directedSubject([]byte(secret), "other:alice", "https://a.example"):
		t.Error("the same person in two tenants")
	case a == directedSubject([]byte(secret+"x"), "acct:alice", "https://a.example"):
		t.Error("not keyed by the secret")
	}
	// Length-prefixed: moving bytes between the fields changes it.
	if directedSubject([]byte(secret), "b", "ab") == directedSubject([]byte(secret), "ab", "b") {
		t.Error("fields not separated")
	}
}

func TestInteractionCode(t *testing.T) {
	code, err := newCode()
	if err != nil || len(code) != 9 || code[4] != '-' {
		t.Fatalf("code %q: %v", code, err)
	}
	if hashCode(code) != hashCode(strings.ToLower(strings.ReplaceAll(code, "-", " "))) {
		t.Error("lower case and a space instead of the dash do not find it")
	}
	if hashCode("1100-0000") != hashCode("il0o-OOOO") {
		t.Error("lookalikes do not fold")
	}
	if other, _ := newCode(); other == code {
		t.Error("two codes alike")
	}
}

func TestWriteAccepted(t *testing.T) {
	w := httptest.NewRecorder()
	writeAccepted(w, "p1", "https://consent.example/aauth", "ABCD-EFGH")
	if w.Code != http.StatusAccepted || w.Header().Get("Location") != "/ps/pending/p1" || w.Header().Get("Retry-After") != "5" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if got, want := w.Header().Get("AAuth-Requirement"), `requirement=interaction;url="https://consent.example/aauth";code="ABCD-EFGH"`; got != want {
		t.Errorf("AAuth-Requirement %s, want %s", got, want)
	}
	w = httptest.NewRecorder()
	writeAccepted(w, "p1", "https://consent.example/aauth", "")
	if got := w.Header().Get("AAuth-Requirement"); got != "requirement=approval" {
		t.Errorf("without a code: %s", got)
	}
}

func TestPreferWait(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"": 0, "wait=5": 5 * time.Second, "respond-async, wait=3": 3 * time.Second, "wait=600": maxWait,
		"WAIT=2": 2 * time.Second, "wait=0": 0, "wait=x": 0, "return=minimal": 0,
	} {
		r := httptest.NewRequest(http.MethodGet, "/ps/pending/p", nil)
		if v != "" {
			r.Header.Set("Prefer", v)
		}
		if got := preferWait(r); got != want {
			t.Errorf("Prefer %q: %s, want %s", v, got, want)
		}
	}
}

func TestInteractionHost(t *testing.T) {
	path, _ := writeKey(t)
	cfg := Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: secret}
	cfg.InteractionURL = "https://localhost/consent" // resolves to loopback
	if _, err := New(cfg, nil, Deps{}); err == nil || !strings.Contains(err.Error(), "loopback, private or link-local") {
		t.Errorf("a host that resolves to loopback: %v", err)
	}
	cfg.InteractionURL = "https://consent.invalid/aauth" // never resolves: let through
	if _, err := New(cfg, nil, Deps{}); err != nil {
		t.Errorf("an unresolvable host: %v", err)
	}
}

func TestMetadataDisplay(t *testing.T) {
	path, _ := writeKey(t)
	s, err := New(Config{Issuer: issuer, SigningKeyPath: path, SubjectSecret: secret,
		Display: aauth.DisplayMetadata{Name: "Acme approvals", LogoURI: "https://acme.example/logo.svg"}}, nil, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	s.Mount(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, PathMetadata, nil))
	var md map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &md)
	if md["name"] != "Acme approvals" || md["logo_uri"] != "https://acme.example/logo.svg" || md["revocation_endpoint"] != issuer+PathRevoke {
		t.Errorf("metadata: %v", md)
	}
	if _, set := md["tos_uri"]; set {
		t.Error("an empty display member is left out")
	}
}
