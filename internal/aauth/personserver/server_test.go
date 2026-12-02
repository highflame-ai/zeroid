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

	"github.com/highflame-ai/zeroid/internal/aauth"
)

const (
	issuer = "https://zeroid.example"
	host   = "zeroid.example"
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

// fakeAP accepts the agent token "good" (and "sub" as a sub-agent's) for
// key, and refuses "expired" and anything else. rows answers revocation by
// jti: errRevoked, or a storage error.
type fakeAP struct {
	key  aauth.JWK
	keys []aauth.JWK
	rows map[string]error
}

func (f fakeAP) VerifyAgentToken(raw string, now time.Time) (*aauth.AgentClaims, error) {
	switch raw {
	case "good":
		return &aauth.AgentClaims{Subject: "aauth:a@" + host, JTI: "jti-good", ExpiresAt: now.Add(time.Hour), Cnf: f.key}, nil
	case "sub":
		return &aauth.AgentClaims{Subject: "aauth:a+s@" + host, JTI: "jti-sub", ExpiresAt: now.Add(time.Hour), Cnf: f.key, ParentAgent: "aauth:a@" + host}, nil
	case "expired":
		return nil, aauth.ErrAgentTokenExpired
	}
	return nil, errors.New("not signed by a key this Agent Provider publishes")
}

func (f fakeAP) PublishedKeys() []aauth.JWK { return f.keys }

var errRevoked = errors.New("revoked")

func (f fakeAP) AgentTokenRevoked(_ context.Context, jti string) (bool, error) {
	if err := f.rows[jti]; err != nil && !errors.Is(err, errRevoked) {
		return false, err
	}
	return errors.Is(f.rows[jti], errRevoked), nil
}

// signed builds a POST to path signed with priv under sigKey for authority,
// created at created (RFC 9421, the AAuth profile), written independently of
// the package's signer.
func signed(t *testing.T, priv ed25519.PrivateKey, path, sigKey, authority string, created time.Time) *http.Request {
	t.Helper()
	const body = `{"resource":"https://api.example"}`
	req := httptest.NewRequest(http.MethodPost, "https://"+authority+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	sum := sha256.Sum256([]byte(body))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	req.Header.Set("Content-Digest", digest)
	req.Header.Set("Signature-Key", sigKey)
	params := fmt.Sprintf(`("@method" "@authority" "@path" "signature-key" "content-digest" "content-type");created=%d`, created.Unix())
	base := strings.Join([]string{
		`"@method": POST`, `"@authority": ` + authority, `"@path": ` + path, `"signature-key": ` + sigKey,
		`"content-digest": ` + digest, `"content-type": application/json`, `"@signature-params": ` + params,
	}, "\n")
	req.Header.Set("Signature-Input", "sig="+params)
	req.Header.Set("Signature", "sig=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base)))+":")
	return req
}

func newServer(t *testing.T, ap AgentProvider) http.Handler {
	t.Helper()
	path, _ := writeKey(t)
	s, err := New(Config{Issuer: issuer, SigningKeyPath: path}, ap)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	s.Mount(r)
	return r
}

func TestNewRefuses(t *testing.T) {
	path, priv := writeKey(t)
	if _, err := New(Config{Issuer: "https://zeroid.example:8443", SigningKeyPath: path}, nil); err == nil {
		t.Error("an issuer with a port")
	}
	if _, err := New(Config{Issuer: issuer}, nil); err == nil || !strings.Contains(err.Error(), "signing_key_path is required") {
		t.Errorf("no key: %v", err)
	}
	shared := aauth.Ed25519JWK(priv.Public().(ed25519.PublicKey))
	other := aauth.Ed25519JWK(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	for name, keys := range map[string][]aauth.JWK{"current": {shared}, "retired": {other, shared}} {
		_, err := New(Config{Issuer: issuer, SigningKeyPath: path}, fakeAP{keys: keys})
		if err == nil || !strings.Contains(err.Error(), "must not be the Agent Provider's") {
			t.Errorf("a key the Agent Provider publishes (%s): %v", name, err)
		}
	}
	if _, err := New(Config{Issuer: issuer, SigningKeyPath: path}, fakeAP{keys: []aauth.JWK{other}}); err != nil {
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
		{name: "reaches the handler", sigKey: jwt("good"), status: http.StatusNotImplemented, code: "server_error"},
		{name: "hwk refused", sigKey: `sig=hwk;kty="OKP";crv="Ed25519";x="` + base64.RawURLEncoding.EncodeToString(agentPriv.Public().(ed25519.PublicKey)) + `"`, status: 401, code: "unsupported_scheme"},
		{name: "jwks_uri refused", sigKey: `sig=jwks_uri;id="https://ap.example";dwk="aauth-agent.json";kid="k"`, status: 401, code: "unsupported_scheme"},
		{name: "untrusted agent token", sigKey: jwt("stranger"), status: 401, code: "invalid_jwt"},
		{name: "no Agent Provider trusted", noAP: true, sigKey: jwt("good"), status: 401, code: "invalid_jwt"},
		{name: "expired agent token", sigKey: jwt("expired"), status: 401, code: "expired_jwt"},
		{name: "signed for another server", sigKey: jwt("good"), authority: "other.example", status: 401, code: "invalid_signature"},
		{name: "created too long ago", sigKey: jwt("good"), created: now.Add(-2 * time.Minute), status: 401, code: "invalid_signature"},
		{name: "created in the future", sigKey: jwt("good"), created: now.Add(2 * time.Minute), status: 401, code: "clock_skew"},
		{name: "revoked agent token", ap: fakeAP{key: agentKey, rows: map[string]error{"jti-good": errRevoked}}, sigKey: jwt("good"), status: 401, code: "revoked_jwt"},
		{name: "storage failure fails closed", ap: fakeAP{key: agentKey, rows: map[string]error{"jti-good": errors.New("db down")}}, sigKey: jwt("good"), status: 500, code: "server_error"},
		{name: "sub-agent refused", sigKey: jwt("sub"), status: http.StatusBadRequest, code: "invalid_request"},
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
			for _, path := range []string{PathPersonToken, PathAuthToken} {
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
