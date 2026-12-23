package agentprovider

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// TestPSRevocationEndpointIsAnEndpointURL: a person server's
// revocation_endpoint is https with no query or fragment (AAuth 1.0
// "Endpoint and Other URLs"); any other is not used.
func TestPSRevocationEndpointIsAnEndpointURL(t *testing.T) {
	var endpoint string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.MarshalWrite(w, map[string]string{"issuer": "https://" + r.Host, "revocation_endpoint": endpoint})
	}))
	defer srv.Close()
	p := &Server{revocationClient: srv.Client()}
	for want, ok := range map[string]bool{
		srv.URL + "/ps/revoke":        true,
		srv.URL + "/ps/revoke?x=1":    false,
		srv.URL + "/ps/revoke?":       false,
		srv.URL + "/ps/revoke#f":      false,
		"http://ps.example/ps/revoke": false,
	} {
		endpoint = want
		got, err := p.psRevocationEndpoint(context.Background(), srv.URL)
		if ok && (err != nil || got != want) {
			t.Errorf("%s: got %q, %v", want, got, err)
		}
		if !ok && err == nil {
			t.Errorf("%s: accepted", want)
		}
	}
}

// TestRevocationResponseBody: a 200 is the revocation recorded, with no body
// or a JSON object; a non-empty body that is not one is read as
// revocation_unavailable (AAuth 1.0 "Revocation Response") and retried.
func TestRevocationResponseBody(t *testing.T) {
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if body != "" {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, err := aauth.NewSigningKey(priv, "k1")
	if err != nil {
		t.Fatal(err)
	}
	p := &Server{key: &signingKey{key}, revocationClient: srv.Client(), now: time.Now}
	p.cfg.Issuer = "https://ap.example"
	r := pendingPSRevocation{JTI: "j1", ExpiresAt: time.Now().Add(time.Hour)}
	for b, recorded := range map[string]bool{
		"":                            true,
		`{}`:                          true,
		`{"downstream":[]}`:           true,
		`{"detail":{"revoked":true}}`: true,
		`<html>oops</html>`:           false,
		`[1,2]`:                       false,
		`null`:                        false,
	} {
		body = b
		outcome, err := p.revokeAtPersonServer(context.Background(), srv.URL+"/ps/revoke", r)
		var retry *errPSRetry
		switch {
		case recorded && (outcome != psOutcomeRevoked || err != nil):
			t.Errorf("%q: %q, %v; want revoked", b, outcome, err)
		case !recorded && !errors.As(err, &retry):
			t.Errorf("%q: %q, %v; want a retry", b, outcome, err)
		}
	}
}
