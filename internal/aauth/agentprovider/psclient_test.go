package agentprovider

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"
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
