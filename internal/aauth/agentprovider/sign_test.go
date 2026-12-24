package agentprovider

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
)

// TestSignAsServerVerifies signs a revocation as the Agent Provider and
// verifies it with the package's own verifier, as a person server would
// after discovering the key from id, dwk and kid.
func TestSignAsServerVerifies(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, domain.MinAgentRSAKeyBits)
	for i, priv := range []crypto.Signer{edPriv, ecPriv, p384, rsaPriv} {
		t.Run(aauth.SupportedAlgs[i], func(t *testing.T) { testSignAsServer(t, priv) })
	}
}

func testSignAsServer(t *testing.T, priv crypto.Signer) {
	key, err := aauth.NewSigningKey(priv, "ap-key-1")
	if err != nil {
		t.Fatal(err)
	}
	jwk := key.JWK
	k := &signingKey{key}

	body := []byte(`{"jti":"abc","exp":1900000000}`)
	req, _ := http.NewRequest(http.MethodPost, "https://ps.example/revoke", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	now := time.Now()
	if err := k.signAsServer(req, body, "https://ap.example", now); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get(aauth.HeaderSignatureKey); got != `sig=jwks_uri;id="https://ap.example";dwk="aauth-agent.json";kid="ap-key-1"` {
		t.Fatalf("Signature-Key = %s", got)
	}
	if !strings.Contains(req.Header.Get(aauth.HeaderSignatureInput), `"content-digest" "content-type");created=`) {
		t.Fatalf("Signature-Input does not cover the body: %s", req.Header.Get(aauth.HeaderSignatureInput))
	}

	// As received by ps.example.
	req.Host = "ps.example"
	var gotParams map[string]any
	v, err := aauth.VerifyRequest(req, body, aauth.VerifyOptions{
		Now: now, Authority: "ps.example", RequireBodyCoverage: true, Schemes: []string{"jwks_uri"},
		ResolveKey: func(_ string, params map[string]any) (aauth.JWK, error) { gotParams = params; return jwk, nil },
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.Scheme != "jwks_uri" || gotParams["id"] != "https://ap.example" || gotParams["dwk"] != aauth.AgentMetadataDWK || gotParams["kid"] != "ap-key-1" {
		t.Fatalf("scheme %s, params %v", v.Scheme, gotParams)
	}

	// A body changed after signing does not verify.
	if _, err := aauth.VerifyRequest(req, []byte(`{"jti":"xyz","exp":1900000000}`), aauth.VerifyOptions{
		Now: now, Authority: "ps.example", RequireBodyCoverage: true, Schemes: []string{"jwks_uri"},
		ResolveKey: func(string, map[string]any) (aauth.JWK, error) { return jwk, nil },
	}); err == nil {
		t.Fatal("a changed body verified")
	}

	// A bodiless poll covers only the base components.
	poll, _ := http.NewRequest(http.MethodGet, "https://ps.example:443/pending/1", nil)
	if err := k.signAsServer(poll, nil, "https://ap.example", now); err != nil {
		t.Fatal(err)
	}
	poll.Host = "ps.example"
	if _, err := aauth.VerifyRequest(poll, nil, aauth.VerifyOptions{
		Now: now, Authority: "ps.example", Schemes: []string{"jwks_uri"},
		ResolveKey: func(string, map[string]any) (aauth.JWK, error) { return jwk, nil },
	}); err != nil {
		t.Fatalf("verify poll: %v", err)
	}

	// A pending URL with a query: the signature covers @query, which a
	// verifier requires whenever there is one.
	qpoll, _ := http.NewRequest(http.MethodGet, "https://ps.example:443/pending/1?t=abc", nil)
	if err := k.signAsServer(qpoll, nil, "https://ap.example", now); err != nil {
		t.Fatal(err)
	}
	qpoll.Host = "ps.example"
	if !strings.Contains(qpoll.Header.Get(aauth.HeaderSignatureInput), `"@query"`) {
		t.Fatalf("@query not covered: %s", qpoll.Header.Get(aauth.HeaderSignatureInput))
	}
	if _, err := aauth.VerifyRequest(qpoll, nil, aauth.VerifyOptions{
		Now: now, Authority: "ps.example", Schemes: []string{"jwks_uri"},
		ResolveKey: func(string, map[string]any) (aauth.JWK, error) { return jwk, nil },
	}); err != nil {
		t.Fatalf("verify a poll with a query: %v", err)
	}
}

// TestJWKStrictBase64 refuses a non-canonical encoding of a key: the spare
// bits of Ed25519's last base64url character would otherwise let one key
// present several thumbprints.
func TestJWKStrictBase64(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	x := base64.RawURLEncoding.EncodeToString(pub)
	last := x[len(x)-1]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, last)
	x = x[:len(x)-1] + string(alphabet[i^1]) // flip a spare bit
	var k aauth.JWK
	if err := json.Unmarshal([]byte(`{"kty":"OKP","crv":"Ed25519","alg":"Ed25519","x":"`+x+`"}`), &k); err != nil {
		t.Fatal(err)
	}
	if _, err := k.PublicKey(); err == nil {
		t.Fatal("a non-canonical x was accepted")
	}
}
