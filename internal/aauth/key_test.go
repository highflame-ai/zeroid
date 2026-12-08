package aauth

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

// TestLoadSigningKey: a role's key is a PKCS#8 PEM or a JWK, of any
// algorithm AAuth supports, and signs under its own algorithm.
func TestLoadSigningKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	asJWK := func(key any, kid string) []byte {
		k, err := jwk.Import[jwk.Key](key)
		if err != nil {
			t.Fatal(err)
		}
		if kid != "" {
			_ = k.Set(jwk.KeyIDKey, kid)
		}
		b, _ := json.Marshal(k)
		return b
	}
	asPEM := func(key any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oldPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for name, tc := range map[string]struct {
		path, kid, alg string
	}{
		"Ed25519 PEM": {path: write("ed.pem", asPEM(edPriv)), alg: AlgEd25519},
		"ES256 PEM":   {path: write("ec.pem", asPEM(ecPriv)), alg: AlgES256},
		"Ed25519 JWK": {path: write("ed.jwk", asJWK(edPriv, "ed-1")), kid: "ed-1", alg: AlgEd25519},
		"ES256 JWK":   {path: write("ec.jwk", asJWK(ecPriv, "ec-1")), kid: "ec-1", alg: AlgES256},
	} {
		t.Run(name, func(t *testing.T) {
			k, err := LoadSigningKeys(tc.path, "", []string{write("old.jwk", asJWK(oldPriv.Public(), "old"))})
			if err != nil {
				t.Fatal(err)
			}
			if k.JWK.Alg() != tc.alg {
				t.Fatalf("alg %s, want %s", k.JWK.Alg(), tc.alg)
			}
			if tc.kid != "" && k.JWK.Kid() != tc.kid {
				t.Fatalf("kid %q, want the JWK's %q", k.JWK.Kid(), tc.kid)
			}
			if len(k.published()) != 2 || k.published()[1].Kid() != "old" {
				t.Fatalf("published %v", k.published())
			}
			tok, err := k.SignJWT("x+jwt", map[string]any{"iss": "https://x.example"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseJWT(tok, "x+jwt", k.KeyFor); err != nil {
				t.Fatalf("its own token: %v", err)
			}
		})
	}

	// A key naming an alg AAuth doesn't support: HS256, which no asymmetric
	// table holds, so the refusal is tested however many algorithms are added.
	hs, err := jwk.Import[jwk.Key](ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := hs.Set(jwk.AlgorithmKey, "HS256"); err != nil {
		t.Fatal(err)
	}
	hsJSON, err := json.Marshal(hs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(write("hs256.jwk", hsJSON), ""); !errors.Is(err, errUnsupportedAlg) {
		t.Errorf("a key naming an alg AAuth has no algorithm for: %v", err)
	}
	// A key of a type the table has no algorithm for, named by no alg: each
	// of these the table doesn't cover yet.
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	for _, priv := range []crypto.Signer{rsaPriv, p521} {
		if AlgFor(priv.Public()) != "" {
			continue
		}
		if _, err := LoadSigningKey(write("unsupported.pem", asPEM(priv)), ""); !errors.Is(err, errUnsupportedAlg) {
			t.Errorf("a %T key, which AAuth has no algorithm for: %v", priv, err)
		}
	}
	// X25519 is key agreement only: it signs nothing.
	xPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := LoadSigningKey(write("x25519.pem", asPEM(xPriv)), ""); err == nil {
		t.Error("an X25519 key, which signs nothing")
	}
	if _, err := LoadSigningKey(write("pub.jwk", asJWK(ecPriv.Public(), "")), ""); err == nil {
		t.Error("a public key as the signing key")
	}
}
