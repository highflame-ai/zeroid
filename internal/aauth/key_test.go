package aauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
			k, err := LoadSigningKeys(tc.path, "", []string{write("old.jwk", asJWK(oldPriv.Public(), "old"))}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if k.Alg() != tc.alg || k.JWK.Alg() != tc.alg {
				t.Fatalf("alg %s, published %s, want %s", k.Alg(), k.JWK.Alg(), tc.alg)
			}
			if tc.kid != "" && k.JWK.Kid() != tc.kid {
				t.Fatalf("kid %q, want the JWK's %q", k.JWK.Kid(), tc.kid)
			}
			if len(k.Published()) != 2 || k.Published()[1].Kid() != "old" {
				t.Fatalf("published %v", k.Published())
			}
			tok, err := k.SignJWT("x+jwt", map[string]any{"iss": "https://x.example"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseJWT(tok, "x+jwt", func(kid string) (crypto.PublicKey, error) {
				pub, _ := k.PublicKeyFor(kid)
				return pub, nil
			}); err != nil {
				t.Fatalf("its own token: %v", err)
			}
		})
	}

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := LoadSigningKey(write("rsa.pem", asPEM(rsaPriv)), ""); err == nil {
		t.Error("an RSA key, which AAuth does not support")
	}
	if _, err := LoadSigningKey(write("pub.jwk", asJWK(ecPriv.Public(), "")), ""); err == nil {
		t.Error("a public key as the signing key")
	}
}
