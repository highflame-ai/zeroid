package agentprovider

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

func writeKey(t *testing.T, dir, name string, public bool) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if public {
		der, err := x509.MarshalPKIXPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		block = &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	} else {
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, priv
}

// TestSigningKeyRotation: after the signing key is replaced, tokens the old
// key signed still verify while it is published as retired, new tokens are
// signed by the new key, and a key that is not published is refused.
func TestSigningKeyRotation(t *testing.T) {
	dir := t.TempDir()
	const issuer = "https://ap.example"
	oldPath, _ := writeKey(t, dir, "old.pem", false)
	newPath, _ := writeKey(t, dir, "new.pem", false)
	strangerPath, _ := writeKey(t, dir, "stranger.pem", false)

	_, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	cnf := aauth.NewJWK(agentPriv.Public().(ed25519.PublicKey), aauth.AlgEd25519)
	now := time.Now()
	mint := func(k *signingKey) string {
		t.Helper()
		tok, err := k.sign(issuer, "aauth:a@ap.example", cnf, "jti-"+k.JWK.Kid(), now, now.Add(10*time.Minute), tokenExtras{})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	load := func(path string) *signingKey {
		t.Helper()
		k, err := aauth.LoadSigningKey(path, "")
		if err != nil {
			t.Fatal(err)
		}
		return &signingKey{k}
	}
	before := load(oldPath)
	oldToken := mint(before)

	after := load(newPath)
	if err := after.AddRetired(oldPath); err != nil {
		t.Fatal(err)
	}
	if _, err := after.verify(oldToken, issuer, now); err != nil {
		t.Fatalf("a token signed before the rotation: %v", err)
	}
	newToken := mint(after)
	if _, err := after.verify(newToken, issuer, now); err != nil {
		t.Fatalf("a token signed after the rotation: %v", err)
	}
	if _, err := before.verify(newToken, issuer, now); err == nil {
		t.Fatal("the old key set accepted a token from a key it does not publish")
	}
	keys := after.JWKS()["keys"].([]aauth.JWK)
	if len(keys) != 2 || keys[0].Kid() != after.JWK.Kid() || keys[1].Kid() != before.JWK.Kid() || keys[1].Alg() != aauth.AlgEd25519 {
		t.Fatalf("published keys: %+v", keys)
	}

	if _, err := after.verify(mint(load(strangerPath)), issuer, now); err == nil {
		t.Fatal("a token from an unpublished key verified")
	}

	// A retired key may be given as its public half: a PEM publishes under its
	// thumbprint, a JWK under its own kid (the kid it signed with).
	pubPath, _ := writeKey(t, dir, "retired-public.pem", true)
	if err := after.AddRetired(pubPath); err != nil {
		t.Fatalf("PKIX public key: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pub, err := jwk.Import[jwk.Key](other.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Set(jwk.KeyIDKey, "key-2025"); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(pub)
	jwkPath := filepath.Join(dir, "retired.jwk")
	if err := os.WriteFile(jwkPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := after.AddRetired(jwkPath); err != nil {
		t.Fatalf("JWK public key: %v", err)
	}
	if keys := after.JWKS()["keys"].([]aauth.JWK); keys[len(keys)-1].Kid() != "key-2025" {
		t.Fatalf("a retired JWK publishes under its own kid, got %q", keys[len(keys)-1].Kid())
	}
	if err := after.AddRetired(oldPath); err == nil {
		t.Fatal("the same retired key was published twice")
	}
	if err := after.AddRetired(newPath); err == nil {
		t.Fatal("the current key was published again as retired")
	}
}
