package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/signing"
	"github.com/lestrrat-go/jwx/v4/jws"
)

type stubProofStore struct {
	created []*domain.ProofToken
}

func (s *stubProofStore) Create(_ context.Context, pt *domain.ProofToken) error {
	s.created = append(s.created, pt)
	return nil
}

func (s *stubProofStore) MarkUsed(_ context.Context, _ string) (int64, error) {
	return 0, nil
}

// TestGenerateProofTokenIsTypedAsProof asserts the header of a token the real
// GenerateProofToken produced. The verifier test signs its own wpt+jwt token,
// so on its own it would keep passing if this function went back to typing
// proof tokens as JWT - and that is the bug in #481.
func TestGenerateProofTokenIsTypedAsProof(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	jwks := signing.NewJWKSService()
	if err := jwks.LoadECKeys(privPath, pubPath, "proof-test-key"); err != nil {
		t.Fatalf("load signing key: %v", err)
	}

	store := &stubProofStore{}
	svc := NewProofService(jwks, store, "https://issuer.test")
	identity := &domain.Identity{
		ID:        "identity-1",
		AccountID: "account-1",
		ProjectID: "project-1",
		WIMSEURI:  "wimse://account-1/project-1/identity-1",
		Status:    domain.IdentityStatusActive,
	}

	token, err := svc.GenerateProofToken(context.Background(), identity, "https://service.test", "nonce-1")
	if err != nil {
		t.Fatalf("GenerateProofToken: %v", err)
	}

	msg, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatalf("parse proof token: %v", err)
	}
	typ, ok := msg.Signatures()[0].ProtectedHeaders().Type()
	if !ok {
		t.Fatal("proof token carries no typ header")
	}
	if typ != "wpt+jwt" {
		t.Fatalf("proof token typ = %q, want %q: an access-token typ makes it usable as a bearer token (#481)", typ, "wpt+jwt")
	}
	if len(store.created) != 1 {
		t.Fatalf("expected the proof token to be persisted once, got %d", len(store.created))
	}
}
