package aauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/domain"
)

// TestJWKRefusals pins which keys an AAuth request may carry: the alg must be
// one the profile supports (unsupported_algorithm otherwise), and the key
// must be a well-formed key of the type that alg needs (invalid_key
// otherwise). Whatever parses the key, these answers must not loosen.
func TestJWKRefusals(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	x := b64(edPub)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecRaw, _ := ec.PublicKey.Bytes() // 0x04 || X || Y
	ecX, ecY := b64(ecRaw[1:33]), b64(ecRaw[33:])
	offCurveY := b64(append(append([]byte{}, ecRaw[33:64]...), ecRaw[64]^1))

	const ok, unsupported, invalid = "ok", "unsupported", "invalid"
	cases := []struct {
		name, jwk, want string
	}{
		{"Ed25519", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","alg":"Ed25519"}`, ok},
		{"ES256", `{"kty":"EC","crv":"P-256","x":"` + ecX + `","y":"` + ecY + `","alg":"ES256"}`, ok},
		{"no alg", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}`, unsupported},
		{"polymorphic EdDSA", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","alg":"EdDSA"}`, unsupported},
		{"none", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","alg":"none"}`, unsupported},
		{"RSA, too short", `{"kty":"RSA","n":"sXch","e":"AQAB","alg":"RS256"}`, invalid},
		{"RSA with PSS", `{"kty":"RSA","n":"sXch","e":"AQAB","alg":"PS256"}`, unsupported},
		{"P-256 named ES384", `{"kty":"EC","crv":"P-256","x":"` + ecX + `","y":"` + ecY + `","alg":"ES384"}`, invalid},
		{"HMAC", `{"kty":"oct","k":"c2VjcmV0","alg":"HS256"}`, unsupported},
		{"padded x", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `=","alg":"Ed25519"}`, invalid},
		{"short x", `{"kty":"OKP","crv":"Ed25519","x":"` + x[:20] + `","alg":"Ed25519"}`, invalid},
		{"OKP with y", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","y":"` + ecY + `","alg":"Ed25519"}`, invalid},
		{"X25519 as Ed25519", `{"kty":"OKP","crv":"X25519","x":"` + x + `","alg":"Ed25519"}`, invalid},
		{"EC key named Ed25519", `{"kty":"EC","crv":"P-256","x":"` + ecX + `","y":"` + ecY + `","alg":"Ed25519"}`, invalid},
		{"OKP key named ES256", `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","alg":"ES256"}`, invalid},
		{"P-384 named ES256", `{"kty":"EC","crv":"P-384","x":"` + ecX + `","y":"` + ecY + `","alg":"ES256"}`, invalid},
		{"off curve", `{"kty":"EC","crv":"P-256","x":"` + ecX + `","y":"` + offCurveY + `","alg":"ES256"}`, invalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var k JWK
			if err := json.Unmarshal([]byte(tc.jwk), &k); err != nil {
				if tc.want == ok {
					t.Fatalf("parse: %v", err)
				}
				return // refused while parsing: never usable
			}
			_, err := k.PublicKey()
			got := ok
			switch {
			case errors.Is(err, errUnsupportedAlg):
				got = unsupported
			case err != nil:
				got = invalid
			}
			if got != tc.want {
				t.Fatalf("got %s (%v), want %s", got, err, tc.want)
			}
		})
	}

	// A key carried in a request keeps only its public members: a private
	// part or an unknown member never reaches a token's cnf or a JWKS.
	in := `{"kty":"OKP","crv":"Ed25519","x":"` + x + `","d":"` + b64(edPriv.Seed()) + `","alg":"Ed25519","x-extra":"1"}`
	var k JWK
	if err := json.Unmarshal([]byte(in), &k); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(k.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out); strings.Contains(s, `"d"`) || strings.Contains(s, "x-extra") || !strings.Contains(s, x) {
		t.Fatalf("cnf form carries more than the public key: %s", s)
	}
}

// An AAuth Agent Provider issuer row accepts AAuth's algorithms.
func TestAgentProviderRowAlgorithmsAreAAuths(t *testing.T) {
	if !slices.Equal(domain.AAuthAgentProviderAlgorithms, SupportedAlgs) {
		t.Errorf("domain.AAuthAgentProviderAlgorithms %v, SupportedAlgs %v", domain.AAuthAgentProviderAlgorithms, SupportedAlgs)
	}
}

// TestJWKSPublicKey: a key read from a party's key set obeys the signature
// profile's rules: alg present, fully specified and agreeing with the key.
func TestJWKSPublicKey(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, p256 := NewJWK(edPub, AlgEd25519), NewJWK(&ec.PublicKey, AlgES256)
	published := func(k JWK, alg string) jwk.Key {
		t.Helper()
		raw, err := json.Marshal(k)
		if err != nil {
			t.Fatal(err)
		}
		key, err := jwk.ParseKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if alg == "" {
			_ = key.Remove(jwk.AlgorithmKey)
		} else {
			_ = key.Set(jwk.AlgorithmKey, alg)
		}
		return key
	}
	for name, key := range map[string]jwk.Key{"Ed25519": published(ed, AlgEd25519), "ES256": published(p256, AlgES256)} {
		if _, err := JWKSPublicKey(key); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, key := range map[string]jwk.Key{
		"no alg":                  published(ed, ""),
		"polymorphic EdDSA":       published(ed, "EdDSA"),
		"alg not the key's":       published(p256, AlgEd25519),
		"an alg AAuth lacks":      published(p256, "ES512"),
		"another curve's alg":     published(p256, AlgES384),
		"an Ed25519 key as ES256": published(ed, AlgES256),
	} {
		if _, err := JWKSPublicKey(key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
