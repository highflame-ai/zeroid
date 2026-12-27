package aauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyAgentToken(t *testing.T) {
	const iss = "https://ap.example"
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, err := NewSigningKey(priv, "k1")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.KeyFor("k1")
	agentPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	good := func() map[string]any {
		return map[string]any{
			"iss": iss, "dwk": AgentMetadataDWK, "sub": "aauth:a@ap.example", "jti": "j1",
			"iat": now, "exp": now.Add(time.Hour), "cnf": map[string]any{"jwk": NewJWK(agentPub, AlgEd25519).PublicJWK()},
			"ps": "https://ps.example",
		}
	}
	keyFor := func(kid string) (crypto.PublicKey, error) {
		if kid != "k1" {
			return nil, nil
		}
		return pub, nil
	}
	sign := func(t *testing.T, typ string, edit func(map[string]any)) string {
		t.Helper()
		c := good()
		if edit != nil {
			edit(c)
		}
		tok, err := k.SignJWT(typ, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	got, err := VerifyAgentToken(sign(t, AgentTokenType, nil), iss, keyFor, now)
	if err != nil || got.Subject != "aauth:a@ap.example" || got.JTI != "j1" || got.PS != "https://ps.example" {
		t.Fatalf("a good token: %+v, %v", got, err)
	}

	for name, tc := range map[string]struct {
		typ  string
		edit func(map[string]any)
		iss  string
		want string
	}{
		"another typ":           {typ: "JWT", want: "typ"},
		"another issuer":        {iss: "https://other.example", want: "iss"},
		"another dwk":           {edit: func(c map[string]any) { c["dwk"] = "aauth-person.json" }, want: "dwk"},
		"no jti":                {edit: func(c map[string]any) { delete(c, "jti") }, want: "jti"},
		"over 24 hours":         {edit: func(c map[string]any) { c["exp"] = now.Add(25 * time.Hour) }, want: "lifetime"},
		"no iat":                {edit: func(c map[string]any) { delete(c, "iat") }, want: "iat"},
		"an agent of elsewhere": {edit: func(c map[string]any) { c["sub"] = "aauth:a@evil.example" }, want: "not an agent identifier"},
		"not an identifier":     {edit: func(c map[string]any) { c["sub"] = "a@ap.example" }, want: "not an agent identifier"},
		"no cnf":                {edit: func(c map[string]any) { delete(c, "cnf") }, want: "cnf"},
		// AAuth 1.0: identifiers compare exactly; ps and parent_agent are
		// checked ("Agent Token Verification", steps 2 and 3).
		"the domain in another case":     {edit: func(c map[string]any) { c["sub"] = "aauth:a@AP.example" }, want: "not an agent identifier"},
		"a space in the local part":      {edit: func(c map[string]any) { c["sub"] = "aauth:my agent@ap.example" }, want: "not an agent identifier"},
		"ps not a server identifier":     {edit: func(c map[string]any) { c["ps"] = "https://ps.example/v1" }, want: "ps is not a server identifier"},
		"parent_agent not an identifier": {edit: func(c map[string]any) { c["parent_agent"] = "aauth:@ap.example" }, want: "parent_agent"},
	} {
		t.Run(name, func(t *testing.T) {
			typ, issuer := AgentTokenType, iss
			if tc.typ != "" {
				typ = tc.typ
			}
			if tc.iss != "" {
				issuer = tc.iss
			}
			if _, err := VerifyAgentToken(sign(t, typ, tc.edit), issuer, keyFor, now); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error naming %q, got %v", tc.want, err)
			}
		})
	}

	if _, err := VerifyAgentToken(sign(t, AgentTokenType, nil), iss, keyFor, now.Add(2*time.Hour)); !errors.Is(err, ErrAgentTokenExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := VerifyAgentToken(sign(t, AgentTokenType, nil), iss, func(string) (crypto.PublicKey, error) { return nil, nil }, now); err == nil {
		t.Error("an unknown kid")
	}

	// Crypto-agile: an ES256 Agent Provider's token verifies under its key,
	// and not under a key of another type with the same kid.
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, err := NewSigningKey(ecPriv, "k1")
	if err != nil || ec.JWK.Alg() != AlgES256 {
		t.Fatalf("an ES256 key: %v, alg %s", err, ec.JWK.Alg())
	}
	esTok, err := ec.SignJWT(AgentTokenType, good())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAgentToken(esTok, iss, func(string) (crypto.PublicKey, error) { return &ecPriv.PublicKey, nil }, now); err != nil {
		t.Errorf("an ES256 agent token: %v", err)
	}
	if _, err := VerifyAgentToken(esTok, iss, keyFor, now); err == nil {
		t.Error("an ES256 token verified under an Ed25519 key")
	}
}

func TestValidAgentIdentifier(t *testing.T) {
	for id, want := range map[string]bool{
		"aauth:assistant-v2@agent.example":           true,
		"aauth:planner.7f3c@vendor.example":          true,
		"aauth:planner.7f3c+search1@vendor.example":  true,
		"aauth:a@xn--nxasmq6b.example":               true,
		"My Agent@agent.example":                     false,
		"aauth:@agent.example":                       false,
		"aauth:agent@http://agent.example":           false,
		"aauth:agent@Agent.Example":                  false,
		"aauth:agent@agent.example:8443":             false,
		"aauth:agent@bücher.example":                 false,
		"aauth:" + strings.Repeat("a", 256) + "@a.b": false,
		"aauth:" + strings.Repeat("a", 255) + "@a.b": true,
	} {
		if got := ValidAgentIdentifier(id); got != want {
			t.Errorf("%.40q: %v, want %v", id, got, want)
		}
	}
}
