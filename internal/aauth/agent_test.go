package aauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyAgentToken(t *testing.T) {
	const iss = "https://ap.example"
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := &SigningKey{Priv: priv, JWK: Ed25519JWK(pub).WithID("k1", "sig")}
	agentPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	good := func() map[string]any {
		return map[string]any{
			"iss": iss, "dwk": AgentMetadataDWK, "sub": "aauth:a@ap.example", "jti": "j1",
			"iat": now, "exp": now.Add(time.Hour), "cnf": map[string]any{"jwk": Ed25519JWK(agentPub).PublicJWK()},
			"ps": "https://ps.example",
		}
	}
	keyFor := func(kid string) (ed25519.PublicKey, error) {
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
	if _, err := VerifyAgentToken(sign(t, AgentTokenType, nil), iss, func(string) (ed25519.PublicKey, error) { return nil, nil }, now); err == nil {
		t.Error("an unknown kid")
	}
}
