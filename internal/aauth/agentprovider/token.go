package agentprovider

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// AgentTokenType is the agent token's JWT typ (protocol draft, "Agent Token").
const AgentTokenType = "aa-agent+jwt"

// AgentProviderMetadataDWK is the Agent Provider's well-known metadata
// document: the dwk of every agent token and the name under /.well-known/.
// The protocol fixes it, and verifiers (aauth-go among them) refuse an agent
// token with any other dwk, so it changes only if the protocol renames it.
const AgentProviderMetadataDWK = "aauth-agent.json"

// signingKey is the Agent Provider's key (aauth.SigningKey). It signs agent
// tokens and the Agent Provider's own requests, and is published only at
// /ap/jwks.json.
type signingKey struct{ *aauth.SigningKey }

// tokenExtras are an agent token's optional claims.
type tokenExtras struct {
	PS          string // ps
	ParentAgent string // parent_agent
}

// sign returns the signed agent token: typ aa-agent+jwt, alg Ed25519, the
// common claims (iss, dwk, jti, iat, exp, cnf), sub, the agent identifier,
// and the optional ps and parent_agent.
func (k *signingKey) sign(issuer, sub string, cnf aauth.JWK, jti string, iat, exp time.Time, extra tokenExtras) (string, error) {
	tok := jwt.New()
	claims := map[string]any{
		jwt.IssuerKey:     issuer,
		"dwk":             AgentProviderMetadataDWK,
		jwt.SubjectKey:    sub,
		jwt.JwtIDKey:      jti,
		jwt.IssuedAtKey:   iat,
		jwt.ExpirationKey: exp,
		"cnf":             map[string]any{"jwk": cnf.PublicJWK()},
	}
	if extra.PS != "" {
		claims["ps"] = extra.PS
	}
	if extra.ParentAgent != "" {
		claims["parent_agent"] = extra.ParentAgent
	}
	for name, v := range claims {
		if err := tok.Set(name, v); err != nil {
			return "", fmt.Errorf("agent token claim %s: %w", name, err)
		}
	}
	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, k.JWK.Kid())
	_ = hdrs.Set(jws.TypeKey, AgentTokenType)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSAEd25519(), k.Priv, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("signing the agent token: %w", err)
	}
	return string(signed), nil
}

// verify parses an agent token this Agent Provider issued: its signature
// under this key, typ, iss, dwk, an unexpired exp (no skew allowance, per the
// common JWT verification), sub and cnf.jwk.
func (k *signingKey) verify(raw, issuer string, now time.Time) (*aauth.AgentClaims, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("not a single-signature JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := hdr.Type(); typ != AgentTokenType {
		return nil, fmt.Errorf("typ is %q, not %s", typ, AgentTokenType)
	}
	kid, _ := hdr.KeyID()
	pub, ok := k.PublicKeyFor(kid)
	if !ok {
		return nil, errors.New("not signed by a key this Agent Provider publishes")
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithKey(jwa.EdDSAEd25519(), pub), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if iss, _ := tok.Issuer(); iss != issuer {
		return nil, fmt.Errorf("iss is %q, not this Agent Provider", iss)
	}
	if dwk, _ := tok.Field("dwk"); dwk != AgentProviderMetadataDWK {
		return nil, errors.New("dwk is not " + AgentProviderMetadataDWK)
	}
	exp, ok := tok.Expiration()
	if !ok {
		return nil, errors.New("no exp")
	}
	if !now.Before(exp) {
		return nil, aauth.ErrAgentTokenExpired
	}
	sub, _ := tok.Subject()
	jti, _ := tok.JwtID()
	if !strings.HasPrefix(sub, "aauth:") || jti == "" {
		return nil, errors.New("no agent identifier or jti")
	}
	cnf, ok := tok.Field("cnf")
	cnfMap, isMap := cnf.(map[string]any)
	if !ok || !isMap {
		return nil, errors.New("no cnf")
	}
	b, err := json.Marshal(cnfMap["jwk"])
	if err != nil {
		return nil, errors.New("cnf.jwk unreadable")
	}
	var key aauth.JWK
	if err := json.Unmarshal(b, &key); err != nil || key.Absent() {
		return nil, errors.New("no cnf.jwk")
	}
	out := &aauth.AgentClaims{Subject: sub, JTI: jti, ExpiresAt: exp, Cnf: key}
	if v, ok := tok.Field("ps"); ok {
		if out.PS, ok = v.(string); !ok {
			return nil, errors.New("ps is not a string")
		}
	}
	if v, ok := tok.Field("parent_agent"); ok {
		if out.ParentAgent, ok = v.(string); !ok || !strings.HasPrefix(out.ParentAgent, "aauth:") {
			return nil, errors.New("parent_agent is not an agent identifier")
		}
	}
	return out, nil
}
